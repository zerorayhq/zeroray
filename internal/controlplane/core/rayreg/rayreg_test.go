package rayreg_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/rayreg"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

const (
	groupID  = "0193a6f0-0000-7000-8000-0000000c0001"
	rayID    = "0193a6f0-0000-7000-8000-0000000c0101"
	legacyID = "0193a6f0-0000-7000-8000-0000000c0102"
	orphanID = "0193a6f0-0000-7000-8000-0000000c0103"
)

// TestRecorderAsRuntimeRole covers issue #94 (FR-CON-02, FR-CON-05,
// FR-ADM-03) on a pool acting as zeroray_app: an enrolled ray gets
// its row and a new revision in the caller's transaction, the Admin API
// lists it and the edge configuration carries it as active; a renewal
// updates the certificate without a revision and fails for a ray
// without a row, so a deleted ray does not come back; a revocation
// marks it revoked in the edge configuration once; a failure rolls the
// whole transaction back.
func TestRecorderAsRuntimeRole(t *testing.T) {
	ctx := context.Background()
	owner, app := coretest.StartAppDB(t)
	if _, err := store.InsertRayGroup(ctx, owner, store.RayGroup{ID: groupID, Name: "prg-dc1"}); err != nil {
		t.Fatal(err)
	}
	st := store.New(app)
	srv := &adminapi.Server{Store: st, Auth: coretest.Authenticator, BaseDomain: "access.example.com"}
	h, err := srv.Handler()
	if err != nil {
		t.Fatal(err)
	}
	b := &configdist.Builder{Store: st, BaseDomain: "access.example.com", Settings: srv.GetSettingsValue}
	var r rayreg.Recorder
	inTx := func(f func(pgx.Tx) error) error { return st.Tx(ctx, f) }
	revision := func() uint64 {
		t.Helper()
		rev, err := store.CurrentRevision(ctx, app)
		if err != nil {
			t.Fatal(err)
		}
		return rev
	}
	edgeState := func(id string) edgev1.RayState {
		t.Helper()
		snap, _, err := b.Build(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range snap.RayGroups {
			for _, c := range g.Rays {
				if c.RayId == id {
					return c.State
				}
			}
		}
		return edgev1.RayState_RAY_STATE_UNSPECIFIED
	}

	now := time.Now().UTC().Truncate(time.Second)
	cert := rayreg.Certificate{
		RayID: rayID, RayGroupID: groupID, Hostname: "conn-a.internal.example.com", Version: "1.0.0",
		Serial: "0a1b", NotAfter: now.Add(30 * 24 * time.Hour), RenewAfter: now.Add(20 * 24 * time.Hour), EnrolledAt: now,
	}
	before := revision()
	if err := inTx(func(tx pgx.Tx) error { return r.Enrolled(ctx, tx, cert) }); err != nil {
		t.Fatal(err)
	}
	if revision() <= before {
		t.Fatal("enrollment did not bump the revision")
	}
	if got := edgeState(rayID); got != edgev1.RayState_RAY_STATE_ACTIVE {
		t.Fatalf("edge state after enrollment: %v", got)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rays?ray_group_id="+groupID, nil)
	req.Header.Set("Authorization", coretest.Token("au"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var list struct {
		Items []struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Hostname string `json:"hostname"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); rec.Code != http.StatusOK || err != nil || len(list.Items) != 1 ||
		list.Items[0].ID != rayID || list.Items[0].Name != cert.Hostname {
		t.Fatalf("Admin API list: %d %s", rec.Code, rec.Body.String())
	}

	// Renewal: new certificate columns, the version kept when empty, no
	// revision.
	before = revision()
	renewed := cert
	renewed.Serial, renewed.Version = "0c0d", ""
	renewed.NotAfter = now.Add(60 * 24 * time.Hour)
	if err := inTx(func(tx pgx.Tx) error { return r.Renewed(ctx, tx, renewed) }); err != nil {
		t.Fatal(err)
	}
	row, err := store.GetRay(ctx, app, rayID, false)
	if err != nil {
		t.Fatal(err)
	}
	if *row.CertificateSerial != "0c0d" || !row.CertificateNotAfter.Equal(renewed.NotAfter) || *row.SoftwareVersion != "1.0.0" {
		t.Fatalf("renewed row: %+v", row)
	}
	if revision() != before {
		t.Fatal("renewal bumped the revision")
	}

	// A ray without a row (deleted, or enrolled before rays
	// were recorded) cannot renew, and the failed renewal leaves nothing.
	legacy := cert
	legacy.RayID, legacy.Hostname = legacyID, ""
	if err := inTx(func(tx pgx.Tx) error { return r.Renewed(ctx, tx, legacy) }); !errors.Is(err, store.ErrNotFound) || problem.KindOf(err) != problem.KindPermissionDenied {
		t.Fatalf("renewal without a row: %v", err)
	}
	if got := edgeState(legacyID); got != edgev1.RayState_RAY_STATE_UNSPECIFIED {
		t.Fatalf("ray without a row after renewal: %v", got)
	}

	// Revocation: revoked in the edge configuration with a new revision; a
	// second revocation and an unknown ray change nothing.
	before = revision()
	if err := inTx(func(tx pgx.Tx) error { return r.Revoked(ctx, tx, rayID, "key compromised", now) }); err != nil {
		t.Fatal(err)
	}
	after := revision()
	if after <= before {
		t.Fatal("revocation did not bump the revision")
	}
	if got := edgeState(rayID); got != edgev1.RayState_RAY_STATE_REVOKED {
		t.Fatalf("edge state after revocation: %v", got)
	}
	if err := inTx(func(tx pgx.Tx) error {
		if err := r.Revoked(ctx, tx, rayID, "again", now); err != nil {
			return err
		}
		return r.Revoked(ctx, tx, orphanID, "unknown", now)
	}); err != nil {
		t.Fatal(err)
	}
	if revision() != after {
		t.Fatal("a repeated revocation bumped the revision")
	}
	if row, _ := store.GetRay(ctx, app, rayID, false); *row.RevocationReason != "key compromised" {
		t.Fatalf("revocation reason overwritten: %q", *row.RevocationReason)
	}

	// An enrollment into a group that no longer exists fails, and nothing
	// of the transaction remains.
	before = revision()
	orphan := cert
	orphan.RayID, orphan.RayGroupID = orphanID, "0193a6f0-0000-7000-8000-0000000c00ff"
	if err := inTx(func(tx pgx.Tx) error { return r.Enrolled(ctx, tx, orphan) }); err == nil {
		t.Fatal("enrollment into a missing group succeeded")
	}
	if _, err := store.GetRay(ctx, app, orphanID, false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ray of the failed enrollment: %v", err)
	}
	if revision() != before {
		t.Fatal("the failed enrollment left a revision")
	}
}
