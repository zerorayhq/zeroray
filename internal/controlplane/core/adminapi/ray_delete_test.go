package adminapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/rayreg"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// observingRevoker behaves like WS11's certificate revocation in
// production: it calls the ray observer (rayreg.Recorder) in its
// own transaction, which marks the row revoked and bumps its version when
// the Admin API has not done so already.
type observingRevoker struct {
	pool  *pgxpool.Pool
	err   error
	calls []string
}

func (o *observingRevoker) RevokeRay(ctx context.Context, id, reason string) error {
	o.calls = append(o.calls, id)
	if o.err != nil {
		return o.err
	}
	tx, err := o.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := (rayreg.Recorder{}).Revoked(ctx, tx, id, reason, time.Now()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// TestDeleteRayLeavesNoValidCertificate proves that deleting a
// ray never leaves its certificate valid: a ray that never
// connected is marked revoked and audited, its certificates are revoked
// through WS11 (whose observer then finds nothing to change), and only then
// its row is removed; a failed revocation keeps the row and a retry calls
// WS11 again; no revoker means 409; a ray that connected must be
// revoked explicitly first (FR-CON-05, FR-AUD-02, IF-1 deleteRay).
func TestDeleteRayLeavesNoValidCertificate(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	ctx := context.Background()
	const enrolled, seen = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6c01", "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6c02"
	notAfter := time.Now().Add(24 * time.Hour)
	for _, id := range []string{enrolled, seen} {
		if _, err := store.InsertRay(ctx, h.pool, store.Ray{
			ID: id, RayGroupID: exampleGroupID, Name: "conn-" + id[len(id)-2:], AdminState: store.RayActive,
			CertificateSerial: ptr("0a" + id[len(id)-2:]), CertificateNotAfter: &notAfter, EnrolledAt: ptr(time.Now()),
		}); err != nil {
			t.Fatal(err)
		}
	}
	etag := func(id string) string {
		t.Helper()
		c, err := store.GetRay(ctx, h.pool, id, false)
		if err != nil {
			t.Fatal(err)
		}
		return adminapi.ETag(c.Version)
	}
	del := func(id, ifMatch string) int {
		t.Helper()
		resp, _ := h.do(t, http.MethodDelete, "/rays/"+id, "", "", "If-Match", ifMatch)
		return resp.StatusCode
	}

	// Without a certificate authority the certificate cannot be revoked.
	if got := del(enrolled, etag(enrolled)); got != http.StatusConflict {
		t.Fatalf("delete without revoker: %d, want 409", got)
	}
	cr := &observingRevoker{pool: h.pool, err: errors.New("token unavailable")}
	h.server.Certificates = cr
	gr := &revoker{}
	h.server.Revoker = gr
	stale := etag(enrolled)
	if got := del(enrolled, stale); got != http.StatusServiceUnavailable {
		t.Fatalf("delete with failing revoker: %d, want 503", got)
	}
	c, err := store.GetRay(ctx, h.pool, enrolled, false)
	if err != nil {
		t.Fatalf("ray removed although its certificate is still valid: %v", err)
	}
	if c.AdminState != store.RayRevoked || c.RevocationReason == nil || *c.RevocationReason != "deleted" {
		t.Fatalf("ray after failed delete: state %s reason %v, want revoked/deleted", c.AdminState, c.RevocationReason)
	}
	if ev := lastAuditEvent(t, h.pool, "ray", enrolled); ev.Action != "invoke" {
		t.Fatalf("revocation before delete audited as %q, want invoke", ev.Action)
	}
	// The old ETag no longer matches: the revocation changed the row.
	if got := del(enrolled, stale); got != http.StatusPreconditionFailed {
		t.Fatalf("delete with stale ETag: %d, want 412", got)
	}
	// The retry of an already revoked ray calls WS11 again; its
	// observer changes nothing, so the delete goes through.
	cr.err = nil
	if got := del(enrolled, etag(enrolled)); got != http.StatusNoContent {
		t.Fatalf("delete: %d, want 204", got)
	}
	if !slices.Equal(cr.calls, []string{enrolled, enrolled}) {
		t.Fatalf("certificate revocations %v", cr.calls)
	}
	if !slices.Equal(gr.rays, []string{enrolled}) {
		t.Fatalf("grant revocations %v", gr.rays)
	}
	if _, err := store.GetRay(ctx, h.pool, enrolled, false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ray still present: %v", err)
	}
	if ev := lastAuditEvent(t, h.pool, "ray", enrolled); ev.Action != "delete" {
		t.Fatalf("last audit event %q, want delete", ev.Action)
	}

	// A ray that has connected is revoked explicitly first.
	before := etag(seen)
	if err := store.TouchRaysSeen(ctx, h.pool, []string{seen, "not-a-uuid"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if etag(seen) != before {
		t.Error("last_seen_at changed the ETag")
	}
	if got := del(seen, etag(seen)); got != http.StatusConflict {
		t.Fatalf("delete of a connected ray: %d, want 409", got)
	}
	resp, b := h.do(t, http.MethodPost, "/rays/"+seen+":revoke", "application/json", `{"reason":"decommissioned"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %d %s", resp.StatusCode, b)
	}
	if got := del(seen, etag(seen)); got != http.StatusNoContent {
		t.Fatalf("delete after revoke: %d, want 204", got)
	}
	if !slices.Equal(cr.calls, []string{enrolled, enrolled, seen, seen}) {
		t.Fatalf("certificate revocations %v", cr.calls)
	}
}

// TestTouchRaysSeen proves that last_seen_at follows tunnel reports
// at most once a minute and leaves the row version alone (IF-1 Ray
// last_seen_at).
func TestTouchRaysSeen(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	ctx := context.Background()
	t0 := time.Now().UTC().Truncate(time.Second)
	if err := store.TouchRaysSeen(ctx, h.pool, []string{examplePathID}, t0); err != nil {
		t.Fatal(err)
	}
	if err := store.TouchRaysSeen(ctx, h.pool, []string{examplePathID}, t0.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	c, err := store.GetRay(ctx, h.pool, examplePathID, false)
	if err != nil {
		t.Fatal(err)
	}
	if c.LastSeenAt == nil || !c.LastSeenAt.Equal(t0) {
		t.Fatalf("last_seen_at %v, want %v", c.LastSeenAt, t0)
	}
	if err := store.TouchRaysSeen(ctx, h.pool, []string{examplePathID}, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	c2, err := store.GetRay(ctx, h.pool, examplePathID, false)
	if err != nil {
		t.Fatal(err)
	}
	if !c2.LastSeenAt.Equal(t0.Add(2*time.Minute)) || c2.Version != c.Version {
		t.Fatalf("last_seen_at %v version %d->%d", c2.LastSeenAt, c.Version, c2.Version)
	}
}

// auditEvent is the part of an IF-8 event the ray tests check.
type auditEvent struct {
	Action string `json:"action"`
	Target struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"target"`
}

// lastAuditEvent returns the newest pending audit event about one target.
func lastAuditEvent(t *testing.T, pool *pgxpool.Pool, targetType, id string) auditEvent {
	t.Helper()
	events, err := store.PendingAudit(context.Background(), pool, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(events) - 1; i >= 0; i-- {
		var ev auditEvent
		if err := json.Unmarshal(events[i].EventJSON, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Target.Type == targetType && ev.Target.ID == id {
			return ev
		}
	}
	t.Fatalf("no audit event for %s %s", targetType, id)
	return auditEvent{}
}
