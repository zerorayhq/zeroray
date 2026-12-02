package pki

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminaudit"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// outboxEvents reads the data plane admin events from the Admin API audit
// outbox (ADR-0016, ADR-0054) without changing it, and returns a recorder
// that validated them against IF-8.
func outboxEvents(t *testing.T, e *env) *auditRecorder {
	t.Helper()
	rows, err := e.db.Query(e.ctx, `SELECT event_id, event_json FROM audit_outbox
		WHERE convert_from(event_json, 'UTF8')::jsonb -> 'target' ->> 'type' = 'dataplane' ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	var recs []*commonv1.AuditRecord
	for rows.Next() {
		var id string
		var js []byte
		if err := rows.Scan(&id, &js); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, &commonv1.AuditRecord{EventId: id, EventJson: js})
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rec := newAuditRecorder(t)
	if err := rec.Append(e.ctx, recs); err != nil {
		t.Fatal(err)
	}
	return rec
}

func dataPlaneProblemCode(err error) string {
	var pe *problem.Error
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// fakeLinkCloser records CloseDataPlaneLinks calls (WS1's edge link
// closer, contracts.DataPlaneLinkCloser).
type fakeLinkCloser struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (f *fakeLinkCloser) CloseDataPlaneLinks(_ context.Context, replica string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, replica)
	return 1, f.err
}

// fakeDataPlaneStatus is WS1's edge link view.
type fakeDataPlaneStatus struct {
	m   map[string]DataPlaneRuntime
	err error
}

func (f *fakeDataPlaneStatus) DataPlaneStatus(_ context.Context, names []string) (map[string]DataPlaneRuntime, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := map[string]DataPlaneRuntime{}
	for _, n := range names {
		if r, ok := f.m[n]; ok {
			out[n] = r
		}
	}
	return out, nil
}

func adminCtx(e *env) context.Context {
	return contracts.WithPrincipal(e.ctx, contracts.Principal{ID: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a01", Name: "admin@example.com",
		Roles: []adminapi.PrincipalRoles{adminapi.PrincipalRolesSystemAdministrator}})
}

func joinDataPlane(t *testing.T, e *env, secret, name string) uuid.UUID {
	t.Helper()
	r, err := e.s.Join(e.ctx, joinRequest(secret, name, newRayKeys(t)), "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	return r.DataplaneId
}

func getDP(t *testing.T, e *env, id uuid.UUID) adminapi.DataPlane {
	t.Helper()
	r, err := e.s.AdminHandlers().GetDataPlane(adminCtx(e), adminapi.GetDataPlaneRequestObject{Id: id})
	if err != nil {
		t.Fatal(err)
	}
	return r.(adminapi.GetDataPlane200JSONResponse).Body
}

// TestDataPlanesAdminArea covers the IF-1 area "Data planes" (ADR-0049,
// issue #128, section 8.4; NFR-SEC-03 a compromised data plane is cut off,
// FR-ADM-02 audited administration): listing and reading replicas with
// their certificate and edge links, revocation (trust bundle, revision,
// edge link closer, admin.invoke, idempotent), refused rejoin of a revoked
// name, and deletion of revoked or expired records (admin.delete), which
// frees the name and keeps the revoked serials listed.
func TestDataPlanesAdminArea(t *testing.T) {
	closer := &fakeLinkCloser{}
	since := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	status := &fakeDataPlaneStatus{m: map[string]DataPlaneRuntime{
		"dataplane-0": {LastSeen: &since, Links: []DataPlaneEdgeLink{{ControlPlaneReplica: "controlplane-0", ConnectedSince: since}}},
	}}
	e := newEnv(t, func(c *Config, d *Deps) {
		c.ComponentCertLifetime = time.Hour
		d.LinkCloser = closer
		d.DataPlaneStatus = status
	})
	ctx := adminCtx(e)
	h := e.s.AdminHandlers()
	tok, secret := mustToken(t, e, TokenKindDataPlane, nil, 24*time.Hour)
	id0 := joinDataPlane(t, e, secret, "dataplane-0")
	id1 := joinDataPlane(t, e, secret, "dataplane-1")

	lr, err := h.ListDataPlanes(ctx, adminapi.ListDataPlanesRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	list := lr.(adminapi.ListDataPlanes200JSONResponse)
	if len(list.Items) != 2 || list.NextCursor != nil || *list.Items[0].Id != id1 {
		t.Fatalf("list: %+v", list)
	}
	dp0 := getDP(t, e, id0)
	if *dp0.Name != "dataplane-0" || *dp0.SpiffeId != "spiffe://zeroray/dataplane/dataplane-0" || *dp0.State != adminapi.DataPlaneStateOnline ||
		dp0.JoinTokenId == nil || *dp0.JoinTokenId != tok.ID || dp0.LastSeenAt == nil || len(*dp0.EdgeLinks) != 1 ||
		(*dp0.EdgeLinks)[0].ControlplaneReplica != "controlplane-0" || dp0.RevokedAt != nil || dp0.Certificate == nil || dp0.Certificate.Serial == "" {
		t.Fatalf("dataplane-0: %+v", dp0)
	}
	if want := dp0.Certificate.NotAfter.Add(-time.Hour / 3); dp0.Certificate.RenewAfter.Sub(want).Abs() > 2*clockSkew {
		t.Fatalf("renew_after %s, want about %s", dp0.Certificate.RenewAfter, want)
	}
	if dp1 := getDP(t, e, id1); *dp1.State != adminapi.DataPlaneStateOffline || len(*dp1.EdgeLinks) != 0 || dp1.LastSeenAt != nil {
		t.Fatalf("dataplane-1 without links: %+v", dp1)
	}
	if _, err := h.GetDataPlane(ctx, adminapi.GetDataPlaneRequestObject{Id: uuid.Must(uuid.NewV7())}); problem.KindOf(err) != problem.KindNotFound {
		t.Fatalf("unknown ID: %v", err)
	}

	// An active replica cannot be deleted; If-Match is required and checked.
	if r, err := h.DeleteDataPlane(ctx, adminapi.DeleteDataPlaneRequestObject{Id: id0}); err != nil {
		t.Fatal(err)
	} else if _, ok := r.(adminapi.DeleteDataPlane428ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("delete without If-Match: %T", r)
	}
	if _, err := h.DeleteDataPlane(ctx, adminapi.DeleteDataPlaneRequestObject{Id: id0, Params: adminapi.DeleteDataPlaneParams{IfMatch: `"stale"`}}); problem.KindOf(err) != problem.KindPreconditionFailed {
		t.Fatalf("delete with a stale If-Match: %v", err)
	}
	if _, err := h.DeleteDataPlane(ctx, adminapi.DeleteDataPlaneRequestObject{Id: id0, Params: adminapi.DeleteDataPlaneParams{IfMatch: *dp0.Etag}}); dataPlaneProblemCode(err) != "dataplane_active" {
		t.Fatalf("delete an active replica: %v", err)
	}

	// Revocation.
	stale := `"stale"`
	reason := &adminapi.RevokeDataPlaneJSONRequestBody{Reason: "Replica host compromised"}
	if _, err := h.RevokeDataPlane(ctx, adminapi.RevokeDataPlaneRequestObject{Id: id0, Params: adminapi.RevokeDataPlaneParams{IfMatch: &stale}, Body: reason}); problem.KindOf(err) != problem.KindPreconditionFailed {
		t.Fatalf("revoke with a stale If-Match: %v", err)
	}
	if _, err := h.RevokeDataPlane(ctx, adminapi.RevokeDataPlaneRequestObject{Id: id0, Body: &adminapi.RevokeDataPlaneJSONRequestBody{}}); problem.KindOf(err) != problem.KindInvalidArgument {
		t.Fatalf("revoke without a reason: %v", err)
	}
	revisions := e.notify.count()
	rr, err := h.RevokeDataPlane(ctx, adminapi.RevokeDataPlaneRequestObject{Id: id0, Params: adminapi.RevokeDataPlaneParams{IfMatch: dp0.Etag}, Body: reason})
	if err != nil {
		t.Fatal(err)
	}
	revoked := rr.(adminapi.RevokeDataPlane200JSONResponse).Body
	if *revoked.State != adminapi.DataPlaneStateRevoked || revoked.RevokedAt == nil || *revoked.RevocationReason != "Replica host compromised" || *revoked.Etag == *dp0.Etag {
		t.Fatalf("revoked: %+v", revoked)
	}
	if e.notify.count() != revisions+1 {
		t.Fatal("revocation did not publish one revision")
	}
	if !slices.Equal(closer.calls, []string{"dataplane-0"}) {
		t.Fatalf("link closer calls %v", closer.calls)
	}
	tb, err := e.s.TrustBundle(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(tb.RevokedCertificateSerials, dp0.Certificate.Serial) {
		t.Fatal("revoked serial not in the trust bundle")
	}
	if names, err := e.s.RevokedDataPlanes(e.ctx); err != nil || !slices.Equal(names, []string{"dataplane-0"}) {
		t.Fatalf("revoked data planes %v %v", names, err)
	}
	invokes := outboxEvents(t, e).find("invoke", "success")
	if len(invokes) != 1 {
		t.Fatalf("%d admin.invoke events", len(invokes))
	}
	ev := invokes[0]
	target, _ := ev["target"].(map[string]any)
	details, _ := ev["details"].(map[string]any)
	actor, _ := ev["actor"].(map[string]any)
	if ev["class"] != "admin" || target["type"] != "dataplane" || target["id"] != id0.String() || details["operation"] != "revoke" ||
		details["reason"] != "Replica host compromised" || actor["type"] != "admin" || actor["name"] != "admin@example.com" {
		t.Fatalf("admin.invoke event %v", ev)
	}

	// Idempotent: the same record, no second revision or audit event; the
	// links are closed again.
	rr, err = h.RevokeDataPlane(ctx, adminapi.RevokeDataPlaneRequestObject{Id: id0, Body: &adminapi.RevokeDataPlaneJSONRequestBody{Reason: "again"}})
	if err != nil {
		t.Fatal(err)
	}
	if again := rr.(adminapi.RevokeDataPlane200JSONResponse).Body; *again.Etag != *revoked.Etag || *again.RevocationReason != "Replica host compromised" {
		t.Fatalf("repeated revoke changed the record: %+v", again)
	}
	if e.notify.count() != revisions+1 || len(outboxEvents(t, e).find("invoke", "success")) != 1 || len(closer.calls) != 2 {
		t.Fatal("repeated revoke published, audited or skipped the closer")
	}

	// The name is refused at join, whatever the token; an invalid token
	// is refused as such before the name is looked at.
	if _, err := e.s.Join(e.ctx, joinRequest("oset_invalid", "dataplane-0", newRayKeys(t)), "198.51.100.7"); problem.KindOf(err) != problem.KindUnauthenticated || dataPlaneProblemCode(err) != "invalid_token" {
		t.Fatalf("invalid token on a revoked name: %v, want 401 invalid_token", err)
	}
	_, fresh := mustToken(t, e, TokenKindDataPlane, nil, time.Hour)
	if _, err := e.s.Join(e.ctx, joinRequest(fresh, "dataplane-0", newRayKeys(t)), "198.51.100.7"); dataPlaneProblemCode(err) != "replica_revoked" || problem.KindOf(err) != problem.KindPermissionDenied {
		t.Fatalf("join of a revoked name: %v", err)
	}

	// Deleting the revoked record frees the name; its serials stay revoked.
	if _, err := h.DeleteDataPlane(ctx, adminapi.DeleteDataPlaneRequestObject{Id: id0, Params: adminapi.DeleteDataPlaneParams{IfMatch: *revoked.Etag}}); err != nil {
		t.Fatal(err)
	}
	deletes := outboxEvents(t, e).find("delete", "success")
	if len(deletes) != 1 {
		t.Fatalf("%d admin.delete events", len(deletes))
	}
	if _, err := h.GetDataPlane(ctx, adminapi.GetDataPlaneRequestObject{Id: id0}); problem.KindOf(err) != problem.KindNotFound {
		t.Fatalf("deleted record: %v", err)
	}
	if names, err := e.s.RevokedDataPlanes(e.ctx); err != nil || len(names) != 0 {
		t.Fatalf("revoked data planes after delete %v %v", names, err)
	}
	if tb, err = e.s.TrustBundle(e.ctx); err != nil || !slices.Contains(tb.RevokedCertificateSerials, dp0.Certificate.Serial) {
		t.Fatalf("deleted record's serial left the trust bundle: %v", err)
	}
	id0b := joinDataPlane(t, e, fresh, "dataplane-0")
	if id0b == id0 {
		t.Fatal("rejoin reused the deleted record")
	}
	if dp := getDP(t, e, id0b); *dp.State == adminapi.DataPlaneStateRevoked || dp.RevokedAt != nil {
		t.Fatalf("rejoined replica: %+v", dp)
	}

	// A replica whose certificate expired can be deleted without revoking.
	e.clock.Add(time.Hour + time.Minute)
	dp1 := getDP(t, e, id1)
	if _, err := h.DeleteDataPlane(ctx, adminapi.DeleteDataPlaneRequestObject{Id: id1, Params: adminapi.DeleteDataPlaneParams{IfMatch: *dp1.Etag}}); err != nil {
		t.Fatalf("delete an expired replica: %v", err)
	}
}

// TestDataPlanesDegradedDependencies covers a failing edge link closer and
// a failing status source (section 8.4, ADR-0049 decision 3): revocation
// still succeeds and is enforced by the next edge link check (ADR-0052),
// and replicas are listed as offline.
func TestDataPlanesDegradedDependencies(t *testing.T) {
	closer := &fakeLinkCloser{err: errors.New("dialer stopped")}
	e := newEnv(t, func(_ *Config, d *Deps) {
		d.LinkCloser = closer
		d.DataPlaneStatus = &fakeDataPlaneStatus{err: errors.New("status unavailable")}
	})
	_, secret := mustToken(t, e, TokenKindDataPlane, nil, 24*time.Hour)
	id := joinDataPlane(t, e, secret, "dataplane-0")
	if dp := getDP(t, e, id); *dp.State != adminapi.DataPlaneStateOffline {
		t.Fatalf("state with a failing status source: %s", *dp.State)
	}
	rr, err := e.s.AdminHandlers().RevokeDataPlane(adminCtx(e), adminapi.RevokeDataPlaneRequestObject{Id: id, Body: &adminapi.RevokeDataPlaneJSONRequestBody{Reason: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	if *rr.(adminapi.RevokeDataPlane200JSONResponse).Body.State != adminapi.DataPlaneStateRevoked || len(closer.calls) != 1 {
		t.Fatal("revocation with a failing closer")
	}
}

// TestDataPlanesAuditInTransaction covers FR-AUD-02 for the area: when the
// audit event cannot be written, neither revoke nor delete takes effect,
// and nothing is published or closed (ADR-0049 decision 2).
func TestDataPlanesAuditInTransaction(t *testing.T) {
	closer := &fakeLinkCloser{}
	e := newEnv(t, func(_ *Config, d *Deps) { d.LinkCloser = closer })
	_, secret := mustToken(t, e, TokenKindDataPlane, nil, 24*time.Hour)
	id := joinDataPlane(t, e, secret, "dataplane-0")
	h := e.s.AdminHandlers()
	ctx := adminCtx(e)
	outboxDown := errors.New("audit outbox unavailable")
	e.s.auditOutbox = func(context.Context, pgx.Tx, adminaudit.Event) error { return outboxDown }

	revisions := e.notify.count()
	if _, err := h.RevokeDataPlane(ctx, adminapi.RevokeDataPlaneRequestObject{Id: id, Body: &adminapi.RevokeDataPlaneJSONRequestBody{Reason: "test"}}); !errors.Is(err, outboxDown) {
		t.Fatalf("revoke without audit: %v", err)
	}
	if dp := getDP(t, e, id); dp.RevokedAt != nil {
		t.Fatal("revocation committed without its audit event")
	}
	tb, err := e.s.TrustBundle(e.ctx)
	if err != nil || len(tb.RevokedCertificateSerials) != 0 || e.notify.count() != revisions || len(closer.calls) != 0 {
		t.Fatalf("failed revoke had effects: serials %v, revisions %d, closer %v, %v", tb.GetRevokedCertificateSerials(), e.notify.count()-revisions, closer.calls, err)
	}

	e.s.auditOutbox = nil
	rr, err := h.RevokeDataPlane(ctx, adminapi.RevokeDataPlaneRequestObject{Id: id, Body: &adminapi.RevokeDataPlaneJSONRequestBody{Reason: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	etag := *rr.(adminapi.RevokeDataPlane200JSONResponse).Body.Etag
	e.s.auditOutbox = func(context.Context, pgx.Tx, adminaudit.Event) error { return outboxDown }
	if _, err := h.DeleteDataPlane(ctx, adminapi.DeleteDataPlaneRequestObject{Id: id, Params: adminapi.DeleteDataPlaneParams{IfMatch: etag}}); !errors.Is(err, outboxDown) {
		t.Fatalf("delete without audit: %v", err)
	}
	getDP(t, e, id) // still there
}
