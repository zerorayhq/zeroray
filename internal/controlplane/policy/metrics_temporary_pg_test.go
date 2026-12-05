package policy

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestAccessRequestMetrics_FR_MON_05: every access request and temporary
// grant change is counted once, after its transaction commits
// (zeroray_controlplane_access_requests_total and
// zeroray_controlplane_temporary_grants_total, observability.md section
// 3.4, ADR-0077; FR-MON-05, FR-POL-09, FR-POL-10).
func TestAccessRequestMetrics_FR_MON_05(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	ctx := context.Background()
	m := e.h.svc.metrics
	want := func(vec string, reason string, n float64) {
		t.Helper()
		v := m.accessRequests
		if vec == "grants" {
			v = m.temporaryGrants
		}
		if got := testutil.ToFloat64(v.WithLabelValues(reason)); got != n {
			t.Errorf("%s %s = %v, want %v", vec, reason, got, n)
		}
	}

	rejected := e.mustCreate(t, taAliceTok, time.Hour)
	cancelled := e.mustCreate(t, taBobTok, time.Hour)
	if _, err := e.h.svc.reject(carolCtx, rejected, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ar.CancelAccessRequest(ctx, &edgev1.CancelAccessRequestRequest{SessionToken: taBobTok, Context: reqCtx(), AccessRequestId: cancelled}); err != nil {
		t.Fatal(err)
	}
	// A refused request and a failed second rejection count nothing.
	if _, err := e.h.svc.reject(carolCtx, rejected, nil, nil); opCode(err) != "request_not_pending" {
		t.Fatalf("second reject: %v", err)
	}
	if r := e.create(t, taAliceTok, 10*time.Minute); r.GetRefusal() == edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_UNSPECIFIED {
		t.Fatalf("request outside the duration range not refused: %v", r)
	}
	want("requests", "created", 2)
	want("requests", "rejected", 1)
	want("requests", "cancelled", 1)

	tg := e.mustApprove(t, e.mustCreate(t, taAliceTok, time.Hour))
	if _, err := e.h.svc.revoke(carolCtx, tg.ID, nil, "Incident closed"); err != nil {
		t.Fatal(err)
	}
	want("requests", "approved", 1)
	want("grants", "issued", 1)
	want("grants", "revoked", 1)

	// Bob's request passes its deadline; the expiry job records it.
	e.mustCreate(t, taBobTok, time.Hour)
	e.h.clock.Add(DefaultPendingTimeout)
	if err := e.h.svc.ExpireAccessRequests(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.h.svc.ExpireAccessRequests(ctx); err != nil {
		t.Fatal(err)
	}
	want("requests", "expired", 1)

	// Alice's second grant ends at its not_after.
	tg = e.mustApprove(t, e.mustCreate(t, taAliceTok, time.Hour))
	if _, err := e.owner.Exec(ctx, `UPDATE temporary_grants SET not_before = $2, not_after = $3 WHERE id = $1`,
		tg.ID, e.h.clock.Now().Add(-time.Hour), e.h.clock.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := e.h.svc.ExpireTemporaryGrants(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.h.svc.ExpireTemporaryGrants(ctx); err != nil {
		t.Fatal(err)
	}
	want("requests", "created", 5)
	want("requests", "approved", 2)
	want("grants", "issued", 2)
	want("grants", "expired", 1)
	want("grants", "revoked", 1)
}
