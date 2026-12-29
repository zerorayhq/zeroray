package policy

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	platformmetrics "github.com/zerorayhq/zeroray/internal/platform/metrics"
)

// TestMetricsUseControlPlaneSet: the service updates the policy engine
// metrics of the control plane set that WS10 defines (internal/platform/
// metrics, observability.md section 3.4) and registers nothing itself
// (FR-MON-02).
func TestMetricsUseControlPlaneSet(t *testing.T) {
	reg := prometheus.NewRegistry()
	cp := platformmetrics.NewControlPlane(reg)
	h := newHarnessWith(t, nil, func(c *Config) { c.Metrics = cp })
	h.seedExamples(t)
	authorize(t, edgev1.NewAccessServiceClient(serve(t, h)), exToken, exApp)
	if err := h.svc.Revoker().RevokeSession(context.Background(), exampleSession(t).SessionId, "logout"); err != nil {
		t.Fatal(err)
	}
	h.svc.webhooks.count(newAppID(), true)
	if n := testutil.ToFloat64(cp.GrantsIssued); n != 1 {
		t.Errorf("grants issued %v, want 1", n)
	}
	if n := testutil.ToFloat64(cp.PolicyDecisions.WithLabelValues("allow")); n != 1 {
		t.Errorf("allowed decisions %v, want 1", n)
	}
	if n := testutil.CollectAndCount(cp.Revocations); n != 1 {
		t.Errorf("revocation series %d, want 1", n)
	}
	if n := testutil.CollectAndCount(cp.WebhookCalls); n != 1 {
		t.Errorf("webhook call series %d, want 1", n)
	}
	known := map[string]bool{}
	for _, d := range cp.Definitions() {
		known[d.Name] = true
	}
	after, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range after {
		if !known[mf.GetName()] {
			t.Errorf("metric %s is not part of the control plane set", mf.GetName())
		}
	}
}

// TestMetricsCount: decisions by outcome, grants, revocations by reason
// where they are committed (also with a policy change), and webhook calls
// by outcome (observability.md section 3.4; FR-POL-05, FR-POL-07).
func TestMetricsCount(t *testing.T) {
	h := newWebhookHarness(t, "")
	m := h.svc.pdp.metrics
	if !pending(h.authorize(t)) {
		t.Fatal("first decision not pending")
	}
	if d := h.waitDecision(t, 3*time.Second); d.GetGrant() == nil {
		t.Fatalf("decision after allow: %v", d)
	}
	if n := testutil.ToFloat64(m.decisions.WithLabelValues("pending")); n < 1 {
		t.Errorf("pending decisions %v", n)
	}
	if n := testutil.ToFloat64(m.decisions.WithLabelValues("allow")); n != 1 {
		t.Errorf("allowed decisions %v, want 1", n)
	}
	if n := testutil.ToFloat64(m.grantsIssued); n != 1 {
		t.Errorf("grants issued %v, want 1", n)
	}
	if n := testutil.CollectAndCount(m.decisionDuration); n != 1 {
		t.Errorf("duration histogram series %d", n)
	}
	if n := testutil.ToFloat64(m.webhookCalls.WithLabelValues(h.endpoint, "success")); n != 1 {
		t.Errorf("successful webhook calls %v, want 1", n)
	}

	// A policy change commits one revocation per affected application.
	a, err := h.apps.GetApplication(context.Background(), h.app)
	if err != nil {
		t.Fatal(err)
	}
	setDocument(t, h.harness, a.PolicyId.String(), groupRule("grp-admins"))
	if n := testutil.ToFloat64(m.revocations.WithLabelValues("policy_changed")); n != 1 {
		t.Errorf("policy_changed revocations %v, want 1", n)
	}
	if d := h.authorize(t); d.GetDenial() == nil || pending(d) {
		t.Fatalf("decision after change: %v", d)
	}
	if n := testutil.ToFloat64(m.decisions.WithLabelValues("deny")); n != 1 {
		t.Errorf("denied decisions %v, want 1", n)
	}
	// FR-MON-05: the denial is counted by its IF-2 deny reason, and the
	// webhook's allow verdict by endpoint (ADR-0077).
	if n := testutil.ToFloat64(m.denials.WithLabelValues("policy_denied")); n != 1 {
		t.Errorf("policy_denied denials %v, want 1", n)
	}
	if n := testutil.ToFloat64(m.denials.WithLabelValues("pending")); n != 0 {
		t.Errorf("pending counted as a denial: %v", n)
	}
	if n := testutil.ToFloat64(m.webhookVerdicts.WithLabelValues(h.endpoint, "allow")); n != 1 {
		t.Errorf("allow verdicts %v, want 1", n)
	}
	if err := h.svc.Revoker().RevokeSession(context.Background(), whSession, "session_terminated"); err != nil {
		t.Fatal(err)
	}
	if n := testutil.ToFloat64(m.revocations.WithLabelValues("session_terminated")); n != 1 {
		t.Errorf("session_terminated revocations %v, want 1", n)
	}
}

// setDocument replaces a policy document through the Admin API.
func setDocument(t *testing.T, h *harness, id, root string) {
	t.Helper()
	g, err := h.svc.AdminHandlers().GetPolicy(adminCtx, adminapi.GetPolicyRequestObject{Id: uuid.MustParse(id)})
	if err != nil {
		t.Fatal(err)
	}
	var doc adminapi.PolicyDocument
	if err := json.Unmarshal([]byte(`{"schema":"zeroray.policy/v1","root":`+root+`}`), &doc); err != nil {
		t.Fatal(err)
	}
	r, err := h.svc.AdminHandlers().UpdatePolicy(adminCtx, adminapi.UpdatePolicyRequestObject{
		Id: uuid.MustParse(id), Params: adminapi.UpdatePolicyParams{IfMatch: *g.(adminapi.GetPolicy200JSONResponse).Body.Etag},
		Body: &adminapi.PolicyUpdate{Document: &doc},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.(adminapi.UpdatePolicy200JSONResponse); !ok {
		t.Fatalf("update %s: %+v", id, r)
	}
}

// TestDecisionPhaseMetrics_NFR_PERF_03 covers ADR-0090 decision 3: every
// recorded decision observes the phases it ran once each in
// zeroray_controlplane_policy_decision_phase_duration_seconds, so a load
// run shows where decision time goes (NFR-PERF-03). An allow runs session,
// read, evaluate, sign and persist; a renewal also reads the previous grant.
func TestDecisionPhaseMetrics_NFR_PERF_03(t *testing.T) {
	cp := platformmetrics.NewControlPlane(prometheus.NewRegistry())
	h := newHarnessWith(t, nil, func(c *Config) { c.Metrics = cp })
	h.seedExamples(t)
	c := edgev1.NewAccessServiceClient(serve(t, h))
	if authorize(t, c, exToken, exApp).GetGrant() == nil {
		t.Fatal("authorize denied")
	}
	count := func(phase string) uint64 {
		var m dto.Metric
		if err := cp.PolicyDecisionPhase.WithLabelValues(phase).(prometheus.Histogram).Write(&m); err != nil {
			t.Fatal(err)
		}
		return m.GetHistogram().GetSampleCount()
	}
	want := map[string]uint64{"session": 1, "read": 1, "evaluate": 1, "previous_grant": 0, "sign": 1, "persist": 1}
	for _, ph := range platformmetrics.DecisionPhases {
		if got := count(ph); got != want[ph] {
			t.Errorf("after Authorize: phase %s observed %d times, want %d", ph, got, want[ph])
		}
	}
	r, err := c.RenewGrant(context.Background(), &edgev1.RenewGrantRequest{
		SessionToken: exToken, ApplicationId: exApp, PreviousJti: exPrevJTI, Context: reqCtx()})
	if err != nil || r.GetDecision().GetGrant() == nil {
		t.Fatalf("renewal: %v %v", r, err)
	}
	for _, ph := range platformmetrics.DecisionPhases {
		if got := count(ph); got != want[ph]+1 {
			t.Errorf("after RenewGrant: phase %s observed %d times, want %d", ph, got, want[ph]+1)
		}
	}
	if n := testutil.CollectAndCount(cp.PolicyDecisionTime); n != 1 {
		t.Errorf("decision duration series %d", n)
	}
}
