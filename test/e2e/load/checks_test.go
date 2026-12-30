package load

import (
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// fullReport is a complete run at the NFR-PERF-01 sizing that passes every
// check with the default thresholds.
func fullReport(t *testing.T) *Report {
	t.Helper()
	c := Config{Sessions: 1, Apps: 1, Rays: 1, Users: []harness.User{{}}}
	if err := c.defaults(); err != nil {
		t.Fatal(err)
	}
	return &Report{Sessions: SizingSessions, Apps: SizingApps, Rays: SizingRays, Users: 50,
		Duration: 100 * time.Second, Think: time.Second, Scheduled: 50000, Requests: 50000,
		AddedP95: 500 * time.Microsecond, EvaluationP95: 480 * time.Microsecond, DecisionP95: 28 * time.Millisecond,
		Thresholds: c.Thresholds}
}

// check returns the check of the given name.
func check(t *testing.T, r *Report, name string) Check {
	t.Helper()
	for _, c := range r.Checks() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no check %q in %+v", name, r.Checks())
	return Check{}
}

// TestDefaultThresholds_NFR_PERF_03_NFR_PERF_04 checks the default limits
// of ADR-0093: 10 ms for the evaluate phase (NFR-PERF-03) and 50 ms for the
// whole decision (NFR-PERF-04).
func TestDefaultThresholds_NFR_PERF_03_NFR_PERF_04(t *testing.T) {
	th := fullReport(t).Thresholds
	if th.EvaluationP95 != 10*time.Millisecond || th.DecisionP95 != 50*time.Millisecond {
		t.Errorf("thresholds %+v, want evaluation 10ms and decision 50ms", th)
	}
	// Explicit thresholds are kept.
	c := Config{Sessions: 1, Apps: 1, Rays: 1, Users: []harness.User{{}},
		Thresholds: Thresholds{EvaluationP95: 5 * time.Millisecond, DecisionP95: 20 * time.Millisecond}}
	if err := c.defaults(); err != nil {
		t.Fatal(err)
	}
	if c.Thresholds.EvaluationP95 != 5*time.Millisecond || c.Thresholds.DecisionP95 != 20*time.Millisecond {
		t.Errorf("explicit thresholds replaced: %+v", c.Thresholds)
	}
}

// TestEvaluationCheck_NFR_PERF_03 covers the policy evaluation check: the
// p95 of the evaluate phase passes under 10 ms, fails at or over it, and is
// not measured without control plane metrics, which makes the report
// incomplete.
func TestEvaluationCheck_NFR_PERF_03(t *testing.T) {
	r := fullReport(t)
	if c := check(t, r, CheckEvaluation); !c.Pass || c.Skipped || c.Limit != "< 10ms" {
		t.Errorf("0.48 ms: %+v", c)
	}
	if r.Result() != "pass" {
		t.Errorf("complete run: %s\n%s", r.Result(), r.Markdown())
	}
	r.EvaluationP95 = 10 * time.Millisecond
	if c := check(t, r, CheckEvaluation); c.Pass || r.Result() != "fail" {
		t.Errorf("10 ms: %+v, result %s", c, r.Result())
	}
	r.EvaluationP95 = 12 * time.Millisecond
	if c := check(t, r, CheckEvaluation); c.Pass || r.Result() != "fail" ||
		!strings.Contains(r.Markdown(), "| "+CheckEvaluation+" | 12ms ") {
		t.Errorf("12 ms: %+v, result %s\n%s", c, r.Result(), r.Markdown())
	}
	r.EvaluationP95 = -1
	if c := check(t, r, CheckEvaluation); !c.Skipped || r.Result() != "incomplete" || r.Passed() ||
		!strings.Contains(r.Markdown(), "| "+CheckEvaluation+" | n/a | < 10ms | **not measured** (no metrics URL) |") {
		t.Errorf("not measured: %+v, result %s\n%s", c, r.Result(), r.Markdown())
	}
}

// TestDecisionCheck_NFR_PERF_04 covers the whole policy decision check: the
// p95 of the decision duration passes under 50 ms (the 28 ms of the fourth
// three-node run of #409 passes), fails at or over it, and is not measured
// without control plane metrics.
func TestDecisionCheck_NFR_PERF_04(t *testing.T) {
	r := fullReport(t)
	if c := check(t, r, CheckDecision); !c.Pass || c.Skipped || c.Limit != "< 50ms" {
		t.Errorf("28 ms: %+v", c)
	}
	r.DecisionP95 = 50 * time.Millisecond
	if c := check(t, r, CheckDecision); c.Pass || r.Result() != "fail" {
		t.Errorf("50 ms: %+v, result %s", c, r.Result())
	}
	r.DecisionP95 = 94 * time.Millisecond
	if c := check(t, r, CheckDecision); c.Pass || r.Result() != "fail" ||
		!strings.Contains(r.Markdown(), "| "+CheckDecision+" | 94ms ") {
		t.Errorf("94 ms: %+v, result %s\n%s", c, r.Result(), r.Markdown())
	}
	r.DecisionP95 = -1
	if c := check(t, r, CheckDecision); !c.Skipped || r.Result() != "incomplete" || r.Passed() ||
		!strings.Contains(r.Markdown(), "| "+CheckDecision+" | n/a | < 50ms | **not measured** (no metrics URL) |") {
		t.Errorf("not measured: %+v, result %s\n%s", c, r.Result(), r.Markdown())
	}
}

// TestControlPlaneChecksFromMetrics_NFR_PERF_03_NFR_PERF_04 computes both
// checks from two scrapes of the control plane: the evaluate phase of
// zeroray_controlplane_policy_decision_phase_duration_seconds for
// NFR-PERF-03 and zeroray_controlplane_policy_decision_duration_seconds
// for NFR-PERF-04. A decision that is slow outside the evaluate phase fails
// NFR-PERF-04 only.
func TestControlPlaneChecksFromMetrics_NFR_PERF_03_NFR_PERF_04(t *testing.T) {
	const cp = `# TYPE zeroray_controlplane_policy_decision_duration_seconds histogram
zeroray_controlplane_policy_decision_duration_seconds_bucket{le="0.01"} 50
zeroray_controlplane_policy_decision_duration_seconds_bucket{le="0.025"} 80
zeroray_controlplane_policy_decision_duration_seconds_bucket{le="0.05"} 90
zeroray_controlplane_policy_decision_duration_seconds_bucket{le="0.1"} 100
zeroray_controlplane_policy_decision_duration_seconds_bucket{le="+Inf"} 100
zeroray_controlplane_policy_decision_duration_seconds_sum 2
zeroray_controlplane_policy_decision_duration_seconds_count 100
# TYPE zeroray_controlplane_policy_decision_phase_duration_seconds histogram
zeroray_controlplane_policy_decision_phase_duration_seconds_bucket{phase="evaluate",le="0.0005"} 96
zeroray_controlplane_policy_decision_phase_duration_seconds_bucket{phase="evaluate",le="0.001"} 100
zeroray_controlplane_policy_decision_phase_duration_seconds_bucket{phase="evaluate",le="+Inf"} 100
zeroray_controlplane_policy_decision_phase_duration_seconds_sum{phase="evaluate"} 0.04
zeroray_controlplane_policy_decision_phase_duration_seconds_count{phase="evaluate"} 100
zeroray_controlplane_policy_decision_phase_duration_seconds_bucket{phase="persist",le="0.0005"} 0
zeroray_controlplane_policy_decision_phase_duration_seconds_bucket{phase="persist",le="0.001"} 0
zeroray_controlplane_policy_decision_phase_duration_seconds_bucket{phase="persist",le="+Inf"} 100
zeroray_controlplane_policy_decision_phase_duration_seconds_sum{phase="persist"} 1.5
zeroray_controlplane_policy_decision_phase_duration_seconds_count{phase="persist"} 100
`
	before, after := families{}, families{}
	if err := parseInto(after, strings.NewReader(cp)); err != nil {
		t.Fatal(err)
	}
	r := fullReport(t)
	r.controlPlane(before, after)
	// Evaluate: 96 of 100 under 0.5 ms, so p95 is inside the first bucket.
	if r.EvaluationP95 <= 0 || r.EvaluationP95 > 500*time.Microsecond ||
		r.EvaluationBucket != [2]time.Duration{0, 500 * time.Microsecond} {
		t.Errorf("evaluation p95 %s in %v", r.EvaluationP95, r.EvaluationBucket)
	}
	// Decision: rank 95 is halfway into the 50-100 ms bucket.
	if r.DecisionP95 != 75*time.Millisecond {
		t.Errorf("decision p95 %s, want 75ms", r.DecisionP95)
	}
	if !check(t, r, CheckEvaluation).Pass || check(t, r, CheckDecision).Pass || r.Result() != "fail" {
		t.Errorf("want NFR-PERF-03 pass and NFR-PERF-04 fail:\n%s", r.Markdown())
	}
	// The phase table stays informational and lists every phase that moved.
	md := r.Markdown()
	if len(r.DecisionPhases) != 2 || !strings.Contains(md, "Decision phases (informational") ||
		!strings.Contains(md, "| evaluate | ") || !strings.Contains(md, "| persist | ") {
		t.Errorf("phases %+v\n%s", r.DecisionPhases, md)
	}
	// A control plane without the phase histogram leaves NFR-PERF-03 not
	// measured rather than passed (here the result is fail because the
	// decision check fails too).
	only := families{}
	if err := parseInto(only, strings.NewReader(strings.SplitN(cp, "# TYPE zeroray_controlplane_policy_decision_phase", 2)[0])); err != nil {
		t.Fatal(err)
	}
	r = fullReport(t)
	r.controlPlane(families{}, only)
	if !check(t, r, CheckEvaluation).Skipped || r.Passed() {
		t.Errorf("without the phase histogram: %s\n%s", r.Result(), r.Markdown())
	}
	t.Log("\n" + md)
}
