package load

import (
	"math"
	"strings"
	"testing"
	"time"
)

const exposition = `# HELP zeroray_dataplane_http_request_duration_seconds Added proxy latency.
# TYPE zeroray_dataplane_http_request_duration_seconds histogram
zeroray_dataplane_http_request_duration_seconds_bucket{le="0.005"} %d
zeroray_dataplane_http_request_duration_seconds_bucket{le="0.01"} %d
zeroray_dataplane_http_request_duration_seconds_bucket{le="0.025"} %d
zeroray_dataplane_http_request_duration_seconds_bucket{le="+Inf"} %d
zeroray_dataplane_http_request_duration_seconds_sum 1
zeroray_dataplane_http_request_duration_seconds_count %d
# TYPE other_total counter
other_total 3
`

func expo(b1, b2, b3, inf uint64) string {
	s := exposition
	for _, v := range []uint64{b1, b2, b3, inf, inf} {
		s = strings.Replace(s, "%d", itoa(v), 1)
	}
	return s
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	return string(b)
}

func TestHistogramDeltaAndQuantile(t *testing.T) {
	before, after := families{}, families{}
	// Two replicas before and after: the sums are compared.
	for _, e := range []string{expo(10, 10, 10, 10), expo(0, 0, 0, 0)} {
		if err := parseInto(before, strings.NewReader(e)); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []string{expo(60, 100, 110, 110), expo(50, 100, 100, 100)} {
		if err := parseInto(after, strings.NewReader(e)); err != nil {
			t.Fatal(err)
		}
	}
	d := after.delta(before, MetricAddedLatency)
	// Delta: 100 below 5 ms, 190 below 10 ms, 200 below 25 ms, 200 in total.
	if d[0.005] != 100 || d[0.01] != 190 || d[0.025] != 200 || d[math.Inf(1)] != 200 {
		t.Fatalf("delta %v", d)
	}
	// p95 = rank 190, the upper edge of the 5-10 ms bucket.
	if got := quantile(d, 0.95); got != 10*time.Millisecond {
		t.Errorf("p95 %s, want 10ms", got)
	}
	// p50 = rank 100, the upper edge of the first bucket.
	if got := quantile(d, 0.50); got != 5*time.Millisecond {
		t.Errorf("p50 %s, want 5ms", got)
	}
	// p97.5 = rank 195, halfway into the 10-25 ms bucket.
	if got, b := quantileBucket(d, 0.975); got != 17500*time.Microsecond || b != [2]time.Duration{10 * time.Millisecond, 25 * time.Millisecond} {
		t.Errorf("p97.5 %s in bucket %v, want 17.5ms in 10ms to 25ms", got, b)
	}
	if got := quantile(histogram{}, 0.95); got != -1 {
		t.Errorf("empty histogram: %s, want -1", got)
	}
	if got := quantile(after.delta(after, MetricAddedLatency), 0.95); got != -1 {
		t.Errorf("unchanged histogram: %s, want -1", got)
	}
	// A restarted replica (counts below the earlier scrape) is clamped.
	if d := before.delta(after, MetricAddedLatency); d[0.005] != 0 {
		t.Errorf("reset not clamped: %v", d)
	}
}

func TestQuantileInInfBucket(t *testing.T) {
	h := histogram{0.01: 1, math.Inf(1): 10}
	if got := quantile(h, 0.95); got != 10*time.Millisecond {
		t.Errorf("got %s, want the highest finite bound", got)
	}
}

// TestDecisionPhasesReported_NFR_PERF_03 covers ADR-0090 decision 3: the
// report shows the p95 of each decision phase from the phase-labelled
// histogram, per phase and summed over replicas, as informational lines
// that do not change the result.
func TestDecisionPhasesReported_NFR_PERF_03(t *testing.T) {
	const phases = `# TYPE zeroray_controlplane_policy_decision_phase_duration_seconds histogram
zeroray_controlplane_policy_decision_phase_duration_seconds_bucket{phase="session",le="0.001"} 90
zeroray_controlplane_policy_decision_phase_duration_seconds_bucket{phase="session",le="0.0025"} 100
zeroray_controlplane_policy_decision_phase_duration_seconds_bucket{phase="session",le="+Inf"} 100
zeroray_controlplane_policy_decision_phase_duration_seconds_sum{phase="session"} 0.1
zeroray_controlplane_policy_decision_phase_duration_seconds_count{phase="session"} 100
zeroray_controlplane_policy_decision_phase_duration_seconds_bucket{phase="persist",le="0.001"} 0
zeroray_controlplane_policy_decision_phase_duration_seconds_bucket{phase="persist",le="0.0025"} 10
zeroray_controlplane_policy_decision_phase_duration_seconds_bucket{phase="persist",le="0.005"} 100
zeroray_controlplane_policy_decision_phase_duration_seconds_bucket{phase="persist",le="+Inf"} 100
zeroray_controlplane_policy_decision_phase_duration_seconds_sum{phase="persist"} 0.4
zeroray_controlplane_policy_decision_phase_duration_seconds_count{phase="persist"} 100
`
	before, after := families{}, families{}
	// Two replicas: the counts add up.
	for range 2 {
		if err := parseInto(after, strings.NewReader(phases)); err != nil {
			t.Fatal(err)
		}
	}
	got := decisionPhases(before, after)
	if len(got) != 2 || got[0].Phase != "session" || got[1].Phase != "persist" {
		t.Fatalf("phases %+v, want session and persist in that order", got)
	}
	if got[0].Samples != 200 || got[0].Bucket != [2]time.Duration{time.Millisecond, 2500 * time.Microsecond} {
		t.Errorf("session %+v", got[0])
	}
	if got[1].Bucket != [2]time.Duration{2500 * time.Microsecond, 5 * time.Millisecond} {
		t.Errorf("persist %+v", got[1])
	}
	r := &Report{Sessions: SizingSessions, Apps: SizingApps, Rays: SizingRays, Users: 50,
		Duration: 100 * time.Second, Think: time.Second, Scheduled: 50000, Requests: 50000,
		AddedP95: 12 * time.Millisecond, EvaluationP95: time.Millisecond, DecisionP95: 3 * time.Millisecond, DecisionPhases: got,
		Thresholds: Thresholds{MaxErrorRate: 0.001, AddedLatencyP95: 20 * time.Millisecond,
			EvaluationP95: 10 * time.Millisecond, DecisionP95: 50 * time.Millisecond}}
	md := r.Markdown()
	if r.Result() != "pass" || !strings.Contains(md, "Decision phases (informational") ||
		!strings.Contains(md, "| persist | ") {
		t.Errorf("report %s:\n%s", r.Result(), md)
	}
	t.Log("\n" + md)
}
