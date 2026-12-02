package edge_test

import (
	"net/http"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

func withMetrics(reg *prometheus.Registry) harnessOption {
	return withOptions(func(o *edge.Options) { o.Metrics = reg })
}

// TestDataPlaneRequestMetrics covers FR-MON-02, NFR-PERF-02 and #139: a
// proxied request is counted by status in http_requests_total, its added
// latency is observed once, and its tunnel stream is counted in
// streams_open while open.
func TestDataPlaneRequestMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	h := newHarness(t, withMetrics(reg))
	h.tunnels.backends[crmID] = echoBackend("crm")
	c := h.client(false)
	login(c, aliceToken)
	resp, body := get(t, c, "https://"+crmHost+"/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	dm := h.edge.Metrics()
	if n := testutil.ToFloat64(dm.HTTPRequests.WithLabelValues("http", "200")); n < 1 {
		t.Fatalf("http_requests_total{protocol=http,code=200} = %v, want at least 1", n)
	}
	if n := testutil.CollectAndCount(dm.HTTPRequestDuration); n != 1 {
		t.Fatalf("%d duration series", n)
	}
	m, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var count uint64
	for _, mf := range m {
		if mf.GetName() == "zeroray_dataplane_http_request_duration_seconds" {
			count = mf.GetMetric()[0].GetHistogram().GetSampleCount()
		}
	}
	if count != 1 {
		t.Fatalf("added latency observed %d times for one proxied request, want 1", count)
	}
	// The pooled keep-alive stream stays open after the response.
	if n := testutil.ToFloat64(dm.StreamsOpen.WithLabelValues("tcp")); n != 1 {
		t.Fatalf("streams_open{stream_type=tcp} = %v, want 1", n)
	}
	get(t, c, "https://"+portalHost+"/api/portal/v1/nope")
	if n := testutil.ToFloat64(dm.HTTPRequests.WithLabelValues("http", "404")); n != 1 {
		t.Fatalf("http_requests_total{code=404} = %v, want 1 for the portal 404", n)
	}
}

// TestDataPlaneStreamRejectMetric covers FR-MON-02 and #139: a
// StreamReject answer is counted by its code.
func TestDataPlaneStreamRejectMetric(t *testing.T) {
	reg := prometheus.NewRegistry()
	h := newHarness(t, withMetrics(reg))
	h.tunnels.reject = &tunnelv1.StreamReject{Code: tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_TARGET_UNREACHABLE}
	c := h.client(false)
	login(c, aliceToken)
	if resp, body := get(t, c, "https://"+crmHost+"/"); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	dm := h.edge.Metrics()
	if n := testutil.ToFloat64(dm.StreamRejects.WithLabelValues("target_unreachable")); n < 1 {
		t.Fatalf("stream_rejects_total{reason=target_unreachable} = %v", n)
	}
	if n := testutil.ToFloat64(dm.StreamsOpen.WithLabelValues("tcp")); n != 0 {
		t.Fatalf("streams_open{tcp} = %v after a reject, want 0", n)
	}
	if n := testutil.ToFloat64(dm.HTTPRequests.WithLabelValues("http", "502")); n != 1 {
		t.Fatalf("http_requests_total{code=502} = %v, want 1", n)
	}
}
