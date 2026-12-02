package telemetry

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestName(t *testing.T) {
	if got := Name("dataplane", "http_requests", "total"); got != "zeroray_dataplane_http_requests_total" {
		t.Fatalf("got %s", got)
	}
	if got := Name("ray", "build_info", ""); got != "zeroray_ray_build_info" {
		t.Fatalf("got %s", got)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic for invalid part")
		}
	}()
	Name("Data-Plane", "x", "")
}

// TestHandlerServesPrometheusText covers the Prometheus metrics endpoint
// (FR-MON-02).
func TestHandlerServesPrometheusText(t *testing.T) {
	r := NewRegistry("controlplane", BuildInfo{Version: "v0.0.0-test", Revision: "abc"})
	c := prometheus.NewCounter(prometheus.CounterOpts{Name: r.Name("test_events", "total"), Help: "test"})
	r.MustRegister(c)
	c.Inc()

	srv := httptest.NewServer(r.Handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("content type %q", resp.Header.Get("Content-Type"))
	}
	for _, want := range []string{
		`zeroray_controlplane_build_info{goversion=`,
		`version="v0.0.0-test"`,
		"zeroray_controlplane_test_events_total 1",
		"go_goroutines",
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("metrics output lacks %q", want)
		}
	}
	// FR-MON-02: no handler-internal promhttp_ series (observability.md 3.1).
	for i := 0; i < 2; i++ { // the second scrape would show handler metrics registered by the first
		resp, err := http.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if strings.Contains(string(body), "promhttp_") {
			t.Fatalf("metrics output exposes promhttp_ series:\n%s", body)
		}
	}
}

type failingCollector struct{ desc *prometheus.Desc }

func (c failingCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }
func (c failingCollector) Collect(ch chan<- prometheus.Metric) {
	ch <- prometheus.NewInvalidMetric(c.desc, errors.New("collector broke"))
}

type recordingLogger struct{ lines []string }

func (l *recordingLogger) Println(v ...any) { l.lines = append(l.lines, fmt.Sprint(v...)) }

// TestHandlerWithErrorLogLogsGatheringErrors: with HandlerOpts.Registry unset
// no error counter exists, so a gathering error must reach the log
// (FR-MON-02, observability.md section 3.1).
func TestHandlerWithErrorLogLogsGatheringErrors_FR_MON_02(t *testing.T) {
	r := NewRegistry("ray", BuildInfo{Version: "test"})
	r.MustRegister(failingCollector{desc: prometheus.NewDesc("zeroray_ray_broken", "test", nil, nil)})
	log := &recordingLogger{}
	srv := httptest.NewServer(r.HandlerWithErrorLog(log))
	defer srv.Close()
	resp, err := http.Get(srv.URL) //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if len(log.lines) == 0 || !strings.Contains(strings.Join(log.lines, "\n"), "collector broke") {
		t.Fatalf("gathering error not logged: %q", log.lines)
	}
}
