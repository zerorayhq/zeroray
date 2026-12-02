package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// TestMetricsExposition scrapes the running binary and checks /metrics
// against api/spec/observability.md: every specified control plane metric
// is exposed with its labels and buckets, nothing undocumented is, and an
// Admin API request is counted by its route template, never its raw path,
// and non-standard methods share one label value (FR-MON-01, FR-MON-02).
func TestMetricsExposition(t *testing.T) {
	dir := t.TempDir()
	ca := mtlstest.NewCA(t, "test server CA")
	certFile, keyFile := mtlstest.WriteFiles(t, dir, ca.Issue(t, mtlstest.Options{IPs: []net.IP{net.IPv4(127, 0, 0, 1)}, Server: true}))
	p := apptest.Start(t, run, map[string]string{
		"ZERORAY_DATABASE_URL":            pgtest.Start(t),
		"ZERORAY_DATABASE_MIGRATIONS_DIR": "../../db/migrations",
		"ZERORAY_SERVER_LISTEN_ADDR":      "127.0.0.1:0",
		"ZERORAY_SERVER_TLS_CERT_FILE":    certFile,
		"ZERORAY_SERVER_TLS_KEY_FILE":     keyFile,
	})
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool, MinVersion: tls.VersionTLS13}}}
	resp, err := client.Get("https://" + p.Addrs["api"].String() + "/api/admin/v1/applications/0190a5c4-1234-7abc-8def-0123456789ab")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	// Non-standard methods share one label value, so they cannot create
	// series at will (observability.md 3.2).
	for _, m := range []string{"REVIEWA1", "REVIEWA2"} {
		req, err := http.NewRequest(m, "https://"+p.Addrs["api"].String()+"/api/admin/v1/applications", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}

	_, body := p.Get(t, "observability", "/metrics")
	if !strings.Contains(body, `zeroray_controlplane_http_requests_total{code="401",method="GET",route="/api/admin/v1/applications/{id}"} 1`) {
		t.Errorf("Admin API request not counted by route template:\n%.3000s", body)
	}
	if strings.Contains(body, "REVIEWA") || !regexp.MustCompile(`(?m)^zeroray_controlplane_http_requests_total\{code="\d{3}",method="other",route="unmatched"\} 2$`).MatchString(body) {
		t.Errorf("non-standard methods not collapsed into one label value:\n%.3000s", body)
	}
	if strings.Contains(body, "0190a5c4-1234-7abc-8def-0123456789ab") {
		t.Error("a raw path became a label value")
	}
	spec, err := metrics.LoadSpec()
	if err != nil {
		t.Fatal(err)
	}
	mfs, err := metrics.ParseExposition(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range metrics.CheckExposition(spec, metrics.ComponentControlPlane, mfs) {
		// The platform's /metrics handler registers this family through
		// promhttp.HandlerOpts.Registry (WS0, internal/platform/telemetry);
		// removal is requested on #107. Everything else must conform.
		if strings.HasPrefix(err.Error(), "promhttp_metric_handler_errors_total:") {
			continue
		}
		t.Error(err)
	}
}
