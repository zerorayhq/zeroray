package main

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"

	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// TestSkeleton covers the WS0 acceptance criterion for binaries (section 5.11)
// and FR-ACC-01: without a configuration from the control plane the data
// plane is alive but not ready, so no traffic is routed to it.
func TestSkeleton(t *testing.T) {
	p := apptest.Start(t, run, nil)
	if code, body := p.Get(t, "observability", "/healthz"); code != http.StatusOK {
		t.Errorf("/healthz = %d %s", code, body)
	}
	if code, body := p.Get(t, "observability", "/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(body, `"config":`) || !strings.Contains(body, `"tls":`) {
		t.Errorf("/readyz = %d %s, want 503 with the checks config and tls (observability.md section 2.2)", code, body)
	}
	code, body := p.Get(t, "observability", "/metrics")
	if code != http.StatusOK || !strings.Contains(body, "zeroray_"+component+"_build_info{") {
		t.Errorf("/metrics = %d, missing build_info:\n%.500s", code, body)
	}
	if err := p.Stop(); err != nil {
		t.Errorf("graceful shutdown: %v", err)
	}
	apptest.CheckJSONLogs(t, p.Logs.String(), component)
}

// TestPublicListenerTLS13 covers NFR-SEC-01: the public listener from the
// configuration serves TLS 1.3 only. Before the first configuration arrives
// it answers with a 503 problem (FR-ACC-01).
func TestPublicListenerTLS13(t *testing.T) {
	ca := mtlstest.NewCA(t, "test")
	dir := t.TempDir()
	certFile, keyFile := mtlstest.WriteFiles(t, dir, ca.Issue(t, mtlstest.Options{
		DNSNames: []string{"portal.example.test"},
		URIs:     []*url.URL{mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-0"}.URL()},
		Server:   true,
	}))
	p := apptest.Start(t, run, map[string]string{
		"ZERORAY_SERVER_LISTEN_ADDR":   "127.0.0.1:0",
		"ZERORAY_SERVER_TLS_CERT_FILE": certFile,
		"ZERORAY_SERVER_TLS_KEY_FILE":  keyFile,
	})
	addr := p.Addrs["public"].String()

	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: ca.Pool, ServerName: "portal.example.test", MinVersion: tls.VersionTLS12,
	}}}
	resp, err := c.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.TLS.Version != tls.VersionTLS13 || resp.StatusCode != http.StatusServiceUnavailable ||
		resp.Header.Get("X-Request-ID") == "" || resp.Header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("got TLS %x, status %d, headers %v", resp.TLS.Version, resp.StatusCode, resp.Header)
	}

	old := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: ca.Pool, ServerName: "portal.example.test", MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
	}}}
	if resp, err := old.Get("https://" + addr + "/"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("TLS 1.2 client accepted")
	}
}

func TestListenerWithoutCertificateRejected(t *testing.T) {
	err := run(t.Context(), nil, apptest.Env(map[string]string{"ZERORAY_SERVER_LISTEN_ADDR": "127.0.0.1:0"}), &apptest.SyncBuffer{}, nil)
	if err == nil {
		t.Fatal("plain-text listener accepted")
	}
}

// TestProxyProtocolConfig covers #55: trusted load balancer prefixes are
// validated at startup.
func TestProxyProtocolConfig(t *testing.T) {
	cfg := &Config{Common: config.DefaultCommon()}
	cfg.Server.ProxyProtocol.TrustedCIDRs = []string{"10.42.0.0/16", "192.0.2.10"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid prefixes refused: %v", err)
	}
	cfg.Server.ProxyProtocol.TrustedCIDRs = []string{"0.0.0.0/0"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "every address") {
		t.Fatalf("0.0.0.0/0: %v", err)
	}
	cfg.Server.ProxyProtocol.TrustedCIDRs = []string{"10.42.0.0/99"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "trusted_cidrs") {
		t.Fatalf("invalid prefix: %v", err)
	}
}

// TestForwardedConfig covers #173 and FR-POL-02: trusted X-Forwarded-For
// proxy prefixes are validated at startup.
func TestForwardedConfig(t *testing.T) {
	cfg := &Config{Common: config.DefaultCommon()}
	cfg.Server.Forwarded.TrustedCIDRs = []string{"10.42.0.0/16", "192.0.2.10"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid prefixes refused: %v", err)
	}
	cfg.Server.Forwarded.TrustedCIDRs = []string{"::/0"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "every address") {
		t.Fatalf("::/0: %v", err)
	}
	cfg.Server.Forwarded.TrustedCIDRs = []string{"10.42.0.0/99"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "server.forwarded.trusted_cidrs") {
		t.Fatalf("invalid prefix: %v", err)
	}
}

// TestPeerListenerConfig covers NFR-HA-01 and ADR-0039: the peer relay listener needs the
// replica identity of the edge listener.
func TestPeerListenerConfig(t *testing.T) {
	cfg := &Config{Common: config.DefaultCommon()}
	cfg.Edge.PeerListenAddr = ":8444"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "peer_listen_addr") {
		t.Fatalf("peer listener without edge listener: %v", err)
	}
}

// TestMetricsExposition covers FR-MON-02 and #43: the data plane exposes
// every metric of observability.md section 3.4 for its component with the
// specified type and labels, no undocumented one, and the readiness checks
// of section 2.2.
func TestMetricsExposition(t *testing.T) {
	p := apptest.Start(t, run, nil)
	_, body := p.Get(t, "observability", "/metrics")
	mfs, err := metrics.ParseExposition(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	spec, err := metrics.LoadSpec()
	if err != nil {
		t.Fatal(err)
	}
	// The shared /metrics handler adds promhttp_* about itself; section 3.1
	// does not list that prefix yet (reported to WS10 on #106).
	mfs = slices.DeleteFunc(mfs, func(mf *dto.MetricFamily) bool { return strings.HasPrefix(mf.GetName(), "promhttp_") })
	for _, e := range metrics.CheckExposition(spec, component, mfs) {
		t.Error(e)
	}
	// The readiness checks of observability.md section 2.2 are exposed
	// under their specified names, on which the Zabbix template keys
	// (FR-MON-02, FR-MON-03, #43).
	checks, err := metrics.LoadChecks()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range metrics.CheckReadiness(checks, component, mfs) {
		t.Error(e)
	}
	for _, want := range []string{
		"zeroray_dataplane_edge_connected 0",
		`zeroray_dataplane_streams_open{stream_type="tcp"} 0`,
		`zeroray_dataplane_streams_open{stream_type="remote"} 0`,
		"zeroray_dataplane_http_request_duration_seconds_count 0",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	if err := p.Stop(); err != nil {
		t.Errorf("graceful shutdown: %v", err)
	}
}
