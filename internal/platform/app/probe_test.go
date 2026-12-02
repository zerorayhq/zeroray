package app

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
	"github.com/zerorayhq/zeroray/internal/platform/telemetry"
)

// startObservability runs an App with only the observability listener and
// returns its bound address.
func startObservability(t *testing.T, obs config.Observability) (*App, string) {
	t.Helper()
	common := config.DefaultCommon()
	common.Observability = obs
	if err := common.Validate(); err != nil {
		t.Fatal(err)
	}
	a, err := New("ray", common, telemetry.BuildInfo{Version: "test"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- a.Run(ctx, nil, time.Second, func(m map[string]net.Addr) { ready <- m[ObservabilityListener].String() })
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	select {
	case addr := <-ready:
		return a, addr
	case err := <-done:
		t.Fatal(err)
	}
	return nil, ""
}

// TestObservabilityListenerTLS covers NFR-SEC-01 and ADR-0008: with a
// certificate the observability listener speaks only TLS, and the healthcheck
// command reaches it through the pinned certificate.
func TestObservabilityListenerTLS(t *testing.T) {
	ca := mtlstest.NewCA(t, "observability")
	certFile, keyFile := mtlstest.WriteFiles(t, t.TempDir(), ca.Issue(t, mtlstest.Options{DNSNames: []string{"localhost"}, Server: true}))
	tlsCfg := config.TLS{CertFile: certFile, KeyFile: keyFile}
	a, addr := startObservability(t, config.Observability{ListenAddr: "127.0.0.1:0", TLS: tlsCfg})

	resp, err := http.Get("http://" + addr + "/healthz") //nolint:noctx // test
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("observability listener with a certificate answered plain HTTP")
		}
	}
	obs := config.Observability{ListenAddr: addr, TLS: tlsCfg}
	if err := Probe(context.Background(), obs); err != nil {
		t.Fatalf("probe: %v", err)
	}
	a.Health.Register("tunnel", func(context.Context) error { return context.DeadlineExceeded })
	if err := Probe(context.Background(), obs); err == nil {
		t.Fatal("probe passed while a readiness check fails")
	}

	other := mtlstest.NewCA(t, "other")
	otherCert, otherKey := mtlstest.WriteFiles(t, t.TempDir(), other.Issue(t, mtlstest.Options{DNSNames: []string{"localhost"}, Server: true}))
	if err := Probe(context.Background(), config.Observability{ListenAddr: addr, TLS: config.TLS{CertFile: otherCert, KeyFile: otherKey}}); err == nil {
		t.Fatal("probe accepted a certificate other than the pinned one")
	}
}

// TestProbePlainLoopback checks the default: plain HTTP on loopback.
func TestProbePlainLoopback(t *testing.T) {
	_, addr := startObservability(t, config.Observability{ListenAddr: "127.0.0.1:0"})
	if err := Probe(context.Background(), config.Observability{ListenAddr: addr}); err != nil {
		t.Fatal(err)
	}
	if args, ok := SplitHealthcheck([]string{"healthcheck", "-config", "x"}); !ok || len(args) != 2 {
		t.Fatalf("SplitHealthcheck: %v %v", args, ok)
	}
	if _, ok := SplitHealthcheck([]string{"-config", "x"}); ok {
		t.Fatal("SplitHealthcheck matched without the command")
	}
}

// TestProbeLive covers `healthcheck -live` (NFR-OPS-01, issue #50, ADR-0008): the
// liveness probe requests /healthz and passes while a readiness check fails,
// so Kubernetes restarts a container only when the process itself is stuck.
func TestProbeLive(t *testing.T) {
	t.Cleanup(func() { probeLive.Store(false) })
	a, addr := startObservability(t, config.Observability{ListenAddr: "127.0.0.1:0"})
	a.Health.Register("tunnel", func(context.Context) error { return context.DeadlineExceeded })
	obs := config.Observability{ListenAddr: addr}

	for _, flag := range []string{LiveFlag, "--live"} {
		args, ok := SplitHealthcheck([]string{HealthcheckCommand, flag, "-config", "x"})
		if !ok || len(args) != 2 || args[0] != "-config" {
			t.Fatalf("SplitHealthcheck(%s): %v %v", flag, args, ok)
		}
		if err := Probe(context.Background(), obs); err != nil {
			t.Fatalf("liveness probe failed while only readiness fails: %v", err)
		}
	}

	if _, ok := SplitHealthcheck([]string{HealthcheckCommand, "-config", "x"}); !ok {
		t.Fatal("SplitHealthcheck did not match")
	}
	if err := Probe(context.Background(), obs); err == nil {
		t.Fatal("readiness probe passed while a readiness check fails")
	}
}
