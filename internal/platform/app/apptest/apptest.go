// Package apptest starts a binary's run function in-process and probes its
// observability endpoints. The skeleton binaries and later the workstreams
// that own them use it for their startup tests.
package apptest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// RunFunc is the signature of a binary's run function.
type RunFunc func(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout io.Writer, onReady func(map[string]net.Addr)) error

// SyncBuffer is a goroutine-safe log sink.
type SyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *SyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// String returns everything written so far.
func (b *SyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Process is a running binary.
type Process struct {
	Addrs  map[string]net.Addr
	Logs   *SyncBuffer
	cancel context.CancelFunc
	done   chan error
}

// Env returns a lookup function over m.
func Env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

// Start runs fn with env and waits until it is ready. The observability
// listener binds 127.0.0.1:0 unless env says otherwise. The process is
// stopped when the test ends; use Stop to check the shutdown result.
func Start(t testing.TB, fn RunFunc, env map[string]string) *Process {
	t.Helper()
	merged := map[string]string{"ZERORAY_OBSERVABILITY_LISTEN_ADDR": "127.0.0.1:0"}
	for k, v := range env {
		merged[k] = v
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &Process{Logs: &SyncBuffer{}, cancel: cancel, done: make(chan error, 1)}
	ready := make(chan map[string]net.Addr, 1)
	go func() {
		p.done <- fn(ctx, nil, Env(merged), p.Logs, func(a map[string]net.Addr) { ready <- a })
	}()
	select {
	case p.Addrs = <-ready:
	case err := <-p.done:
		cancel()
		t.Fatalf("binary exited before ready: %v\nlogs:\n%s", err, p.Logs.String())
	case <-time.After(60 * time.Second):
		cancel()
		t.Fatalf("binary not ready after 60s\nlogs:\n%s", p.Logs.String())
	}
	t.Cleanup(func() { _ = p.Stop() })
	return p
}

// Stop cancels the run context (as SIGTERM does) and returns run's result.
func (p *Process) Stop() error {
	p.cancel()
	select {
	case err, ok := <-p.done:
		if ok {
			close(p.done)
		}
		return err
	case <-time.After(30 * time.Second):
		return fmt.Errorf("binary did not stop within 30s")
	}
}

// Get fetches path from the named listener over plain HTTP.
func (p *Process) Get(t testing.TB, listener, path string) (int, string) {
	t.Helper()
	addr, ok := p.Addrs[listener]
	if !ok {
		t.Fatalf("no listener %q in %v", listener, p.Addrs)
	}
	c := &http.Client{Timeout: 10 * time.Second}
	resp, err := c.Get("http://" + addr.String() + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// CheckSkeleton asserts the WS0 acceptance criterion for skeleton binaries:
// /healthz answers 200, /metrics serves Prometheus text with the component's
// build_info gauge, and every log line is JSON carrying the component.
func CheckSkeleton(t *testing.T, p *Process, component string) {
	t.Helper()
	if code, body := p.Get(t, "observability", "/healthz"); code != http.StatusOK {
		t.Errorf("/healthz = %d %s", code, body)
	}
	if code, body := p.Get(t, "observability", "/readyz"); code != http.StatusOK {
		t.Errorf("/readyz = %d %s", code, body)
	}
	code, body := p.Get(t, "observability", "/metrics")
	if code != http.StatusOK || !strings.Contains(body, "zeroray_"+component+"_build_info{") || !strings.Contains(body, "go_goroutines") {
		t.Errorf("/metrics = %d, missing build_info or Go metrics:\n%.500s", code, body)
	}
	if err := p.Stop(); err != nil {
		t.Errorf("graceful shutdown: %v", err)
	}
	CheckJSONLogs(t, p.Logs.String(), component)
}

// CheckJSONLogs asserts that every line is a JSON object with time, level,
// msg and the given component.
func CheckJSONLogs(t *testing.T, logs, component string) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(logs), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected startup and shutdown log lines, got %q", logs)
	}
	for _, line := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Errorf("log line is not JSON: %q", line)
			continue
		}
		for _, k := range []string{"time", "level", "msg"} {
			if _, ok := m[k]; !ok {
				t.Errorf("log line lacks %q: %s", k, line)
			}
		}
		if m["component"] != component {
			t.Errorf("log line component = %v, want %s: %s", m["component"], component, line)
		}
	}
}
