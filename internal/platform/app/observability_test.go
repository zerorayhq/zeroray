package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/platform/telemetry"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestComponentObservability covers FR-MON-01 and FR-MON-02 for every
// component built on this package (control plane, data plane, ray):
// logs are structured JSON (written to the writer that main wires to stdout), and the observability
// listener serves /healthz, /readyz and Prometheus metrics.
func TestComponentObservability(t *testing.T) {
	for _, component := range []string{"controlplane", "dataplane", "ray"} {
		t.Run(component, func(t *testing.T) {
			common := config.DefaultCommon()
			common.Observability = config.Observability{ListenAddr: "127.0.0.1:0"}
			if err := common.Validate(); err != nil {
				t.Fatal(err)
			}
			logs := &lockedBuffer{}
			a, err := New(component, common, telemetry.BuildInfo{Version: "test"}, logs)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			ready := make(chan string, 1)
			done := make(chan error, 1)
			go func() {
				done <- a.Run(ctx, nil, time.Second, func(m map[string]net.Addr) { ready <- m[ObservabilityListener].String() })
			}()
			var addr string
			select {
			case addr = <-ready:
			case err := <-done:
				t.Fatal(err)
			case <-time.After(5 * time.Second):
				t.Fatal("component not ready within 5s")
			}

			client := &http.Client{Timeout: 5 * time.Second}

			get := func(path string) (int, string) {
				resp, err := client.Get("http://" + addr + path) //nolint:noctx // test
				if err != nil {
					t.Fatalf("%s: %v", path, err)
				}
				defer func() { _ = resp.Body.Close() }()
				body, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, string(body)
			}
			for _, path := range []string{"/healthz", "/readyz"} {
				if code, body := get(path); code != http.StatusOK {
					t.Errorf("%s = %d %s", path, code, body)
				}
			}
			code, body := get("/metrics")
			if code != http.StatusOK || !strings.Contains(body, "zeroray_"+component+"_build_info{") || !strings.Contains(body, "go_goroutines") {
				t.Errorf("/metrics = %d, missing build_info or Go metrics:\n%.300s", code, body)
			}

			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
			if len(lines) < 2 {
				t.Fatalf("expected startup and shutdown log lines, got %q", logs.String())
			}
			for _, line := range lines {
				var m map[string]any
				if err := json.Unmarshal([]byte(line), &m); err != nil {
					t.Fatalf("log line is not JSON: %q", line)
				}
				for _, k := range []string{"time", "level", "msg"} {
					if _, ok := m[k]; !ok {
						t.Errorf("log line lacks %q: %s", k, line)
					}
				}
				if m["component"] != component {
					t.Errorf("component = %v, want %s", m["component"], component)
				}
			}
		})
	}
}

// TestListenerReplacesClientRequestID_FR_MON_01 covers FR-MON-01 and
// observability.md section 4.1 (#398): a listener that App serves gives every
// request a request ID of its own and never adopts the client's
// X-Request-ID, which no configured trusted proxy vouches for.
func TestListenerReplacesClientRequestID_FR_MON_01(t *testing.T) {
	common := config.DefaultCommon()
	common.Observability = config.Observability{ListenAddr: "127.0.0.1:0"}
	if err := common.Validate(); err != nil {
		t.Fatal(err)
	}
	a, err := New("controlplane", common, telemetry.BuildInfo{Version: "test"}, &lockedBuffer{})
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan string, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- logging.RequestID(r.Context())
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- a.Run(ctx, []Listener{{Name: "api", Addr: "127.0.0.1:0", Handler: h}}, time.Second,
			func(m map[string]net.Addr) { ready <- m["api"].String() })
	}()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("listener not ready within 5s")
	}
	const chosen = "client-chosen-request-id"
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
	req.Header.Set(logging.HeaderRequestID, chosen)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	got := <-seen
	if got == "" || got == chosen || resp.Header.Get(logging.HeaderRequestID) != got {
		t.Errorf("request ID in the handler %q, in the response %q; want a fresh one, not %q", got, resp.Header.Get(logging.HeaderRequestID), chosen)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
