package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
)

// TestSIEMExportWired covers FR-AUD-04 (ADR-0037) with WS9's SIEM service
// as plugged() wires it, which needs only the database: the Admin API area
// "SIEM destinations" is served instead of 501, a destination created
// through it is delivered by the exporter loop in Background, and an
// administrative change reaches a syslog receiver over UDP.
func TestSIEMExportWired(t *testing.T) {
	pool := coretest.StartDB(t)
	kp, err := envelope.NewRandomSoftwareProvider("test")
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(pool)
	srv := &adminapi.Server{Store: st, Envelope: env, Auth: coretest.Authenticator}
	// With WS10's metric set, as newCore plugs it: the backlog gauge is
	// WS10's (ADR-0030).
	reg := prometheus.NewRegistry()
	cpm := metrics.NewControlPlane(reg)
	p, err := plugged(pluginDeps{cfg: defaultConfig(), pool: pool, store: st, env: env, readers: adminapi.Reader{S: srv},
		logger: slog.New(slog.DiscardHandler), replica: "cp-0", cpMetrics: cpm, gatherer: reg})
	if err != nil {
		t.Fatal(err)
	}
	if p.Hosted.SIEMDestinationsHandlers == nil {
		t.Fatal("SIEM destinations are not plugged in")
	}
	// Every background function has returned before the database stops.
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, run := range p.Background {
		wg.Go(func() { run(ctx) })
	}
	t.Cleanup(func() { cancel(); wg.Wait() })
	srv.Hosted = p.Hosted
	h, err := srv.Handler()
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(h)
	t.Cleanup(api.Close)
	call := func(method, path, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, api.URL+"/api/admin/v1"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", coretest.Token("sa"))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	receiver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })
	port := receiver.LocalAddr().(*net.UDPAddr).Port
	code, body := call(http.MethodPost, "/siem-destinations",
		`{"name":"Test SIEM","host":"127.0.0.1","port":`+strconv.Itoa(port)+`,"transport":"udp","format":"kv","classes":["admin"]}`)
	if code != http.StatusCreated {
		t.Fatalf("create SIEM destination: %d %s", code, body)
	}
	var dest struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &dest); err != nil || dest.ID == "" {
		t.Fatalf("created destination: %v %s", err, body)
	}
	if code, body := call(http.MethodGet, "/siem-destinations", ""); code != http.StatusOK || !strings.Contains(body, dest.ID) {
		t.Fatalf("list SIEM destinations: %d %s", code, body)
	}

	// An administrative change after the destination exists is exported:
	// WS9 audits destination changes in its own store directly.
	deadline := time.Now().Add(20 * time.Second)
	buf := make([]byte, 64<<10)
	for i := 0; ; i++ {
		if code, body := call(http.MethodPost, "/siem-destinations",
			`{"name":"Other `+strconv.Itoa(i)+`","enabled":false,"host":"siem.example.com","transport":"udp","format":"cef"}`); code != http.StatusCreated {
			t.Fatalf("create another SIEM destination: %d %s", code, body)
		}
		_ = receiver.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := receiver.ReadFrom(buf)
		if err == nil && strings.Contains(string(buf[:n]), "admin.create") && strings.Contains(string(buf[:n]), `target.name="Other `) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no SIEM message received (last read: %v %q)", err, buf[:n])
		}
	}
	// The exporter reports the destination's backlog on WS10's gauge.
	eventually(t, "the backlog gauge of the destination", func() bool {
		return gaugeHasLabel(t, reg, "siem_backlog_events", dest.ID)
	})
}

// gaugeHasLabel reports whether reg holds a sample with label value v of
// the metric whose name ends in suffix.
func gaugeHasLabel(t *testing.T, reg *prometheus.Registry, suffix, v string) bool {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if !strings.HasSuffix(mf.GetName(), suffix) {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetValue() == v {
					return true
				}
			}
		}
	}
	return false
}
