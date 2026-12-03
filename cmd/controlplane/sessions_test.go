package main

import (
	"context"
	"log/slog"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
)

// fixedSessions counts a fixed number of active sessions.
type fixedSessions int

func (f fixedSessions) ActiveSessions(context.Context) (int, error) { return int(f), nil }

// TestSessionsActiveWired covers FR-MON-02 and #43: WS2's identity service
// becomes the session counter of the plugged services, and WS10's
// observability service sets zeroray_controlplane_sessions_active
// (api/spec/observability.md section 3.4) from that counter.
func TestSessionsActiveWired(t *testing.T) {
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
	reg := prometheus.NewRegistry()
	d := pluginDeps{cfg: defaultConfig(), pool: pool, store: st, env: env,
		readers: adminapi.Reader{S: &adminapi.Server{Store: st, Envelope: env}}, logger: slog.New(slog.DiscardHandler),
		cpMetrics: metrics.NewControlPlane(reg), gatherer: reg, replica: "cp-test"}
	ctx := context.Background()

	var p Plugged
	if err := plugIdentityAndPolicy(&p, d, nopAudit{}, noSigner{}); err != nil {
		t.Fatal(err)
	}
	if p.Sessions == nil {
		t.Fatal("WS2's session counter is not plugged")
	}
	if n, err := p.Sessions.ActiveSessions(ctx); err != nil || n != 0 {
		t.Fatalf("active sessions in an empty store: %d %v", n, err)
	}

	p.Sessions = fixedSessions(3)
	svc, err := plugObservability(&p, d, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.PublishOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(d.cpMetrics.SessionsActive); got != 3 {
		t.Fatalf("zeroray_controlplane_sessions_active = %v, want 3", got)
	}
}
