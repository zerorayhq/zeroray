package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	coreadmin "github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// fixedLifetime is a settings reader with a fixed absolute session lifetime.
type fixedLifetime time.Duration

func (f fixedLifetime) GetSettings(context.Context) (adminapi.Settings, error) {
	var s adminapi.Settings
	v := int(time.Duration(f) / time.Second)
	s.Session.AbsoluteLifetimeSeconds = &v
	return s, nil
}

// remoteAudit writes IF-8 events of remote channels and grant decisions
// into a WS9 audit store.
type remoteAudit struct {
	t     *testing.T
	store *audit.Store
	user  uuid.UUID
}

func (r remoteAudit) append(recs ...*commonv1.AuditRecord) {
	r.t.Helper()
	if err := r.store.Append(context.Background(), recs); err != nil {
		var rej *audit.RejectedError
		if errors.As(err, &rej) {
			for _, x := range rej.Rejected {
				r.t.Errorf("%s: %v", x.EventID, x.Err)
			}
		}
		r.t.Fatal(err)
	}
}

func (r remoteAudit) event(at time.Time, component, action string, session, app uuid.UUID, details map[string]any) *commonv1.AuditRecord {
	r.t.Helper()
	id := uuid.Must(uuid.NewV7())
	ev := map[string]any{
		"id": id.String(), "time": at.UTC().Format("2006-01-02T15:04:05.000Z"),
		"class": "access", "action": action, "outcome": "success", "component": component,
		"actor":      map[string]any{"type": "user", "id": r.user.String()},
		"target":     map[string]any{"type": "application", "id": app.String()},
		"session_id": session.String(), "details": details,
	}
	b, err := json.Marshal(ev)
	if err != nil {
		r.t.Fatal(err)
	}
	return &commonv1.AuditRecord{EventId: id.String(), EventJson: b}
}

// start is the data plane's access.session_start of a channel.
func (r remoteAudit) start(at time.Time, session, app, channel uuid.UUID) *commonv1.AuditRecord {
	return r.event(at, "dataplane", "session_start", session, app, map[string]any{"protocol": "rdp", "channel_id": channel.String()})
}

// end is the data plane's access.session_end of a channel.
func (r remoteAudit) end(at time.Time, session, app, channel uuid.UUID) *commonv1.AuditRecord {
	return r.event(at, "dataplane", "session_end", session, app, map[string]any{"reason": "user_disconnect", "duration_ms": 1000, "channel_id": channel.String()})
}

// allow is WS3's access.allow of a grant or renewal.
func (r remoteAudit) allow(at time.Time, session, app uuid.UUID) *commonv1.AuditRecord {
	return r.event(at, "controlplane", "allow", session, app, map[string]any{
		"decision_id": uuid.Must(uuid.NewV7()).String(), "grant_jti": uuid.Must(uuid.NewV7()).String(), "renewal": true,
	})
}

// TestAuditRemoteSessions covers FR-ADM-04 and FR-MON-02 (#114, ADR-0067):
// the dashboard's active remote sessions are the IF-7 channels of all data
// plane replicas with a session_start and no session_end, whose session and
// application got an access.allow within the grant lifetime window, at
// most one per such allow, within the absolute session lifetime, cached
// for the dashboard poll interval.
func TestAuditRemoteSessions(t *testing.T) {
	if !pgtest.DockerAvailable() {
		t.Skip("needs Docker")
	}
	ctx := context.Background()
	pool := coretest.StartDB(t)
	st, err := audit.New(pool, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := remoteAudit{t: t, store: st, user: uuid.Must(uuid.NewV7())}
	now := time.Now().UTC().Truncate(time.Millisecond)
	id := func() uuid.UUID { return uuid.Must(uuid.NewV7()) }
	sessA, sessB, sessC, sessD, sessE, sessF := id(), id(), id(), id(), id(), id()
	app1, app2 := id(), id()

	// Open on data plane replica 1, renewed a minute ago: counted.
	chOpen := id()
	r.append(r.allow(now.Add(-2*time.Hour), sessA, app1), r.start(now.Add(-2*time.Hour), sessA, app1, chOpen),
		r.allow(now.Add(-time.Minute), sessA, app1))
	// Open on replica 2 for another user session, just started: counted.
	chOther := id()
	r.append(r.allow(now.Add(-10*time.Second), sessB, app2), r.start(now.Add(-9*time.Second), sessB, app2, chOther))
	// Ended normally: not counted although the grant is recent.
	chEnded := id()
	r.append(r.allow(now.Add(-3*time.Minute), sessC, app1), r.start(now.Add(-3*time.Minute), sessC, app1, chEnded),
		r.end(now.Add(-time.Minute), sessC, app1, chEnded))
	// Crashed data plane: no session_end, last renewal 10 minutes ago, so
	// the grant expired and the channel was closed: not counted.
	chCrashed := id()
	r.append(r.allow(now.Add(-30*time.Minute), sessD, app1), r.start(now.Add(-30*time.Minute), sessD, app1, chCrashed),
		r.allow(now.Add(-10*time.Minute), sessD, app1))
	// A crashed channel and its reconnect on the same session and
	// application: one live grant, so one channel.
	chPhantom, chReconnect := id(), id()
	r.append(r.allow(now.Add(-time.Hour), sessE, app2), r.start(now.Add(-time.Hour), sessE, app2, chPhantom),
		r.allow(now.Add(-20*time.Second), sessE, app2), r.start(now.Add(-19*time.Second), sessE, app2, chReconnect))
	// Started before the absolute session lifetime (2 hours here), with a
	// stray recent allow: not counted.
	chOld := id()
	r.append(r.start(now.Add(-3*time.Hour), sessF, app1, chOld), r.allow(now.Add(-time.Minute), sessF, app1))

	clock := now
	c := newAuditRemoteSessions(st, fixedLifetime(150*time.Minute))
	c.now = func() time.Time { return clock }
	if n, err := c.ActiveRemoteSessions(ctx); err != nil || n != 3 {
		t.Fatalf("active remote sessions = %d, %v; want 3", n, err)
	}

	// A new channel within the poll interval is served from the cache.
	chNew := id()
	r.append(r.allow(now, sessA, app2), r.start(now, sessA, app2, chNew))
	clock = now.Add(10 * time.Second)
	if n, err := c.ActiveRemoteSessions(ctx); err != nil || n != 3 {
		t.Fatalf("cached count = %d, %v; want 3", n, err)
	}
	clock = now.Add(remoteCountTTL)
	if n, err := c.ActiveRemoteSessions(ctx); err != nil || n != 4 {
		t.Fatalf("refreshed count = %d, %v; want 4", n, err)
	}

	// The dashboard reports the count (IF-1 Dashboard.sessions.active_remote).
	kp, err := envelope.NewRandomSoftwareProvider("test")
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	cs := store.New(pool)
	reg := prometheus.NewRegistry()
	d := pluginDeps{cfg: defaultConfig(), pool: pool, store: cs, env: env,
		readers: coreadmin.Reader{S: &coreadmin.Server{Store: cs, Envelope: env}}, logger: slog.New(slog.DiscardHandler),
		cpMetrics: metrics.NewControlPlane(reg), gatherer: reg, replica: "cp-test"}
	var p Plugged
	svc, err := plugObservability(&p, d, nil, nil, c)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := svc.GetDashboard(ctx, adminapi.GetDashboardRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	dash, ok := resp.(adminapi.GetDashboard200JSONResponse)
	if !ok {
		t.Fatalf("dashboard response %T", resp)
	}
	if dash.Sessions.ActiveRemote != 4 {
		t.Fatalf("dashboard active_remote = %d, want 4", dash.Sessions.ActiveRemote)
	}
}

// TestAuditRemoteSessionsPaging covers FR-ADM-04: the count follows the
// audit list's pages, and without a settings reader the default absolute
// session lifetime of section 5.2 applies.
func TestAuditRemoteSessionsPaging(t *testing.T) {
	if !pgtest.DockerAvailable() {
		t.Skip("needs Docker")
	}
	ctx := context.Background()
	pool := coretest.StartDB(t)
	st, err := audit.New(pool, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := remoteAudit{t: t, store: st, user: uuid.Must(uuid.NewV7())}
	now := time.Now().UTC().Truncate(time.Millisecond)
	// More open channels than one page, half of them ended.
	const channels = auditPageSize + 50
	var recs []*commonv1.AuditRecord
	for i := range channels {
		sess, app, ch := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
		at := now.Add(-time.Duration(channels-i) * time.Second)
		recs = append(recs, r.allow(at, sess, app), r.start(at, sess, app, ch))
		if i%2 == 1 {
			recs = append(recs, r.end(at.Add(500*time.Millisecond), sess, app, ch))
		}
	}
	r.append(recs...)
	c := newAuditRemoteSessions(st, nil)
	if n, err := c.ActiveRemoteSessions(ctx); err != nil || n != channels/2 {
		t.Fatalf("active remote sessions = %d, %v; want %d", n, err, channels/2)
	}
}
