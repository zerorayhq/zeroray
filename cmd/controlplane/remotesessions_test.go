package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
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
	return r.eventOutcome(at, component, action, "success", session, app, details)
}

func (r remoteAudit) eventOutcome(at time.Time, component, action, outcome string, session, app uuid.UUID, details map[string]any) *commonv1.AuditRecord {
	r.t.Helper()
	id := uuid.Must(uuid.NewV7())
	ev := map[string]any{
		"id": id.String(), "time": at.UTC().Format("2006-01-02T15:04:05.000Z"),
		"class": "access", "action": action, "outcome": outcome, "component": component,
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

// failedEnd is the session_end of an abnormal close: the relay writes
// outcome failure for every close code but 1000.
func (r remoteAudit) failedEnd(at time.Time, session, app, channel uuid.UUID) *commonv1.AuditRecord {
	return r.eventOutcome(at, "dataplane", "session_end", "failure", session, app, map[string]any{
		"reason": "ray_lost", "duration_ms": 1000, "channel_id": channel.String(),
	})
}

// anonStart and anonEnd are channel events without the optional
// channel_id (api/schema/audit-event.json).
func (r remoteAudit) anonStart(at time.Time, session, app uuid.UUID) *commonv1.AuditRecord {
	return r.event(at, "dataplane", "session_start", session, app, map[string]any{"protocol": "ssh"})
}

func (r remoteAudit) anonEnd(at time.Time, session, app uuid.UUID) *commonv1.AuditRecord {
	return r.event(at, "dataplane", "session_end", session, app, map[string]any{"reason": "user_disconnect", "duration_ms": 1000})
}

// allow is WS3's access.allow of a grant or renewal.
func (r remoteAudit) allow(at time.Time, session, app uuid.UUID) *commonv1.AuditRecord {
	return r.event(at, "controlplane", "allow", session, app, map[string]any{
		"decision_id": uuid.Must(uuid.NewV7()).String(), "grant_jti": uuid.Must(uuid.NewV7()).String(), "renewal": true,
	})
}

// TestAuditRemoteSessions covers FR-ADM-04 (#114, ADR-0067): the
// dashboard's active remote sessions are the IF-7 channels of all data
// plane replicas with a session_start and no session_end (of either
// outcome), whose session and application got an access.allow within the
// grant lifetime window, at most one per such allow, within the absolute
// session lifetime, cached for the dashboard poll interval and refreshed
// in the background.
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
	sessA, sessB, sessC, sessD, sessE, sessF, sessG, sessH, sessI := id(), id(), id(), id(), id(), id(), id(), id(), id()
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

	// Ended abnormally (outcome failure, the shape the relay writes for
	// every close code but 1000): not counted.
	chFailed := id()
	r.append(r.allow(now.Add(-2*time.Minute), sessG, app2), r.start(now.Add(-2*time.Minute), sessG, app2, chFailed),
		r.failedEnd(now.Add(-30*time.Second), sessG, app2, chFailed))
	// Without channel_id: two starts and one end on a pair with live
	// grants count as one open channel.
	r.append(r.allow(now.Add(-4*time.Minute), sessH, app1), r.anonStart(now.Add(-4*time.Minute), sessH, app1),
		r.allow(now.Add(-3*time.Minute), sessH, app1), r.anonStart(now.Add(-3*time.Minute), sessH, app1),
		r.anonEnd(now.Add(-2*time.Minute), sessH, app1), r.allow(now.Add(-time.Minute), sessH, app1))
	// Without channel_id, as many ends as starts: not counted.
	r.append(r.allow(now.Add(-4*time.Minute), sessI, app2), r.anonStart(now.Add(-4*time.Minute), sessI, app2),
		r.anonEnd(now.Add(-time.Minute), sessI, app2))

	clock := now
	c := newAuditRemoteSessions(st, fixedLifetime(150*time.Minute))
	c.now = func() time.Time { return clock }
	if n, err := c.ActiveRemoteSessions(ctx); err != nil || n != 4 {
		t.Fatalf("active remote sessions = %d, %v; want 4", n, err)
	}

	// A new channel within the poll interval is served from the cache.
	chNew := id()
	r.append(r.allow(now, sessA, app2), r.start(now, sessA, app2, chNew))
	clock = now.Add(10 * time.Second)
	if n, err := c.ActiveRemoteSessions(ctx); err != nil || n != 4 {
		t.Fatalf("cached count = %d, %v; want 4", n, err)
	}
	// After the poll interval the old count is served at once while one
	// refresh runs in the background, which then publishes the new count.
	clock = now.Add(remoteCountTTL)
	deadline := time.Now().Add(10 * time.Second)
	for {
		n, err := c.ActiveRemoteSessions(ctx)
		if err != nil || (n != 4 && n != 5) {
			t.Fatalf("count during refresh = %d, %v; want 4 or 5", n, err)
		}
		if n == 5 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background refresh did not publish the new count")
		}
		time.Sleep(20 * time.Millisecond)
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
	if dash.Sessions.ActiveRemote != 5 {
		t.Fatalf("dashboard active_remote = %d, want 5", dash.Sessions.ActiveRemote)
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

// gatedLister is an audit list that blocks every call until release is
// closed, counts the calls and then answers err or an empty page.
type gatedLister struct {
	release chan struct{}
	calls   atomic.Int32
	mu      sync.Mutex
	err     error
}

func (g *gatedLister) setErr(err error) {
	g.mu.Lock()
	g.err = err
	g.mu.Unlock()
}

func (g *gatedLister) ListAuditEvents(ctx context.Context, _ adminapi.ListAuditEventsRequestObject) (adminapi.ListAuditEventsResponseObject, error) {
	g.calls.Add(1)
	select {
	case <-g.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	g.mu.Lock()
	err := g.err
	g.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return adminapi.ListAuditEvents200JSONResponse{Items: []adminapi.AuditEvent{}}, nil
}

// TestAuditRemoteSessionsOffRequestPath covers FR-ADM-04 (ADR-0067
// decision 6): without a count, callers share one refresh and give up on
// their own context; a failed refresh fails every waiter once and is not
// rescanned per caller; an older count is served at once while the
// refresh runs.
func TestAuditRemoteSessionsOffRequestPath(t *testing.T) {
	g := &gatedLister{release: make(chan struct{})}
	g.setErr(errors.New("audit store down"))
	c := newAuditRemoteSessions(g, nil)
	var clockMu sync.Mutex
	now := time.Now()
	c.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	// A caller whose context ends returns at once; the refresh goes on.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.ActiveRemoteSessions(cctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled caller: %v", err)
	}

	// Concurrent waiters share the one refresh in flight and its failure.
	const waiters = 8
	errs := make(chan error, waiters)
	for range waiters {
		go func() {
			_, err := c.ActiveRemoteSessions(context.Background())
			errs <- err
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(g.release)
	for range waiters {
		if err := <-errs; err == nil || !strings.Contains(err.Error(), "audit store down") {
			t.Fatalf("waiter error: %v", err)
		}
	}
	if n := g.calls.Load(); n != 1 {
		t.Fatalf("audit list calls = %d, want 1 shared refresh", n)
	}
	// Within remoteRetryAfter the failure is answered without a rescan.
	if _, err := c.ActiveRemoteSessions(context.Background()); err == nil {
		t.Fatal("caller after a failed refresh got no error")
	}
	if n := g.calls.Load(); n != 1 {
		t.Fatalf("audit list calls after the failure = %d, want 1", n)
	}

	// After that a new refresh succeeds.
	g.setErr(nil)
	clockMu.Lock()
	now = now.Add(remoteRetryAfter)
	clockMu.Unlock()
	if n, err := c.ActiveRemoteSessions(context.Background()); err != nil || n != 0 {
		t.Fatalf("count after recovery = %d, %v", n, err)
	}

	// An older count is served at once while a refresh is blocked.
	g2 := &gatedLister{release: make(chan struct{})}
	c2 := newAuditRemoteSessions(g2, nil)
	at := time.Now()
	c2.now = func() time.Time { return at }
	c2.count, c2.countAt, c2.valid = 7, at.Add(-remoteCountTTL), true
	start := time.Now()
	for range 3 {
		if n, err := c2.ActiveRemoteSessions(context.Background()); err != nil || n != 7 {
			t.Fatalf("stale count = %d, %v; want 7", n, err)
		}
	}
	if time.Since(start) > time.Second {
		t.Fatal("stale count waited for the refresh")
	}
	time.Sleep(20 * time.Millisecond)
	if n := g2.calls.Load(); n != 1 {
		t.Fatalf("audit list calls while stale = %d, want 1", n)
	}
	close(g2.release)
}
