package observability

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/migrate"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// cluster is one PostgreSQL container shared by the subtests of a test;
// every subtest gets its own database with all repository migrations,
// used through the runtime role (ADR-0006).
type cluster struct {
	dsn string
	n   atomic.Int32
}

const appPassword = "test-only-app"

func startCluster(t *testing.T) *cluster {
	t.Helper()
	dsn := pgtest.Start(t)
	pool := newPool(t, dsn)
	if _, err := pool.Exec(t.Context(), "CREATE ROLE zeroray_app LOGIN PASSWORD '"+appPassword+"' NOSUPERUSER NOCREATEDB NOCREATEROLE"); err != nil {
		t.Fatal(err)
	}
	return &cluster{dsn: dsn}
}

func newPool(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// clock is a manual clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// fakeRays is a RayLookup. err, when set, fails every lookup; calls
// counts the lookups.
type fakeRays struct {
	mu    sync.Mutex
	byID  map[string]adminapi.Ray
	err   error
	calls int
}

func (f *fakeRays) remove(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.byID, id)
}

func (f *fakeRays) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeRays) lookups() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeRays) put(id, name string, revoked bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := uuid.MustParse(id)
	c := adminapi.Ray{Id: &u, Name: name}
	if revoked {
		st := adminapi.RayStateRevoked
		c.State = &st
	}
	f.byID[id] = c
}

func (f *fakeRays) GetRay(_ context.Context, id string) (adminapi.Ray, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return adminapi.Ray{}, f.err
	}
	c, ok := f.byID[id]
	if !ok {
		return c, contracts.ErrNotFound
	}
	return c, nil
}

// fakeCerts is a CertificateLister.
type fakeCerts struct {
	mu    sync.Mutex
	certs []adminapi.Certificate
	err   error
}

func (f *fakeCerts) ListCertificates(_ context.Context, _ contracts.ListOptions) (contracts.Page[adminapi.Certificate], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return contracts.Page[adminapi.Certificate]{Items: append([]adminapi.Certificate(nil), f.certs...)}, f.err
}

func (f *fakeCerts) set(id, name string, notAfter time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := uuid.MustParse(id)
	f.certs = []adminapi.Certificate{{Id: &u, Name: name, NotAfter: &notAfter, Hostnames: []string{"portal.example.test"}}}
}

// env is one test database with a Service on a manual clock.
type env struct {
	t        *testing.T
	owner    *pgxpool.Pool
	svc      *Service
	clock    *clock
	reg      *prometheus.Registry
	m        *metrics.ControlPlane
	conns    *fakeRays
	certs    *fakeCerts
	revision atomic.Uint64
	sessions atomic.Int64
}

// sessionsFunc adapts a function to SessionCounter.
type sessionsFunc func(context.Context) (int, error)

func (f sessionsFunc) ActiveSessions(ctx context.Context) (int, error) { return f(ctx) }

var start = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

func (c *cluster) newEnv(t *testing.T) *env {
	t.Helper()
	ctx := t.Context()
	name := fmt.Sprintf("obs_%d", c.n.Add(1))
	root := newPool(t, c.dsn)
	if _, err := root.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(c.dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	owner := newPool(t, u.String())
	if _, err := owner.Exec(ctx, "GRANT USAGE ON SCHEMA public TO zeroray_app"); err != nil {
		t.Fatal(err)
	}
	migs, err := migrate.Load(os.DirFS("../../../db/migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&migrate.Runner{Pool: owner}).Up(ctx, migs); err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("zeroray_app", appPassword)
	app := newPool(t, u.String())

	e := &env{t: t, owner: owner, clock: &clock{t: start}, reg: prometheus.NewRegistry(),
		conns: &fakeRays{byID: map[string]adminapi.Ray{}}, certs: &fakeCerts{}}
	e.m = metrics.NewControlPlane(e.reg)
	e.svc, err = New(Options{
		Pool: app, Replica: "controlplane-0", Version: "1.0.0-test",
		Metrics: e.m, Gatherer: e.reg,
		Rays: e.conns, Certificates: e.certs,
		Revisions: RevisionFunc(func(context.Context) (uint64, error) { return e.revision.Load(), nil }),
		Sessions:  sessionsFunc(func(context.Context) (int, error) { return int(e.sessions.Load()), nil }),
		Now:       e.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// tunnel describes one ray tunnel in a data plane report.
type tunnel struct {
	id, ray, group string
	state          edgev1.TunnelState
	revision       uint64
}

// report sends a full tunnel report of replica.
func (e *env) report(replica string, revision uint64, tunnels ...tunnel) {
	e.t.Helper()
	req := &edgev1.ReportTunnelsRequest{ObservedAt: timestamppb.New(e.clock.Now()), Full: true, ConfigRevision: revision}
	for _, tn := range tunnels {
		st := tn.state
		if st == edgev1.TunnelState_TUNNEL_STATE_UNSPECIFIED {
			st = edgev1.TunnelState_TUNNEL_STATE_CONNECTED
		}
		req.Tunnels = append(req.Tunnels, &edgev1.TunnelStatus{
			TunnelId: tn.id, RayId: tn.ray, RayGroupId: tn.group, State: st,
			RayVersion: "1.0.0", Status: commonv1.ComponentStatus_COMPONENT_STATUS_READY,
			RayConfigRevision: tn.revision, ConnectedAt: timestamppb.New(start),
		})
	}
	if err := e.svc.ReportTunnels(e.t.Context(), replica, req); err != nil {
		e.t.Fatal(err)
	}
}

// tick advances the clock by step, then calls each (for example a data
// plane report), publishes this replica's samples and runs detection when
// a detection interval has passed. It returns the elapsed time when cond
// first holds after a detection run, or fails after limit.
func (e *env) until(limit time.Duration, each func(), cond func() bool) time.Duration {
	e.t.Helper()
	const step = 5 * time.Second
	var since time.Duration
	var sinceDetect time.Duration
	for elapsed := time.Duration(0); elapsed <= limit; elapsed += step {
		e.clock.Advance(step)
		since += step
		sinceDetect += step
		if each != nil {
			each()
		}
		if err := e.svc.PublishOnce(e.t.Context()); err != nil {
			e.t.Fatal(err)
		}
		if sinceDetect >= e.svc.DetectInterval() {
			sinceDetect = 0
			if err := e.svc.DetectOnce(e.t.Context()); err != nil {
				e.t.Fatal(err)
			}
			if cond() {
				return since
			}
		}
	}
	e.t.Fatalf("condition not reached within %s", limit)
	return 0
}

// openIssues returns the open issues by dedup key.
func (e *env) openIssues() map[string]adminapi.Issue {
	e.t.Helper()
	open := adminapi.ListIssuesParamsStateOpen
	resp, err := e.svc.ListIssues(e.t.Context(), adminapi.ListIssuesRequestObject{Params: adminapi.ListIssuesParams{State: &open}})
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]adminapi.Issue{}
	for _, is := range resp.(adminapi.ListIssues200JSONResponse).Items {
		key := is.Category
		if is.Subject != nil {
			key += ":" + is.Subject.Id.String()
		}
		out[key] = is
	}
	return out
}

func (e *env) hasOpen(key string) func() bool {
	return func() bool { _, ok := e.openIssues()[key]; return ok }
}

func (e *env) notOpen(key string) func() bool {
	return func() bool { _, ok := e.openIssues()[key]; return !ok }
}

// componentID returns the Admin API ID of a registered component.
func (e *env) componentID(kind, key string) string {
	e.t.Helper()
	var id uuid.UUID
	if err := e.owner.QueryRow(e.t.Context(), `SELECT id FROM components WHERE kind = $1 AND external_key = $2`, kind, key).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id.String()
}

var errTest = errors.New("test: source unavailable")

func testGauge(t *testing.T, g prometheus.Gauge) float64 {
	t.Helper()
	return testutil.ToFloat64(g)
}
