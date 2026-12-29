package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	adminv1 "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/controlplane/policy"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/migrate"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// pgCounter is a pgx tracer that counts the database round trips, commits
// and pool acquires of the runtime pool and can add a fixed delay to every
// round trip and to every commit, which models the network to PostgreSQL
// and a synchronous replica (#409).
type pgCounter struct {
	rtt, commitDelay time.Duration
	spin             bool

	roundTrips, commits, acquires atomic.Int64
	dbTime, sequential, inflight  atomic.Int64

	mu      sync.Mutex
	sql     map[string]int
	sqlTime map[string]time.Duration
	inTx    map[*pgx.Conn]bool
}

func (c *pgCounter) note(sql string) {
	sql = strings.Join(strings.Fields(sql), " ")
	if len(sql) > 90 {
		sql = sql[:90]
	}
	c.mu.Lock()
	if c.sql != nil {
		c.sql[sql]++
	}
	c.mu.Unlock()
}

// commits reports whether sql on conn ends with a commit that waits for
// the write-ahead log: an explicit COMMIT, or a writing statement outside
// a transaction (autocommit).
func (c *pgCounter) commitsOn(conn *pgx.Conn, sql string) bool {
	word := strings.ToLower(strings.Fields(sql + " x")[0])
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inTx == nil {
		c.inTx = map[*pgx.Conn]bool{}
	}
	switch word {
	case "begin":
		c.inTx[conn] = true
		return false
	case "commit":
		delete(c.inTx, conn)
		return true
	case "rollback":
		delete(c.inTx, conn)
		return false
	case "insert", "update", "delete", "<copy":
		return !c.inTx[conn]
	}
	return false
}

func (c *pgCounter) roundTrip(conn *pgx.Conn, sql string) {
	c.start()
	c.note(sql)
	d := c.rtt
	if c.commitsOn(conn, sql) {
		c.commits.Add(1)
		d += c.commitDelay
	}
	c.wait(d)
}

// wait delays a round trip: by spinning when spin is set (exact, but
// it keeps a CPU busy), otherwise by sleeping (timer granularity makes
// that an upper bound).
func (c *pgCounter) wait(d time.Duration) {
	if d <= 0 {
		return
	}
	if !c.spin {
		time.Sleep(d)
		return
	}
	for end := time.Now().Add(d); time.Now().Before(end); {
		runtime.Gosched()
	}
}

type queryStartKey struct{}

type queryStart struct {
	sql string
	at  time.Time
}

func (c *pgCounter) TraceQueryStart(ctx context.Context, conn *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	c.roundTrip(conn, d.SQL)
	return context.WithValue(ctx, queryStartKey{}, queryStart{d.SQL, time.Now()})
}

// start counts a round trip, and a sequential one when no other round
// trip is in flight: round trips that overlap cost the latency of one.
func (c *pgCounter) start() {
	c.roundTrips.Add(1)
	if c.inflight.Add(1) == 1 {
		c.sequential.Add(1)
	}
}

func (c *pgCounter) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	c.inflight.Add(-1)
	if q, ok := ctx.Value(queryStartKey{}).(queryStart); ok {
		took := time.Since(q.at)
		c.dbTime.Add(int64(took))
		sql := strings.Join(strings.Fields(q.sql), " ")
		if len(sql) > 90 {
			sql = sql[:90]
		}
		c.mu.Lock()
		if c.sqlTime != nil {
			c.sqlTime[sql] += took
		}
		c.mu.Unlock()
	}
}

func (c *pgCounter) TraceBatchStart(ctx context.Context, conn *pgx.Conn, d pgx.TraceBatchStartData) context.Context {
	// A pipeline is one round trip; it commits when one of its statements
	// does.
	c.start()
	delay := c.rtt
	commits := false
	for _, q := range d.Batch.QueuedQueries {
		if c.commitsOn(conn, q.SQL) {
			commits = true
		}
	}
	if commits {
		c.commits.Add(1)
		delay += c.commitDelay
	}
	c.wait(delay)
	first := ""
	if len(d.Batch.QueuedQueries) > 1 {
		first = d.Batch.QueuedQueries[1].SQL
	}
	c.note("<batch> " + first)
	return context.WithValue(ctx, queryStartKey{}, queryStart{"<batch> " + first, time.Now()})
}
func (c *pgCounter) TraceBatchQuery(_ context.Context, _ *pgx.Conn, d pgx.TraceBatchQueryData) {
	c.note("  batch: " + d.SQL)
}
func (c *pgCounter) TraceBatchEnd(ctx context.Context, conn *pgx.Conn, _ pgx.TraceBatchEndData) {
	c.TraceQueryEnd(ctx, conn, pgx.TraceQueryEndData{})
}

func (c *pgCounter) TraceCopyFromStart(ctx context.Context, conn *pgx.Conn, d pgx.TraceCopyFromStartData) context.Context {
	c.roundTrip(conn, "<copy "+d.TableName.Sanitize()+">")
	return ctx
}
func (c *pgCounter) TraceCopyFromEnd(context.Context, *pgx.Conn, pgx.TraceCopyFromEndData) {
	c.inflight.Add(-1)
}

func (c *pgCounter) TraceAcquireStart(ctx context.Context, _ *pgxpool.Pool, _ pgxpool.TraceAcquireStartData) context.Context {
	c.acquires.Add(1)
	return ctx
}
func (c *pgCounter) TraceAcquireEnd(context.Context, *pgxpool.Pool, pgxpool.TraceAcquireEndData) {}

type pgCount struct{ roundTrips, sequential, commits, acquires, dbTime int64 }

func (c *pgCounter) snapshot() pgCount {
	return pgCount{c.roundTrips.Load(), c.sequential.Load(), c.commits.Load(), c.acquires.Load(), c.dbTime.Load()}
}

func (a pgCount) sub(b pgCount) pgCount {
	return pgCount{a.roundTrips - b.roundTrips, a.sequential - b.sequential, a.commits - b.commits, a.acquires - b.acquires, a.dbTime - b.dbTime}
}

func (a pgCount) add(b pgCount) pgCount {
	return pgCount{a.roundTrips + b.roundTrips, a.sequential + b.sequential, a.commits + b.commits, a.acquires + b.acquires, a.dbTime + b.dbTime}
}

// div averages n decisions, rounding to the nearest integer.
func (a pgCount) div(n int64) pgCount {
	r := func(v int64) int64 { return (v + n/2) / n }
	return pgCount{r(a.roundTrips), r(a.sequential), r(a.commits), r(a.acquires), a.dbTime / n}
}

func (c *pgCounter) startStatements() {
	c.mu.Lock()
	c.sql, c.sqlTime = map[string]int{}, map[string]time.Duration{}
	c.mu.Unlock()
}

func (c *pgCounter) statements() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	keys := make([]string, 0, len(c.sql))
	for k := range c.sql {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "  %4d  %9v  %s\n", c.sql[k], c.sqlTime[k].Round(time.Microsecond), k)
	}
	c.sql, c.sqlTime = nil, nil
	return b.String()
}

// decisionPath is the control plane side of one data plane decision with
// the real WS1 settings and application readers, WS2 identity, WS3 policy,
// WS9 audit store and WS11 signer on PostgreSQL. Only the key store is the
// in-memory one.
type decisionPath struct {
	counter  *pgCounter
	setup    *pgxpool.Pool
	auth     edgev1.AuthServiceServer
	access   edgev1.AccessServiceServer
	tokens   []string
	sessions []string
	apps     []string
}

func newDecisionPath(t *testing.T, users, apps int, rtt, commitDelay time.Duration) *decisionPath {
	t.Helper()
	ctx := context.Background()
	dsn := pgtest.Start(t)
	setup, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(setup.Close)
	migs, err := migrate.Load(os.DirFS(coretest.MigrationsDir()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&migrate.Runner{Pool: setup}).Up(ctx, migs); err != nil {
		t.Fatal(err)
	}
	// The modeled commit delay stands for the synchronous replica, so the
	// local disk flush is left out of the local time.
	if _, err := setup.Exec(ctx, `ALTER SYSTEM SET synchronous_commit = off`); err != nil {
		t.Fatal(err)
	}
	if _, err := setup.Exec(ctx, `SELECT pg_reload_conf()`); err != nil {
		t.Fatal(err)
	}
	counter := &pgCounter{}
	pcfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	pcfg.MaxConns = minPoolConns
	pcfg.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, pcfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	kp, err := envelope.NewRandomSoftwareProvider("test")
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(pool)
	srv := &adminapi.Server{Store: st, Envelope: env, BaseDomain: "access.example.com"}
	reg := prometheus.NewRegistry()
	cpm := metrics.NewControlPlane(reg)
	logger := slog.New(slog.DiscardHandler)
	d := pluginDeps{cfg: defaultConfig(), pool: pool, store: st, env: env, readers: adminapi.Reader{S: srv},
		logger: logger, cpMetrics: cpm, gatherer: reg, replica: "cp-test"}
	auditStore, err := audit.New(pool, audit.Options{Logger: logger, AuditEvents: cpm.AuditEvents})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := pki.New(pki.Config{TunnelEndpoints: []string{"tunnel.access.example.com:443"}, AllowSoftwareKeys: true},
		pki.Deps{DB: pool, Keys: pki.NewMemoryKeyStore(), Envelope: env, Audit: auditStore, Rays: d.readers, Logger: logger,
			Actor: func(context.Context) string { return "test" }})
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := signer.RotateSignerIfDue(ctx); err != nil {
		t.Fatal(err)
	}
	var p Plugged
	if err := plugIdentityAndPolicy(&p, d, auditStore, signer); err != nil {
		t.Fatal(err)
	}
	// The background jobs run as in a replica (WS2 writes deferred session
	// touches there).
	bctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for _, run := range p.Background {
		wg.Go(func() { run(bctx) })
	}
	t.Cleanup(func() { cancel(); wg.Wait() })

	// Seed: one identity provider, users with one portal session each in
	// group grp-ops, and applications under a 50-node policy whose
	// matching rule comes last (as TestDecisionLatencyPDP).
	idp := uuid.Must(uuid.NewV7()).String()
	if _, err := setup.Exec(ctx, `INSERT INTO identity_providers (id, display_name, type, issuer, client_id, client_secret_sealed,
		scopes, claims, enabled, created_at, updated_at) VALUES ($1, 'Test', 'keycloak', 'https://idp.example.org', 'zeroray', '\x00',
		'{openid}', '{}', true, now(), now())`, idp); err != nil {
		t.Fatal(err)
	}
	group := uuid.Must(uuid.NewV7()).String()
	if _, err := setup.Exec(ctx, `INSERT INTO groups (id, idp_id, external_id, display_name, created_at, last_seen_at) VALUES ($1, $2, 'grp-ops', 'Ops', now(), now())`, group, idp); err != nil {
		t.Fatal(err)
	}
	dp := &decisionPath{counter: counter, setup: setup, auth: p.Edge.Auth, access: p.Edge.Access}
	for i := range users {
		user, sess := uuid.Must(uuid.NewV7()).String(), uuid.Must(uuid.NewV7()).String()
		token := "test-session-token-" + strconv.Itoa(i) + "-" + sess
		sum := sha256.Sum256([]byte(token))
		if _, err := setup.Exec(ctx, `INSERT INTO users (id, idp_id, subject, username, email, created_at, last_seen_at)
			VALUES ($1, $2, $3, $3, $3 || '@example.org', now(), now())`, user, idp, "user-"+strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
		if _, err := setup.Exec(ctx, `INSERT INTO user_groups (user_id, group_id) VALUES ($1, $2)`, user, group); err != nil {
			t.Fatal(err)
		}
		if _, err := setup.Exec(ctx, `INSERT INTO sessions (id, token_sha256, kind, user_id, idp_id, amr, context_sha256, created_at,
			last_seen_at, idle_expires_at, expires_at, last_refresh_at) VALUES ($1, $2, 'portal', $3, $4, '{pwd}', '\x00', now(), now(),
			now() + interval '1 hour', now() + interval '8 hours', now())`, sess, sum[:], user, idp); err != nil {
			t.Fatal(err)
		}
		dp.tokens, dp.sessions = append(dp.tokens, token), append(dp.sessions, sess)
	}
	var rules []string
	for i := range 24 {
		rules = append(rules, fmt.Sprintf(`{"rule":"user","idp":"%s","in":["nobody-%d"]}`, idp, i))
		rules = append(rules, fmt.Sprintf(`{"rule":"group","idp":"%s","in":["grp-none-%d"]}`, idp, i))
	}
	rules = append(rules, fmt.Sprintf(`{"all":[{"rule":"group","idp":"%s","in":["grp-ops"]}]}`, idp))
	pid := uuid.Must(uuid.NewV7()).String()
	if err := (&policy.PGStore{Pool: setup}).CreatePolicy(ctx, policy.PolicyRecord{ID: pid, Name: "Fifty nodes", Kind: policy.KindPolicy,
		Enabled: true, Version: 1, Revision: 1, Document: json.RawMessage(`{"schema":"zeroray.policy/v1","root":{"any":[` + strings.Join(rules, ",") + `]}}`),
		CreatedAt: time.Now(), UpdatedAt: time.Now(), UpdatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	rayGroup := uuid.Must(uuid.NewV7()).String()
	if _, err := store.InsertRayGroup(ctx, setup, store.RayGroup{ID: rayGroup, Name: "dc1"}); err != nil {
		t.Fatal(err)
	}
	for i := range apps {
		slug := "app-" + strconv.Itoa(i)
		var body adminv1.CreateApplicationJSONRequestBody
		if err := json.Unmarshal([]byte(`{"name":"`+slug+`","slug":"`+slug+`","protocol":"https","target":{"host":"`+slug+
			`.internal.example.com","port":443},"ray_group_id":"`+rayGroup+`"}`), &body); err != nil {
			t.Fatal(err)
		}
		resp, err := srv.CreateApplication(ctx, adminv1.CreateApplicationRequestObject{Body: &body})
		if err != nil {
			t.Fatal(err)
		}
		created, ok := resp.(adminv1.CreateApplication201JSONResponse)
		if !ok {
			t.Fatalf("create application: %#v", resp)
		}
		dp.apps = append(dp.apps, created.Body.Id.String())
	}
	if _, err := setup.Exec(ctx, `UPDATE applications SET policy_id = $1`, pid); err != nil {
		t.Fatal(err)
	}
	counter.rtt, counter.commitDelay = rtt, commitDelay
	return dp
}

func decisionContext(i int) *edgev1.RequestContext {
	return &edgev1.RequestContext{ClientIp: "198.51.100." + strconv.Itoa(1+i%250), UserAgent: "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
		RequestId: "req-" + strconv.Itoa(i)}
}

// decide is what the data plane's PEP does for a request without a usable
// grant (internal/dataplane/edge/pep.go decide): GetSession with touch,
// then Authorize.
func (dp *decisionPath) decide(ctx context.Context, user, app int) error {
	rc := decisionContext(user)
	if _, err := dp.auth.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: dp.tokens[user], Context: rc, Touch: true}); err != nil {
		return fmt.Errorf("GetSession: %w", err)
	}
	resp, err := dp.access.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: dp.tokens[user], ApplicationId: dp.apps[app], Context: rc})
	if err != nil {
		return fmt.Errorf("Authorize: %w", err)
	}
	if resp.GetDecision().GetGrant() == nil {
		return fmt.Errorf("Authorize: no grant: %v", resp.GetDecision())
	}
	return nil
}

// touchDue moves the session's last use back, so the next touch writes it
// (touchGranularity is 5 seconds).
func (dp *decisionPath) touchDue(t *testing.T, user int) {
	t.Helper()
	if _, err := dp.setup.Exec(context.Background(), `UPDATE sessions SET last_seen_at = last_seen_at - interval '10 seconds' WHERE id = $1`,
		dp.sessions[user]); err != nil {
		t.Fatal(err)
	}
}

func percentile(d []time.Duration, p int) time.Duration {
	slices.Sort(d)
	return d[(len(d)-1)*p/100]
}

// TestDecisionPathRoundTrips is the measurement of issue #409 for
// NFR-PERF-03 (ADR-0089): the database round trips (and how many of them
// do not overlap), commits and pool acquires of one complete decision,
// that is the data plane's GetSession with touch and then Authorize with
// its grant and audit event, with and without a due session touch, and
// the decision time with a modeled HA database: every round trip
// ZERORAY_DECISION_RTT (default 500µs) and every commit additionally
// ZERORAY_DECISION_COMMIT (default 3ms). The modeled time is the local
// time with the local round trips replaced by modeled ones and the commit
// delay added. With ZERORAY_DECISION_INJECT=1 the delays are spun in the
// tracer instead. With ZERORAY_DECISION_CONCURRENCY=n it also runs n
// concurrent decision loops with slept delays (timer granularity makes
// those an upper bound) and reports their percentiles.
//
// It always checks the budget of the decision path (maxDecisionRoundTrips,
// maxDecisionCommits), so a change that adds a round trip or a commit to
// it fails here.
func TestDecisionPathRoundTrips(t *testing.T) {
	rtt, commit := envDuration(t, "ZERORAY_DECISION_RTT", 500*time.Microsecond), envDuration(t, "ZERORAY_DECISION_COMMIT", 3*time.Millisecond)
	inject := os.Getenv("ZERORAY_DECISION_INJECT") == "1"
	const users, apps = 40, 20
	dp := newDecisionPath(t, users, apps, 0, 0)
	ctx := context.Background()
	// Warm up: every session gets its request context and every pool
	// connection its statement cache.
	for u := range users {
		for a := range 3 {
			if err := dp.decide(ctx, u, (u+a)%apps); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The local round trip (through the container's port mapping) is
	// replaced by the modeled one.
	var pings []time.Duration
	for range 300 {
		s := time.Now()
		if _, err := dp.setup.Exec(ctx, `SELECT 1`); err != nil {
			t.Fatal(err)
		}
		pings = append(pings, time.Since(s))
	}
	localRTT := percentile(pings, 50)
	var syncCommit string
	if err := dp.setup.QueryRow(ctx, `SHOW synchronous_commit`).Scan(&syncCommit); err != nil {
		t.Fatal(err)
	}
	t.Logf("local synchronous_commit %s", syncCommit)
	if inject {
		dp.counter.rtt, dp.counter.commitDelay, dp.counter.spin = rtt, commit, true
	}

	type result struct {
		name      string
		count     pgCount
		gsCount   pgCount
		local     []time.Duration
		statement string
	}
	run := func(name string, due bool) result {
		r := result{name: name}
		const runs = 200
		var total, gsTotal pgCount
		for i := range runs {
			u, a := i%users, (i*7)%apps
			if due {
				dp.touchDue(t, u)
			}
			if i == runs-1 {
				dp.counter.startStatements()
			}
			before := dp.counter.snapshot()
			start := time.Now()
			rc := decisionContext(u)
			if _, err := dp.auth.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: dp.tokens[u], Context: rc, Touch: true}); err != nil {
				t.Fatal(err)
			}
			mid := dp.counter.snapshot()
			resp, err := dp.access.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: dp.tokens[u], ApplicationId: dp.apps[a], Context: rc})
			if err != nil || resp.GetDecision().GetGrant() == nil {
				t.Fatalf("Authorize: %v %v", resp, err)
			}
			r.local = append(r.local, time.Since(start))
			after := dp.counter.snapshot()
			c, g := after.sub(before), mid.sub(before)
			total, gsTotal = total.add(c), gsTotal.add(g)
		}
		r.statement = dp.counter.statements()
		r.count, r.gsCount = total.div(runs), gsTotal.div(runs)
		return r
	}
	for _, r := range []result{run("touch not due", false), run("touch due", true)} {
		p50, p95 := percentile(r.local, 50), percentile(r.local, 95)
		// Overlapping round trips cost the latency of one.
		model := time.Duration(r.count.sequential)*(rtt-localRTT) + time.Duration(r.count.commits)*commit
		counts := fmt.Sprintf("%d round trips, %d of them sequential (GetSession %d), %d commits (GetSession %d), %d pool acquires",
			r.count.roundTrips, r.count.sequential, r.gsCount.roundTrips, r.count.commits, r.gsCount.commits, r.count.acquires)
		if inject {
			t.Logf("%s: %s; injected %v per round trip, +%v per commit: p50 %v, p95 %v", r.name, counts, rtt, commit, p50, p95)
		} else {
			t.Logf("%s: %s; local p50 %v, p95 %v (local round trip %v); modeled with %v per round trip and +%v per commit: p50 %v, p95 %v",
				r.name, counts, p50, p95, localRTT, rtt, commit, p50+model, p95+model)
		}
		t.Logf("statements of the last %s decision:\n%s", r.name, r.statement)
		// How many round trips overlap depends on scheduling, so only the
		// totals are checked.
		if r.count.roundTrips > maxDecisionRoundTrips || r.count.commits > maxDecisionCommits {
			t.Errorf("%s: a decision takes %d round trips and %d commits, budget %d and %d (NFR-PERF-03, ADR-0089)",
				r.name, r.count.roundTrips, r.count.commits, maxDecisionRoundTrips, maxDecisionCommits)
		}
	}

	n, _ := strconv.Atoi(os.Getenv("ZERORAY_DECISION_CONCURRENCY"))
	if n <= 0 {
		return
	}
	dp.counter.rtt, dp.counter.commitDelay, dp.counter.spin = rtt, commit, false
	const perWorker = 50
	var (
		mu  sync.Mutex
		all []time.Duration
		wg  sync.WaitGroup
	)
	start := time.Now()
	for w := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range perWorker {
				u, a := (w+i*n)%users, (w*3+i)%apps
				s := time.Now()
				if err := dp.decide(ctx, u, a); err != nil {
					t.Error(err)
					return
				}
				took := time.Since(s)
				mu.Lock()
				all = append(all, took)
				mu.Unlock()
				time.Sleep(time.Millisecond)
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	if len(all) > 0 {
		t.Logf("%d concurrent loops, injected %v per round trip and +%v per commit: %d decisions in %v (%.0f/s), p50 %v, p95 %v, p99 %v",
			n, rtt, commit, len(all), elapsed.Round(time.Millisecond), float64(len(all))/elapsed.Seconds(),
			percentile(all, 50), percentile(all, 95), percentile(all, 99))
	}
}

// The budget of one decision, with or without a due session touch
// (ADR-0089): the data plane's GetSession and Authorize with its grant and
// audit event. The issue asked for at most about 8 round trips and one
// commit, which fit NFR-PERF-03 with 0.5 ms per round trip and 3 ms per
// synchronous commit.
const (
	maxDecisionRoundTrips = 6
	maxDecisionCommits    = 1
)

func envDuration(t *testing.T, name string, def time.Duration) time.Duration {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return d
}

// TestDecisionGrantInsertFails covers ADR-0089 decision 5 (FR-AUD-01,
// FR-POL-04) with the real WS9 audit store: when the grant insert that
// the PDP queues in AppendWith fails inside the group transaction, with
// the caller's own error (SQLSTATE 23514) or a database-wide one (57014),
// Authorize answers UNAVAILABLE, and neither a grant nor the decision's
// audit event is stored.
func TestDecisionGrantInsertFails(t *testing.T) {
	dp := newDecisionPath(t, 1, 1, 0, 0)
	ctx := context.Background()
	count := func(table string) int {
		t.Helper()
		var n int
		if err := dp.setup.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, code := range []string{"23514", "57014"} {
		t.Run(code, func(t *testing.T) {
			if _, err := dp.setup.Exec(ctx, `CREATE OR REPLACE FUNCTION test_fail_grant() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN RAISE EXCEPTION 'test grant insert failure' USING ERRCODE = '`+code+`'; END $$;
				DROP TRIGGER IF EXISTS test_fail_grant ON access_grants;
				CREATE TRIGGER test_fail_grant BEFORE INSERT ON access_grants FOR EACH ROW EXECUTE FUNCTION test_fail_grant()`); err != nil {
				t.Fatal(err)
			}
			rc := decisionContext(0)
			if _, err := dp.auth.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: dp.tokens[0], Context: rc, Touch: true}); err != nil {
				t.Fatal(err)
			}
			grants, events := count("access_grants"), count("audit_events")
			_, err := dp.access.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: dp.tokens[0], ApplicationId: dp.apps[0], Context: rc})
			if status.Code(err) != codes.Unavailable {
				t.Fatalf("Authorize with a failing grant insert: %v, want Unavailable", err)
			}
			if g, e := count("access_grants"), count("audit_events"); g != grants || e != events {
				t.Errorf("stored %d grants and %d audit events for a failed decision, want none", g-grants, e-events)
			}
		})
	}
	if _, err := dp.setup.Exec(ctx, `DROP TRIGGER test_fail_grant ON access_grants`); err != nil {
		t.Fatal(err)
	}
	if err := dp.decide(ctx, 0, 0); err != nil {
		t.Fatalf("decision after the failure: %v", err)
	}
}
