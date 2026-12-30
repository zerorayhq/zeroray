// Package load is the load test of WS13 (NFR-PERF-01 sizing, NFR-PERF-02
// added latency, NFR-PERF-03 policy evaluation time, NFR-PERF-04 policy
// decision time): it publishes applications
// behind rays, logs in many sessions and lets every session open
// applications for a fixed time, then reports client latency, errors and,
// when metrics URLs are given, the data plane's added latency and the control
// plane's evaluation and decision times from their Prometheus histograms
// (api/spec/observability.md). It runs against harness.System, so the same
// code drives a live installation (cmd/loadtest) and the simulated system
// (the smoke test).
package load

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	platformmetrics "github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// Sizing of NFR-PERF-01.
const (
	SizingSessions = 500
	SizingApps     = 200
	SizingRays     = 50
)

// Metric names from api/spec/observability.md.
const (
	MetricAddedLatency = "zeroray_dataplane_http_request_duration_seconds"
	// MetricDecisionTime times the whole policy decision (NFR-PERF-04).
	MetricDecisionTime = "zeroray_controlplane_policy_decision_duration_seconds"
	// MetricDecisionPhase times the phases of a decision (ADR-0090
	// decision 3); the report shows its p95 per phase, for information,
	// and checks the evaluate phase against NFR-PERF-03 (ADR-0093).
	MetricDecisionPhase = "zeroray_controlplane_policy_decision_phase_duration_seconds"
	// PhaseEvaluate is the phase of MetricDecisionPhase that NFR-PERF-03
	// bounds: matching the request against the rules of its policy.
	PhaseEvaluate = "evaluate"
)

// Thresholds are the pass criteria.
type Thresholds struct {
	// MaxErrorRate is the largest share of failed requests (default 0.001).
	MaxErrorRate float64
	// AddedLatencyP95 bounds the data plane's added latency (NFR-PERF-02,
	// default 20 ms); checked only with a data plane metrics URL.
	AddedLatencyP95 time.Duration
	// EvaluationP95 bounds the policy evaluation time, the evaluate phase
	// of a decision (NFR-PERF-03, default 10 ms); checked only with a
	// control plane metrics URL.
	EvaluationP95 time.Duration
	// DecisionP95 bounds the whole policy decision time (NFR-PERF-04,
	// default 50 ms, ADR-0093); checked only with a control plane metrics
	// URL.
	DecisionP95 time.Duration
}

// Config describes one run.
type Config struct {
	Sessions int
	Apps     int
	Rays     int
	// Duration of the measured phase after warm-up.
	Duration time.Duration
	// AppsPerSession is how many applications each session uses (default
	// 4): session i uses applications i, i+1, ... modulo Apps, so every
	// application is in use once Sessions*AppsPerSession >= Apps.
	AppsPerSession int
	// Think is the interval between two scheduled requests of one session
	// (default 1 s, so 500 sessions offer about 500 requests per second).
	// The schedule is fixed (open model): a session whose previous request
	// is still in flight when its next one is due misses that request, and
	// a missed request counts as a failure.
	Think time.Duration
	// RequestTimeout bounds one request (default 2 s); a request that runs
	// over it fails. Requests still in flight when the measured phase ends
	// are waited for and counted.
	RequestTimeout time.Duration
	// Users log in round robin; every user must be in sys.AllowedGroup().
	// A user holds several sessions when there are fewer users than
	// sessions; its logins run one after another because each needs a fresh
	// TOTP code.
	Users []harness.User
	// LoginInterval is the least time between the starts of two logins
	// across all users (default 0: no pacing). All logins of a load run
	// come from one client address, and the data plane limits requests per
	// client address (section 8.3), so a run with many users paces its
	// logins below that limit. Only the login phase is paced; the measured
	// phase is not. The slot is taken before a login's TOTP wait, so with
	// fewer users than 30 s / LoginInterval several callbacks can still
	// reach the data plane together at a TOTP period boundary.
	LoginInterval time.Duration
	// DataPlaneMetrics and ControlPlaneMetrics are /metrics URLs; optional.
	DataPlaneMetrics    []string
	ControlPlaneMetrics []string
	// MetricsClient fetches the metrics URLs (default http.DefaultClient).
	MetricsClient *http.Client
	Thresholds    Thresholds
	// Logf receives progress lines; never secrets.
	Logf func(format string, args ...any)
}

func (c *Config) defaults() error {
	if c.Sessions < 1 || c.Apps < 1 || c.Rays < 1 {
		return errors.New("sessions, applications and rays must be at least 1")
	}
	if c.Rays > c.Apps {
		return errors.New("more rays than applications: every ray group needs an application")
	}
	if len(c.Users) == 0 {
		return errors.New("no users")
	}
	if c.Duration <= 0 {
		c.Duration = time.Minute
	}
	if c.AppsPerSession <= 0 {
		c.AppsPerSession = 4
	}
	c.AppsPerSession = min(c.AppsPerSession, c.Apps)
	if c.Think <= 0 {
		c.Think = time.Second
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 2 * time.Second
	}
	if c.MetricsClient == nil {
		c.MetricsClient = http.DefaultClient
	}
	if c.Thresholds.MaxErrorRate == 0 {
		c.Thresholds.MaxErrorRate = 0.001
	}
	if c.Thresholds.AddedLatencyP95 == 0 {
		c.Thresholds.AddedLatencyP95 = 20 * time.Millisecond
	}
	if c.Thresholds.EvaluationP95 == 0 {
		c.Thresholds.EvaluationP95 = 10 * time.Millisecond
	}
	if c.Thresholds.DecisionP95 == 0 {
		c.Thresholds.DecisionP95 = 50 * time.Millisecond
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
	return nil
}

// Report is the result of a run.
type Report struct {
	Mode                 harness.Mode
	Sessions, Apps, Rays int
	Users                int
	Duration, Think      time.Duration
	// Scheduled requests: Requests were sent, Missed were due while the
	// session's previous request was still in flight. Failures include the
	// missed ones.
	Scheduled, Requests, Missed     int
	Failures                        int
	ClientP50, ClientP95, ClientP99 time.Duration
	// AddedP95, EvaluationP95 and DecisionP95 are -1 when no metrics URL
	// was given or the histogram did not move; the Bucket fields hold the
	// histogram bucket bounds the p95 falls between.
	AddedP95, EvaluationP95, DecisionP95          time.Duration
	AddedBucket, EvaluationBucket, DecisionBucket [2]time.Duration
	FailureSamples                                []string
	Thresholds                                    Thresholds
	// DecisionPhases is the p95 of each decision phase that moved during
	// the run, in the order of platformmetrics.DecisionPhases; informational,
	// not a check (ADR-0090 decision 3); the evaluate phase is checked
	// separately as EvaluationP95 (NFR-PERF-03).
	DecisionPhases []PhaseP95
}

// PhaseP95 is the p95 of one decision phase.
type PhaseP95 struct {
	Phase   string
	P95     time.Duration
	Bucket  [2]time.Duration
	Samples uint64
}

// Offered is the request rate the schedule asks for, per second.
func (r *Report) Offered() float64 {
	if r.Think <= 0 {
		return 0
	}
	return float64(r.Sessions) / r.Think.Seconds()
}

// Achieved is the rate of requests actually sent, per second.
func (r *Report) Achieved() float64 {
	if r.Duration <= 0 {
		return 0
	}
	return float64(r.Requests) / r.Duration.Seconds()
}

// ErrorRate is Failures / Scheduled.
func (r *Report) ErrorRate() float64 {
	if r.Scheduled == 0 {
		return 1
	}
	return float64(r.Failures) / float64(r.Scheduled)
}

// MinAchievedShare is the share of the offered request rate a run must
// send: a stalling installation must not pass by receiving fewer requests.
const MinAchievedShare = 0.95

// Checks lists every criterion with its result.
func (r *Report) Checks() []Check {
	c := []Check{{
		Name: "achieved request rate", Pass: r.Requests > 0 && r.Achieved() >= MinAchievedShare*r.Offered(),
		Value: fmt.Sprintf("%.1f/s (%d requests)", r.Achieved(), r.Requests),
		Limit: fmt.Sprintf(">= %.0f%% of %.1f/s offered", 100*MinAchievedShare, r.Offered()),
	}, {
		Name: "error rate (failed, timed out and missed requests)", Pass: r.ErrorRate() <= r.Thresholds.MaxErrorRate,
		Value: fmt.Sprintf("%.4f%% (%d of %d, %d missed)", 100*r.ErrorRate(), r.Failures, r.Scheduled, r.Missed),
		Limit: fmt.Sprintf("<= %.4f%%", 100*r.Thresholds.MaxErrorRate),
	}}
	add := func(name string, got time.Duration, bucket [2]time.Duration, limit time.Duration) {
		if got < 0 {
			c = append(c, Check{Name: name, Skipped: true, Limit: "< " + limit.String()})
			return
		}
		c = append(c, Check{Name: name, Pass: got < limit, Limit: "< " + limit.String(),
			Value: fmt.Sprintf("%s (bucket %s to %s)", got, bucket[0], bucket[1])})
	}
	add("NFR-PERF-02 added latency p95 (data plane metric)", r.AddedP95, r.AddedBucket, r.Thresholds.AddedLatencyP95)
	add(CheckEvaluation, r.EvaluationP95, r.EvaluationBucket, r.Thresholds.EvaluationP95)
	add(CheckDecision, r.DecisionP95, r.DecisionBucket, r.Thresholds.DecisionP95)
	c = append(c, Check{
		Name: "NFR-PERF-01 sizing", Pass: r.Sessions >= SizingSessions && r.Apps >= SizingApps && r.Rays >= SizingRays,
		Value: fmt.Sprintf("%d sessions, %d applications, %d rays", r.Sessions, r.Apps, r.Rays),
		Limit: fmt.Sprintf(">= %d, %d, %d", SizingSessions, SizingApps, SizingRays),
	})
	return c
}

// Names of the control plane checks in the report's check table
// (ADR-0093).
const (
	CheckEvaluation = "NFR-PERF-03 policy evaluation p95 (control plane metric, phase evaluate)"
	CheckDecision   = "NFR-PERF-04 policy decision p95 (control plane metric)"
)

// Result is "pass" when every check ran and passed, "incomplete" when none
// failed but one was not measured, and "fail" otherwise. Only "pass" is
// evidence.
func (r *Report) Result() string {
	res := "pass"
	for _, c := range r.Checks() {
		switch {
		case c.Skipped:
			res = "incomplete"
		case !c.Pass:
			return "fail"
		}
	}
	return res
}

// Check is one pass criterion.
type Check struct {
	Name, Value, Limit string
	Pass, Skipped      bool
}

// Passed reports whether the result is "pass". The sizing check is part of
// it, so a scaled-down run never passes as NFR-PERF-01 evidence, and so are
// the latency checks, so a run without metrics URLs never passes either.
func (r *Report) Passed() bool { return r.Result() == "pass" }

// Markdown renders the report.
func (r *Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Load test report (NFR-PERF-01)\n\n")
	fmt.Fprintf(&b, "Target: %s. %d sessions from %d users, %d applications, %d rays, %s measured, %s think time per session.\n\n",
		r.Mode, r.Sessions, r.Users, r.Apps, r.Rays, r.Duration, r.Think)
	switch r.Result() {
	case "pass":
		b.WriteString("**Result: pass.**\n\n")
	case "incomplete":
		b.WriteString("**Result: incomplete.** A latency target was not measured, so this report is not evidence.\n\n")
	default:
		b.WriteString("**Result: fail.**\n\n")
	}
	b.WriteString("| Check | Value | Limit | Result |\n| --- | --- | --- | --- |\n")
	for _, c := range r.Checks() {
		res := "pass"
		switch {
		case c.Skipped:
			res, c.Value = "**not measured** (no metrics URL)", "n/a"
		case !c.Pass:
			res = "**fail**"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", c.Name, c.Value, c.Limit, res)
	}
	if len(r.DecisionPhases) > 0 {
		b.WriteString("\nDecision phases (informational, not a check; phases may overlap, see ADR-0090; NFR-PERF-03 checks the evaluate phase above):\n\n")
		b.WriteString("| Phase | p95 | Bucket | Decisions |\n| --- | --- | --- | --- |\n")
		for _, ph := range r.DecisionPhases {
			fmt.Fprintf(&b, "| %s | %s | %s to %s | %d |\n", ph.Phase, ph.P95, ph.Bucket[0], ph.Bucket[1], ph.Samples)
		}
	}
	fmt.Fprintf(&b, "\nClient latency, including the network and the target: p50 %s, p95 %s, p99 %s over %d requests.\n",
		r.ClientP50, r.ClientP95, r.ClientP99, r.Requests)
	fmt.Fprintf(&b, "\nThe p95 values are interpolated inside the histogram bucket shown, as Prometheus' histogram_quantile does; "+
		"a value near a limit inside a wider bucket is borderline.\n")
	fmt.Fprintf(&b, "\nNot covered by this run: the 2,000 named users of NFR-PERF-01 (this run logged in %d users).\n", r.Users)
	if len(r.FailureSamples) > 0 {
		b.WriteString("\nFirst failures:\n\n")
		for _, f := range r.FailureSamples {
			fmt.Fprintf(&b, "- %s\n", f)
		}
	}
	return b.String()
}

// Run sets up the applications, rays and sessions, measures for
// cfg.Duration and returns the report. Rays it started are stopped
// before it returns.
func Run(ctx context.Context, sys harness.System, cfg Config) (*Report, error) {
	if err := cfg.defaults(); err != nil {
		return nil, err
	}
	run := harness.RunID()
	idp, err := sys.IdPID(ctx)
	if err != nil {
		return nil, err
	}

	cfg.Logf("enrolling %d rays", cfg.Rays)
	groups := make([]uuid.UUID, cfg.Rays)
	var stops []func()
	defer func() {
		for _, stop := range stops {
			stop()
		}
	}()
	for i := range groups {
		conn, err := harness.EnrollRay(ctx, sys, fmt.Sprintf("e2e-load-%s-%d", run, i))
		if err != nil {
			return nil, fmt.Errorf("ray %d: %w", i, err)
		}
		stops = append(stops, conn.Stop)
		groups[i] = conn.GroupID
	}

	cfg.Logf("publishing %d applications", cfg.Apps)
	policy, err := harness.CreatePolicy(ctx, sys, "e2e-load-"+run, harness.GroupRule(idp, sys.AllowedGroup()))
	if err != nil {
		return nil, err
	}
	apps := make([]*harness.HTTPApp, cfg.Apps)
	for i := range apps {
		slug := fmt.Sprintf("e2e-load-%s-%d", run, i)
		if apps[i], err = harness.CreateHTTPApp(ctx, sys, groups[i%len(groups)], slug, "E2E load "+slug); err != nil {
			return nil, err
		}
		if err := harness.AssignPolicy(ctx, sys, apps[i], policy); err != nil {
			return nil, err
		}
	}

	sessions, err := login(ctx, sys, cfg)
	if err != nil {
		return nil, err
	}

	_, _, expect := sys.Target()
	// Warm-up: every session opens its applications once through the
	// portal handoff (single sign-on), which sets the application cookies
	// the measured requests use.
	cfg.Logf("warming up: %d applications per session", cfg.AppsPerSession)
	for i, s := range sessions {
		for _, app := range sessionApps(apps, i, cfg.AppsPerSession) {
			err := harness.Eventually(ctx, sys.Timeout(), func(ctx context.Context) (bool, error) {
				p, err := s.Open(ctx, app.URL)
				return err == nil && p.Status == http.StatusOK && strings.Contains(p.Body, expect), err
			})
			if err != nil {
				return nil, fmt.Errorf("warm-up of %s: %w", app.Slug, err)
			}
		}
	}

	before, err := scrapeAll(ctx, cfg)
	if err != nil {
		return nil, err
	}
	cfg.Logf("measuring %d sessions for %s", len(sessions), cfg.Duration)
	res := measure(ctx, cfg, sessions, apps, expect)
	after, err := scrapeAll(ctx, cfg)
	if err != nil {
		return nil, err
	}

	r := &Report{Mode: sys.Mode(), Sessions: len(sessions), Apps: cfg.Apps, Rays: cfg.Rays,
		Users: min(len(cfg.Users), cfg.Sessions), Duration: cfg.Duration, Think: cfg.Think, Thresholds: cfg.Thresholds,
		Scheduled: res.scheduled, Requests: res.launched, Missed: res.missed, Failures: res.failures, FailureSamples: res.samples,
		AddedP95: -1, EvaluationP95: -1, DecisionP95: -1}
	sort.Slice(res.latencies, func(i, j int) bool { return res.latencies[i] < res.latencies[j] })
	r.ClientP50, r.ClientP95, r.ClientP99 = pct(res.latencies, 0.50), pct(res.latencies, 0.95), pct(res.latencies, 0.99)
	if len(cfg.DataPlaneMetrics) > 0 {
		r.AddedP95, r.AddedBucket = quantileBucket(after.dp.delta(before.dp, MetricAddedLatency), 0.95)
	}
	if len(cfg.ControlPlaneMetrics) > 0 {
		r.controlPlane(before.cp, after.cp)
	}
	return r, nil
}

// controlPlane fills the control plane's results from two scrapes: the
// whole decision (NFR-PERF-04), its evaluate phase (NFR-PERF-03) and the
// informational table of all phases.
func (r *Report) controlPlane(before, after families) {
	r.DecisionP95, r.DecisionBucket = quantileBucket(after.delta(before, MetricDecisionTime), 0.95)
	r.EvaluationP95, r.EvaluationBucket = quantileBucket(after.delta(before, phaseKey(MetricDecisionPhase, PhaseEvaluate)), 0.95)
	r.DecisionPhases = decisionPhases(before, after)
}

// decisionPhases is the p95 of every decision phase observed between
// before and after.
func decisionPhases(before, after families) []PhaseP95 {
	var out []PhaseP95
	for _, ph := range platformmetrics.DecisionPhases {
		key := phaseKey(MetricDecisionPhase, ph)
		d := after.delta(before, key)
		p95, bucket := quantileBucket(d, 0.95)
		if p95 < 0 {
			continue
		}
		out = append(out, PhaseP95{Phase: ph, P95: p95, Bucket: bucket, Samples: d.count()})
	}
	return out
}

// login opens cfg.Sessions sessions, users in parallel, each user's logins
// one after another.
func login(ctx context.Context, sys harness.System, cfg Config) ([]*harness.PortalSession, error) {
	cfg.Logf("logging in %d sessions with %d users", cfg.Sessions, min(len(cfg.Users), cfg.Sessions))
	perUser := make([][]int, len(cfg.Users))
	for i := range cfg.Sessions {
		perUser[i%len(cfg.Users)] = append(perUser[i%len(cfg.Users)], i)
	}
	sessions := make([]*harness.PortalSession, cfg.Sessions)
	errs := make(chan error, len(cfg.Users))
	var (
		paceMu sync.Mutex
		next   time.Time
	)
	// pace waits for this login's start slot (cfg.LoginInterval apart).
	pace := func() error {
		if cfg.LoginInterval <= 0 {
			return nil
		}
		paceMu.Lock()
		now := time.Now()
		slot := next
		if slot.Before(now) {
			slot = now
		}
		next = slot.Add(cfg.LoginInterval)
		paceMu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Until(slot)):
			return nil
		}
	}
	var wg sync.WaitGroup
	for u, idx := range perUser {
		if len(idx) == 0 {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, i := range idx {
				if err := pace(); err != nil {
					errs <- err
					return
				}
				s, err := harness.LoginAs(ctx, sys, cfg.Users[u])
				if err != nil {
					errs <- err
					return
				}
				sessions[i] = s
			}
		}()
	}
	wg.Wait()
	close(errs)
	if err := <-errs; err != nil {
		return nil, err
	}
	return sessions, nil
}

type result struct {
	latencies                             []time.Duration
	scheduled, launched, missed, failures int
	samples                               []string
}

// measure runs every session on a fixed schedule of one request per
// cfg.Think until cfg.Duration has passed (open model): a request that is
// due while the session's previous one is still in flight is missed and
// counts as a failure, each request has cfg.RequestTimeout, and requests in
// flight at the end are waited for and counted. Requests do not follow
// redirects: after warm-up a redirect to the portal or the identity
// provider counts as a failure.
func measure(ctx context.Context, cfg Config, sessions []*harness.PortalSession, apps []*harness.HTTPApp, expect string) result {
	phase, cancel := context.WithTimeout(ctx, cfg.Duration)
	defer cancel()
	var mu sync.Mutex
	var res result
	fail := func(sample string) { // callers hold mu
		res.failures++
		if len(res.samples) < 10 {
			res.samples = append(res.samples, sample)
		}
	}
	var sessionsWG, requestsWG sync.WaitGroup
	for i, s := range sessions {
		sessionsWG.Add(1)
		go func() {
			defer sessionsWG.Done()
			// Spread the sessions' first requests over one think time.
			next := time.Now().Add(time.Duration(i) * cfg.Think / time.Duration(len(sessions)))
			if !sleepUntil(phase, next) {
				return
			}
			mine := sessionApps(apps, i, cfg.AppsPerSession)
			busy := make(chan struct{}, 1) // full while a request is in flight
			for k := 0; ; k++ {
				app := mine[k%len(mine)]
				select {
				case busy <- struct{}{}:
					mu.Lock()
					res.scheduled++
					res.launched++
					mu.Unlock()
					requestsWG.Add(1)
					go func() {
						defer requestsWG.Done()
						defer func() { <-busy }()
						// The outer context: a request still in flight when
						// the phase ends is finished and counted.
						rctx, rcancel := context.WithTimeout(ctx, cfg.RequestTimeout)
						defer rcancel()
						start := time.Now()
						p, err := s.Browser.GetNoFollow(rctx, app.URL)
						d := time.Since(start)
						mu.Lock()
						defer mu.Unlock()
						if err == nil && p.Status == http.StatusOK && strings.Contains(p.Body, expect) {
							res.latencies = append(res.latencies, d)
						} else {
							fail(failure(app.Slug, p, err))
						}
					}()
				default:
					mu.Lock()
					res.scheduled++
					res.missed++
					fail(app.Slug + ": missed, the previous request of the session was still in flight")
					mu.Unlock()
				}
				next = next.Add(cfg.Think)
				if !sleepUntil(phase, next) {
					return
				}
			}
		}()
	}
	sessionsWG.Wait()
	requestsWG.Wait()
	return res
}

// sessionApps returns the applications session i uses.
func sessionApps(apps []*harness.HTTPApp, i, n int) []*harness.HTTPApp {
	out := make([]*harness.HTTPApp, n)
	for k := range out {
		out[k] = apps[(i+k)%len(apps)]
	}
	return out
}

func failure(slug string, p *harness.Page, err error) string {
	if err != nil {
		return fmt.Sprintf("%s: %v", slug, err)
	}
	return fmt.Sprintf("%s: status %d", slug, p.Status)
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// sleepUntil waits until t; false when ctx ends first.
func sleepUntil(ctx context.Context, t time.Time) bool {
	return sleep(ctx, time.Until(t))
}

// pct returns the q quantile of sorted durations (nearest rank).
func pct(sorted []time.Duration, q float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(q*float64(len(sorted)))) - 1
	return sorted[max(0, min(i, len(sorted)-1))]
}
