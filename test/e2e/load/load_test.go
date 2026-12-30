package load

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
	"github.com/zerorayhq/zeroray/test/e2e/harness/sim"
)

// TestLoadHarnessSmoke runs the load test scaled down against the simulated
// system. It checks the harness, not the sizing: the report must fail its
// sizing check, so a scaled-down run is never taken as evidence. It names no
// requirement for the traceability report.
//
//reqtrace:ignore
func TestLoadHarnessSmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("starts ray processes")
	}
	sys := sim.New(t)
	users := make([]harness.User, 3)
	for i := range users {
		users[i] = sys.AddUser(fmt.Sprintf("load%d", i), sys.AllowedGroup())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	r, err := Run(ctx, sys, Config{Sessions: 6, Apps: 4, Rays: 2, Duration: 3 * time.Second,
		Think: 200 * time.Millisecond, Users: users, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	md := r.Markdown()
	t.Log("\n" + md)
	// 6 sessions at one request per 200 ms for 3 s offer 90 requests. A
	// slow request in a loaded CI job may miss a slot, so allow a few.
	if r.Requests < 60 || r.Scheduled < r.Requests {
		t.Errorf("%d requests of %d scheduled", r.Requests, r.Scheduled)
	}
	if r.ErrorRate() > 0.05 {
		t.Errorf("%d failures of %d: %v", r.Failures, r.Scheduled, r.FailureSamples)
	}
	if r.Sessions != 6 || r.Users != 3 {
		t.Errorf("sessions %d users %d", r.Sessions, r.Users)
	}
	if r.Passed() {
		t.Error("a scaled-down run passed; the sizing check must fail it")
	}
	for _, want := range []string{"| NFR-PERF-01 sizing |", "**not measured** (no metrics URL)", "**Result: fail.**", "2,000 named users"} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q", want)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	u := []harness.User{{Username: "u"}}
	for _, c := range []Config{{Sessions: 0, Apps: 1, Rays: 1, Users: u}, {Sessions: 1, Apps: 1, Rays: 2, Users: u},
		{Sessions: 1, Apps: 1, Rays: 1}} {
		if err := c.defaults(); err == nil {
			t.Errorf("%+v: no error", c)
		}
	}
}

// A full-size run whose latency targets were not measured is incomplete,
// never a pass; a run that sends fewer requests than its schedule offers
// fails.
func TestReportResult(t *testing.T) {
	full := func() *Report {
		return &Report{Sessions: SizingSessions, Apps: SizingApps, Rays: SizingRays, Users: 50,
			Duration: 100 * time.Second, Think: time.Second, Scheduled: 50000, Requests: 50000,
			AddedP95: 12 * time.Millisecond, EvaluationP95: time.Millisecond, DecisionP95: 30 * time.Millisecond,
			Thresholds: Thresholds{MaxErrorRate: 0.001, AddedLatencyP95: 20 * time.Millisecond,
				EvaluationP95: 10 * time.Millisecond, DecisionP95: 50 * time.Millisecond}}
	}
	if r := full(); r.Result() != "pass" {
		t.Errorf("complete run: %s", r.Result())
	}
	r := full()
	r.AddedP95 = -1
	if r.Result() != "incomplete" || r.Passed() || !strings.Contains(r.Markdown(), "**Result: incomplete.**") {
		t.Errorf("without data plane metrics: %s", r.Result())
	}
	r = full()
	r.Requests = 40000 // 400/s of 500/s offered
	if r.Result() != "fail" {
		t.Errorf("80%% of the offered rate: %s", r.Result())
	}
	r = full()
	r.Missed, r.Failures = 100, 100
	if r.Result() != "fail" {
		t.Errorf("0.2%% missed requests: %s", r.Result())
	}
}

// TestLoginPacing checks that LoginInterval spaces the login starts of all
// users: the live load run logs in from one client address, below the data
// plane's per-address rate limit. It checks the harness and names no
// requirement for the traceability report.
//
//reqtrace:ignore
func TestLoginPacing(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the simulated system")
	}
	sys := sim.New(t)
	users := make([]harness.User, 3)
	for i := range users {
		users[i] = sys.AddUser(fmt.Sprintf("pace%d", i), sys.AllowedGroup())
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	start := time.Now()
	sessions, err := login(ctx, sys, Config{Sessions: 3, Users: users, LoginInterval: 300 * time.Millisecond, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 3 {
		t.Fatalf("%d sessions, want 3", len(sessions))
	}
	// Three starts 300 ms apart: the last one starts 600 ms after the first.
	if d := time.Since(start); d < 600*time.Millisecond {
		t.Errorf("three paced logins took %s, want at least 600ms", d)
	}
}
