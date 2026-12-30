package e2e

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// The drills inject the faults of the WS13 scope (section 10 WS13 "fault
// injection") and check the high-availability requirements NFR-HA-01,
// NFR-HA-02 and NFR-HA-03 from a user's point of view. Against a live
// installation they need the hooks ZERORAY_E2E_CONTROLPLANE_STOP_CMD and
// ZERORAY_E2E_CONTROLPLANE_START_CMD, ZERORAY_E2E_DATAPLANE_KILL_CMD
// and ZERORAY_E2E_DATAPLANE_REPLICAS, and ZERORAY_E2E_DATABASE_KILL_CMD,
// and each drill skips without its hooks. They disturb
// the installation, so they run against it only with ZERORAY_E2E_DRILLS=1,
// in a go test invocation of their own after the flows (-run TestDrill); see
// README.md.

// drillFaults returns the fault injector of sys. Against a live
// installation the drills also need ZERORAY_E2E_DRILLS=1, so that hooks
// in a shared settings file do not let them run in the middle of the flows.
func drillFaults(t *testing.T, sys harness.System) harness.Faults {
	t.Helper()
	if sys.Mode() == harness.ModeLive && os.Getenv("ZERORAY_E2E_DRILLS") != "1" {
		t.Skip("drills against a live installation run only with ZERORAY_E2E_DRILLS=1")
	}
	faults, ok := harness.FaultsOf(sys)
	if !ok {
		t.Skip("the system under test injects no faults")
	}
	return faults
}

// loginTimeout bounds one login attempt of a drill. A login may wait for
// the next 30-second TOTP period when its user's current code was used
// already, so an attempt needs more than one period.
func loginTimeout(sys harness.System) time.Duration {
	return max(sys.Timeout(), 45*time.Second)
}

// failoverWindow is how long after a replica is killed new connections may
// still fail: the load balancer has to drop the dead endpoint first.
const failoverWindow = 30 * time.Second

// drillApps publishes n applications behind one new ray, all under a
// policy that allows the allowed group.
func drillApps(t *testing.T, ctx context.Context, sys harness.System, name string, n int) []*harness.HTTPApp {
	t.Helper()
	idp, err := sys.IdPID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := harness.EnrollRay(ctx, sys, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Stop)
	policy, err := harness.CreatePolicy(ctx, sys, name, harness.GroupRule(idp, sys.AllowedGroup()))
	if err != nil {
		t.Fatal(err)
	}
	apps := make([]*harness.HTTPApp, n)
	for i := range apps {
		slug := name + "-" + string(rune('a'+i))
		if apps[i], err = harness.CreateHTTPApp(ctx, sys, conn.GroupID, slug, "E2E drill "+slug); err != nil {
			t.Fatal(err)
		}
		if err := harness.AssignPolicy(ctx, sys, apps[i], policy); err != nil {
			t.Fatal(err)
		}
	}
	return apps
}

// TestDrill_ControlPlaneUnreachable makes the control plane unreachable for
// the data plane and checks NFR-HA-02 and section 6.5: a session that was
// established before keeps reaching its application for the whole outage
// hold (at least 5 minutes against a live installation), while new logins
// and first decisions fail closed. After the control plane returns, new
// logins work again.
func TestDrill_ControlPlaneUnreachable(t *testing.T) {
	sys := newSystem(t)
	faults := drillFaults(t, sys)
	if !faults.CanStopControlPlane() {
		t.Skip("no control plane fault hook (ZERORAY_E2E_CONTROLPLANE_STOP_CMD and _START_CMD)")
	}
	hold := faults.OutageHold()
	if sys.Mode() == harness.ModeLive && hold < 5*time.Minute {
		t.Fatalf("ZERORAY_E2E_OUTAGE_HOLD is %s: NFR-HA-02 needs at least 5 minutes against a live installation", hold)
	}
	ctx, cancel := context.WithTimeout(context.Background(), hold+10*time.Minute)
	t.Cleanup(cancel)
	run := harness.RunID()
	allowedUser, _ := sys.Users()
	_, _, expect := sys.Target()

	apps := drillApps(t, ctx, sys, "e2e-drill-cp-"+run, 2)
	opened, unopened := apps[0], apps[1]
	user, err := harness.LoginAs(ctx, sys, allowedUser)
	if err != nil {
		t.Fatal(err)
	}
	waitTarget(t, sys, user.Browser, opened.URL, expect)

	restarted := false
	restart := func() {
		if restarted {
			return
		}
		restarted = true
		rctx, rcancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer rcancel()
		if err := faults.StartControlPlane(rctx); err != nil {
			t.Errorf("the control plane did not come back: %v", err)
		}
	}
	// Registered before the stop hook runs, so that a stop hook that fails
	// halfway never leaves the installation without a control plane, and
	// last, so that it runs before the cleanups that need the Admin API.
	t.Cleanup(restart)
	if err := faults.StopControlPlane(ctx); err != nil {
		t.Fatal(err)
	}
	outage := time.Now()
	t.Logf("control plane unreachable from %s, hold %s", outage.UTC().Format(time.RFC3339), hold)

	// The established session is sampled from the start of the outage,
	// also while the fail-closed checks run.
	sampled := make(chan string, 1) // empty string: every sample reached the target
	go func() {
		interval := min(max(hold/30, 500*time.Millisecond), 10*time.Second)
		requests := 0
		for time.Since(outage) < hold {
			page, err := user.Browser.Get(ctx, opened.URL)
			requests++
			into := time.Since(outage).Round(time.Second)
			switch {
			case err != nil:
				sampled <- fmt.Sprintf("request %d, %s into the outage: %v", requests, into, err)
				return
			case page.Status != http.StatusOK || !strings.Contains(page.Body, expect):
				sampled <- fmt.Sprintf("request %d, %s into the outage: status %d at %s%s without the target",
					requests, into, page.Status, page.URL.Host, page.URL.Path)
				return
			}
			select {
			case <-ctx.Done():
				sampled <- ctx.Err().Error()
				return
			case <-time.After(interval):
			}
		}
		t.Logf("%d requests over %s of outage reached the target", requests, time.Since(outage).Round(time.Second))
		sampled <- ""
	}()

	t.Run("NFR-HA-02 new logins fail closed while the control plane is unreachable", func(t *testing.T) {
		lctx, lcancel := context.WithTimeout(ctx, loginTimeout(sys))
		defer lcancel()
		if _, err := harness.LoginAs(lctx, sys, allowedUser); err == nil {
			t.Fatal("a new login succeeded without the control plane")
		}
	})

	t.Run("NFR-HA-02 an application not opened before the outage fails closed", func(t *testing.T) {
		page, err := user.Open(ctx, unopened.URL)
		if err != nil {
			return // no answer is closed too
		}
		if page.Status == http.StatusOK && strings.Contains(page.Body, expect) {
			t.Fatalf("%s reached the target without a decision from the control plane", unopened.URL)
		}
	})

	t.Run("NFR-HA-02 the established session keeps working for the outage hold", func(t *testing.T) {
		if msg := <-sampled; msg != "" {
			t.Fatalf("%s (the extension past the grant's expiry needs the control plane setting grant_degraded_grace above 0, default 300 s; ADR-0042)", msg)
		}
	})

	restart()

	t.Run("NFR-HA-02 new logins work again after the control plane returns", func(t *testing.T) {
		var fresh *harness.PortalSession
		err := harness.Eventually(ctx, max(sys.Timeout(), 3*time.Minute), func(ctx context.Context) (bool, error) {
			lctx, lcancel := context.WithTimeout(ctx, loginTimeout(sys))
			defer lcancel()
			s, err := harness.LoginAs(lctx, sys, allowedUser)
			if err != nil {
				t.Logf("login after the outage: %v", err)
				return false, nil
			}
			fresh = s
			return true, nil
		})
		if err != nil {
			t.Fatalf("no login after the control plane returned: %v", err)
		}
		waitTarget(t, sys, fresh.Browser, unopened.URL, expect)
	})
}

// laneResult is one request of a replica loss lane.
type laneResult struct {
	at     time.Time
	ok     bool
	reused bool // every connection of the request was a kept-alive one
}

// TestDrill_DataPlaneReplicaLoss kills one data plane replica while one
// session sends requests over several kept-alive connections, which the
// load balancer spreads over the replicas, and checks NFR-HA-01: the
// connections of the surviving replica carry on without an error, and after
// the failover window every request succeeds, because the session does not
// depend on the replica that served it.
func TestDrill_DataPlaneReplicaLoss(t *testing.T) {
	sys := newSystem(t)
	faults := drillFaults(t, sys)
	if !faults.CanKillDataPlaneReplica() || faults.DataPlaneReplicas() < 2 {
		t.Skip("needs ZERORAY_E2E_DATAPLANE_KILL_CMD and ZERORAY_E2E_DATAPLANE_REPLICAS of 2 or more")
	}
	base, ok := sys.Transport().(*http.Transport)
	if !ok {
		t.Skip("the transport cannot be cloned per connection")
	}
	ctx := testContext(t)
	run := harness.RunID()
	allowedUser, _ := sys.Users()
	_, _, expect := sys.Target()

	app := drillApps(t, ctx, sys, "e2e-drill-dp-"+run, 1)[0]
	user, err := harness.LoginAs(ctx, sys, allowedUser)
	if err != nil {
		t.Fatal(err)
	}
	waitTarget(t, sys, user.Browser, app.URL, expect)

	// The load balancer spreads the lanes' connections over the replicas
	// at random and the kill hook picks a ready replica without knowing
	// them, so with r replicas all lanes miss the killed one with
	// probability ((r-1)/r)^lanes: 3.9% for 8 lanes on 3 replicas (seen
	// on #415), 0.006% for 24.
	const lanes = 24
	browsers := make([]*harness.Browser, lanes)
	for i := range browsers {
		rt := base.Clone()
		rt.MaxConnsPerHost = 1
		t.Cleanup(rt.CloseIdleConnections)
		if browsers[i], err = user.Browser.CopyCookies(rt, user.Browser.UserAgent, sys.PortalURL(), app.URL); err != nil {
			t.Fatal(err)
		}
		waitTarget(t, sys, browsers[i], app.URL, expect)
	}

	results := make([][]laneResult, lanes)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i, b := range browsers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				reused := true
				tctx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
					GotConn: func(info httptrace.GotConnInfo) { reused = reused && info.Reused },
				})
				page, err := b.Get(tctx, app.URL)
				results[i] = append(results[i], laneResult{at: time.Now(), reused: reused,
					ok: err == nil && page.Status == http.StatusOK && strings.Contains(page.Body, expect)})
				select {
				case <-stop:
					return
				case <-time.After(250 * time.Millisecond):
				}
			}
		}()
	}
	time.Sleep(3 * time.Second)
	if err := faults.KillDataPlaneReplica(ctx); err != nil {
		close(stop)
		wg.Wait()
		t.Fatal(err)
	}
	killed := time.Now()
	t.Logf("killed a data plane replica at %s", killed.UTC().Format(time.RFC3339))
	time.Sleep(failoverWindow + 15*time.Second)
	close(stop)
	wg.Wait()

	survivors, broken, late, lateFailed := analyzeLanes(results, killed)
	t.Logf("%d of %d lanes kept their connection without an error, %d broke or reconnected; %d of %d requests after the failover window failed",
		survivors, lanes, broken, lateFailed, late)

	t.Run("NFR-HA-01 connections on the surviving replica are not dropped", func(t *testing.T) {
		if broken == 0 {
			t.Fatalf("inconclusive: none of %d connections broke, so either all of them were on the surviving replica or the kill hook killed nothing", lanes)
		}
		if survivors == 0 {
			t.Fatalf("every one of %d connections broke when one of %d replicas was killed", lanes, faults.DataPlaneReplicas())
		}
	})
	t.Run("NFR-HA-01 the session keeps working through the surviving replicas", func(t *testing.T) {
		if late == 0 || lateFailed > 0 {
			t.Fatalf("%d of %d requests after the failover window failed", lateFailed, late)
		}
	})
}

// analyzeLanes counts the lanes that kept their connection without an
// error after killed (survivors) and the others (broken), and the requests
// after the failover window (late) with the failed ones among them.
func analyzeLanes(results [][]laneResult, killed time.Time) (survivors, broken, late, lateFailed int) {
	for _, lane := range results {
		failed, reconnected := false, false
		for _, r := range lane {
			failed = failed || !r.ok
			reconnected = reconnected || (r.at.After(killed) && !r.reused)
			if r.at.After(killed.Add(failoverWindow)) {
				late++
				if !r.ok {
					lateFailed++
				}
			}
		}
		if failed || reconnected {
			broken++
		} else {
			survivors++
		}
	}
	return survivors, broken, late, lateFailed
}

// TestDrill_DatabasePrimaryLoss kills the PostgreSQL primary and checks
// NFR-HA-03 as the WS12 acceptance criterion words it: no login fails once
// 30 seconds have passed. Two test users log in in turn (each login needs a
// fresh TOTP code of its user) for 90 seconds after the failover window;
// logins inside the window may fail. Afterwards a new session still reaches
// an application.
func TestDrill_DatabasePrimaryLoss(t *testing.T) {
	sys := newSystem(t)
	faults := drillFaults(t, sys)
	if !faults.CanKillDatabasePrimary() {
		t.Skip("no database fault hook (ZERORAY_E2E_DATABASE_KILL_CMD)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	t.Cleanup(cancel)
	run := harness.RunID()
	allowedUser, deniedUser := sys.Users()
	_, _, expect := sys.Target()

	app := drillApps(t, ctx, sys, "e2e-drill-db-"+run, 1)[0]
	if _, err := harness.LoginAs(ctx, sys, allowedUser); err != nil {
		t.Fatalf("login before the drill: %v", err)
	}

	if err := faults.KillDatabasePrimary(ctx); err != nil {
		t.Fatal(err)
	}
	killed := time.Now()
	t.Logf("killed the PostgreSQL primary at %s", killed.UTC().Format(time.RFC3339))

	t.Run("NFR-HA-03 no login fails 30 seconds after the PostgreSQL primary is killed (WS12 criterion)", func(t *testing.T) {
		users := []harness.User{allowedUser, deniedUser}
		end := killed.Add(failoverWindow + 90*time.Second)
		late, early, earlyFailed := 0, 0, 0
		for i := 0; time.Now().Before(end); i++ {
			user := users[i%len(users)]
			started := time.Now()
			lctx, lcancel := context.WithTimeout(ctx, loginTimeout(sys))
			_, err := harness.LoginAs(lctx, sys, user)
			lcancel()
			inWindow := started.Before(killed.Add(failoverWindow))
			switch {
			case inWindow:
				early++
				if err != nil {
					earlyFailed++
				}
			case err != nil:
				t.Errorf("login of %s %s after the kill failed: %v", user.Username, started.Sub(killed).Round(time.Second), err)
				late++
			default:
				late++
			}
		}
		t.Logf("%d of %d logins inside the failover window failed; %d logins after it", earlyFailed, early, late)
		if late < 2 {
			t.Errorf("only %d logins after the failover window", late)
		}
	})

	t.Run("NFR-HA-03 a new session reaches an application after the failover", func(t *testing.T) {
		s, err := harness.LoginAs(ctx, sys, allowedUser)
		if err != nil {
			t.Fatal(err)
		}
		waitTarget(t, sys, s.Browser, app.URL, expect)
	})
}
