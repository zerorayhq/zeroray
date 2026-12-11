package e2e

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// upgradeSettle is how long the load keeps running after the upgrade
// command returned: the rays reconnect their tunnels to the new data plane
// replicas, and configuration reaches them asynchronously.
const upgradeSettle = 60 * time.Second

// TestUpgradeUnderLoad runs the rolling upgrade from the previous release
// under load (NFR-OPS-01, issue #259). The installation under test runs the
// previous release; ZERORAY_E2E_UPGRADE_CMD upgrades it to the candidate
// (deploy/ci/k3d-upgrade.sh upgrade) and returns when the rollout is done.
// Sessions that were established before the upgrade send requests to an
// application through a ray over several kept-alive connections the whole
// time. None may get a wrong HTTP answer: the data plane rolls with a new
// replica ready before an old one stops, rays move their tunnels (ADR-0084),
// and the established sessions do not need the control plane, which the
// PKCS#11 token on a ReadWriteOnce volume restarts with Recreate (issue
// #278). Connection losses and 502 answers are tolerated only while
// replicas of a previous release without the drain stop
// (ZERORAY_E2E_UPGRADE_PREV_DRAINS=0): a stopping old replica drops its
// connections and its ray tunnels at once, and the other old replica, which
// does not wait for a tunnel either, answers 502 until the ray has moved. With
// ZERORAY_E2E_RESTART_CMD the upgraded data plane is then restarted under
// the same load, and no request may fail at all. Afterwards the sessions
// still work, a new login reaches the application, and the audit chain is
// intact.
func TestUpgradeUnderLoad_NFR_OPS_01(t *testing.T) {
	cmd := strings.TrimSpace(os.Getenv("ZERORAY_E2E_UPGRADE_CMD"))
	if cmd == "" {
		t.Skip("set ZERORAY_E2E_UPGRADE_CMD to the command that upgrades the installation under test")
	}
	sys := newSystem(t)
	if sys.Mode() != harness.ModeLive {
		t.Skip("the upgrade runs against a live installation only")
	}
	base, ok := sys.Transport().(*http.Transport)
	if !ok {
		t.Skip("the transport cannot be cloned per connection")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	t.Cleanup(cancel)
	run := harness.RunID()
	allowedUser, _ := sys.Users()
	_, _, expect := sys.Target()

	app := drillApps(t, ctx, sys, "e2e-upgrade-"+run, 1)[0]
	user, err := harness.LoginAs(ctx, sys, allowedUser)
	if err != nil {
		t.Fatal(err)
	}
	waitTarget(t, sys, user.Browser, app.URL, expect)

	const lanes = 8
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

	load := func(name, cmd string, settle time.Duration) loadResult {
		return runUnderLoad(t, ctx, browsers, app.URL, expect, name, cmd, settle)
	}
	up := load("upgrade", cmd, upgradeSettle)
	t.Run("NFR-OPS-01 no request of an established session fails during the rolling upgrade", func(t *testing.T) {
		up.check(t, upgradeTransportTolerance())
	})

	// A rolling restart of the candidate's data plane under the same load:
	// here both the stopping and the new replicas drain (ADR-0084), so no
	// request may fail, whatever the previous release did.
	if restart := strings.TrimSpace(os.Getenv("ZERORAY_E2E_RESTART_CMD")); restart != "" {
		rs := load("data plane rolling restart", restart, upgradeSettle/2)
		t.Run("NFR-OPS-01 no request fails during a rolling restart of the upgraded data plane", func(t *testing.T) {
			rs.check(t, 0)
		})
	}

	t.Run("NFR-OPS-01 the established session works after the upgrade", func(t *testing.T) {
		waitTarget(t, sys, user.Browser, app.URL, expect)
	})

	t.Run("NFR-OPS-01 a new login after the upgrade reaches the application", func(t *testing.T) {
		lctx, lcancel := context.WithTimeout(ctx, loginTimeout(sys)*2)
		defer lcancel()
		fresh, err := harness.LoginAs(lctx, sys, allowedUser)
		if err != nil {
			t.Fatal(err)
		}
		waitTarget(t, sys, fresh.Browser, app.URL, expect)
	})

	t.Run("FR-AUD-03 the audit chain is intact after the upgrade", func(t *testing.T) {
		res, err := sys.Admin().VerifyAuditChainWithResponse(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.JSON200 == nil || !res.JSON200.Valid {
			t.Fatalf("audit chain verification: status %d", res.StatusCode())
		}
	})
}

// upgradeTransportTolerance is how many requests may fail at the
// connection level (no HTTP answer: EOF, reset) during the upgrade itself,
// as a share of all requests. ZERORAY_E2E_UPGRADE_PREV_DRAINS=0 says the
// previous release stops its data plane replicas without the drain of
// ADR-0084 (0.1.0): a replica of that release closes its connections at
// SIGTERM, while Kubernetes may still send it new ones. HTTP errors (a 502
// from a replica without a tunnel) are never tolerated.
func upgradeTransportTolerance() float64 {
	if os.Getenv("ZERORAY_E2E_UPGRADE_PREV_DRAINS") == "0" {
		return 0.01
	}
	return 0
}

type loadFailure struct {
	at        time.Time
	lane      int
	transport bool // no HTTP answer
	handover  bool // no HTTP answer, or 502 Bad Gateway
	detail    string
}

type loadResult struct {
	name     string
	started  time.Time
	took     time.Duration
	total    int
	lanes    int
	failures []loadFailure
}

// runUnderLoad sends requests to url over every browser (one kept-alive
// connection each, every 250 ms) while cmd runs and for settle after it.
func runUnderLoad(t *testing.T, ctx context.Context, browsers []*harness.Browser, url, expect, name, cmd string, settle time.Duration) loadResult {
	t.Helper()
	var (
		mu  sync.Mutex
		res = loadResult{name: name, lanes: len(browsers)}
	)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i, b := range browsers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				rctx, rcancel := context.WithTimeout(ctx, 30*time.Second)
				page, err := b.Get(rctx, url)
				rcancel()
				f := loadFailure{lane: i}
				switch {
				case err != nil:
					f.detail, f.transport, f.handover = err.Error(), true, true
				case page.Status != http.StatusOK:
					f.detail, f.handover = fmt.Sprintf("status %d at %s", page.Status, page.URL), page.Status == http.StatusBadGateway
				case !strings.Contains(page.Body, expect):
					f.detail = "the page does not show the target"
				}
				mu.Lock()
				res.total++
				if f.detail != "" {
					f.at = time.Now()
					res.failures = append(res.failures, f)
				}
				mu.Unlock()
				select {
				case <-stop:
					return
				case <-time.After(250 * time.Millisecond):
				}
			}
		}()
	}

	time.Sleep(5 * time.Second)
	res.started = time.Now()
	t.Logf("%s started at %s: %s", name, res.started.UTC().Format(time.RFC3339), cmd)
	out, cmdErr := exec.CommandContext(ctx, "bash", "-c", cmd).CombinedOutput()
	t.Logf("%s command output:\n%s", name, out)
	res.took = time.Since(res.started)
	if cmdErr == nil {
		time.Sleep(settle)
	}
	close(stop)
	wg.Wait()
	if cmdErr != nil {
		t.Fatalf("the %s command failed after %s: %v", name, res.took.Round(time.Second), cmdErr)
	}
	t.Logf("%s took %s; %d requests over %d connections, %d failed",
		name, res.took.Round(time.Second), res.total, res.lanes, len(res.failures))
	return res
}

// check fails t when any request failed, except that up to tolerance (a
// share of all requests) may fail the way a replica of a previous release
// without the drain fails while it stops: lost connections and 502 answers.
func (r loadResult) check(t *testing.T, tolerance float64) {
	t.Helper()
	if r.total < r.lanes*10 {
		t.Fatalf("inconclusive: only %d requests were sent", r.total)
	}
	httpFailed, handover := 0, 0
	for i, f := range r.failures {
		switch {
		case tolerance > 0 && f.handover:
			handover++
		case f.transport:
			handover++ // over any tolerance below
		default:
			httpFailed++
		}
		if i < 20 {
			t.Logf("lane %d at +%s: %s", f.lane, f.at.Sub(r.started).Round(time.Second), f.detail)
		} else if i == 20 {
			t.Logf("... %d more", len(r.failures)-i)
		}
	}
	if httpFailed > 0 {
		t.Errorf("%d of %d requests got a wrong HTTP answer during the %s", httpFailed, r.total, r.name)
	}
	if allowed := int(tolerance * float64(r.total)); handover > allowed {
		t.Errorf("%d of %d requests lost their connection or got 502 during the %s (%d tolerated)", handover, r.total, r.name, allowed)
	} else if handover > 0 {
		t.Logf("%d of %d requests lost their connection or got 502 during the %s, within the %d tolerated: replicas of the previous release stop without draining (ADR-0084)", handover, r.total, r.name, allowed)
	}
}
