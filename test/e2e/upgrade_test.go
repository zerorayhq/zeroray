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
// time, and every one of those requests must succeed: the data plane rolls
// with a new replica ready before an old one stops and drains its
// connections, and the established sessions do not need the control plane,
// which the PKCS#11 token on a ReadWriteOnce volume restarts with Recreate
// (issue #278). Afterwards the sessions still work, a new login reaches the
// application, and the audit chain is intact.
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

	type failure struct {
		at     time.Time
		lane   int
		detail string
	}
	var (
		mu       sync.Mutex
		total    int
		failures []failure
	)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i, b := range browsers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				rctx, rcancel := context.WithTimeout(ctx, 30*time.Second)
				page, err := b.Get(rctx, app.URL)
				rcancel()
				var detail string
				switch {
				case err != nil:
					detail = err.Error()
				case page.Status != http.StatusOK:
					detail = fmt.Sprintf("status %d at %s", page.Status, page.URL)
				case !strings.Contains(page.Body, expect):
					detail = "the page does not show the target"
				}
				mu.Lock()
				total++
				if detail != "" {
					failures = append(failures, failure{at: time.Now(), lane: i, detail: detail})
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
	started := time.Now()
	t.Logf("upgrade started at %s: %s", started.UTC().Format(time.RFC3339), cmd)
	up := exec.CommandContext(ctx, "bash", "-c", cmd)
	out, upErr := up.CombinedOutput()
	t.Logf("upgrade command output:\n%s", out)
	finished := time.Now()
	if upErr == nil {
		time.Sleep(upgradeSettle)
	}
	close(stop)
	wg.Wait()
	if upErr != nil {
		t.Fatalf("the upgrade command failed after %s: %v", finished.Sub(started).Round(time.Second), upErr)
	}
	t.Logf("upgrade took %s; %d requests over %d connections, %d failed",
		finished.Sub(started).Round(time.Second), total, lanes, len(failures))

	t.Run("NFR-OPS-01 no request of an established session fails during the rolling upgrade", func(t *testing.T) {
		if total < lanes*10 {
			t.Fatalf("inconclusive: only %d requests were sent", total)
		}
		for i, f := range failures {
			if i == 20 {
				t.Logf("... %d more", len(failures)-i)
				break
			}
			t.Logf("lane %d at +%s: %s", f.lane, f.at.Sub(started).Round(time.Second), f.detail)
		}
		if len(failures) > 0 {
			t.Errorf("%d of %d requests failed during the upgrade", len(failures), total)
		}
	})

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
