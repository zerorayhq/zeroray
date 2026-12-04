package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/deploy/grafana"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// scrapeCmdEnv names the scrape hook of a live installation: a shell
// command that writes the /metrics output of every control plane and data
// plane instance and of the ray named in ZERORAY_E2E_RAY_NAME to
// ZERORAY_E2E_SCRAPE_DIR, one <component>-<instance>.prom file each
// (ci/scripts/k3d-scrape-metrics.sh on k3d).
const scrapeCmdEnv = "ZERORAY_E2E_SCRAPE_CMD"

// TestMetricsExported_FR_MON_02_FR_MON_05 scrapes every component of a
// live installation after one allowed and one denied access and checks
// that each exposition conforms to api/spec/observability.md and that every
// metric the shipped Grafana dashboards and alert rules use is exported
// (FR-MON-02, FR-MON-04, FR-MON-05). A referenced metric may be missing
// only when deploy/grafana/metrics-after-event.yaml names the event that
// makes it appear and this test does not cause that event.
func TestMetricsExported_FR_MON_02_FR_MON_05(t *testing.T) {
	sys := newSystem(t)
	if sys.Mode() != harness.ModeLive {
		t.Skip("scrapes a live installation; the simulated system has no control plane binary")
	}
	hook := os.Getenv(scrapeCmdEnv)
	if hook == "" {
		t.Skip(scrapeCmdEnv + " is not set; the k3d install writes it to the e2e settings")
	}
	ctx := testContext(t)
	run := harness.RunID()
	allowedUser, deniedUser := sys.Users()
	_, _, expect := sys.Target()

	// The traffic every dashboard row needs: admin changes, a ray in a
	// group, sign-ins, an allowed and a denied access through the ray, a
	// logout (a revocation).
	idp, err := sys.IdPID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rayName := "e2e-metrics-" + run
	ray, err := harness.EnrollRay(ctx, sys, rayName)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ray.Stop)
	app, err := harness.CreateHTTPApp(ctx, sys, ray.GroupID, "e2e-metrics-"+run, "E2E metrics "+run)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := harness.CreatePolicy(ctx, sys, "e2e-metrics-"+run, harness.GroupRule(idp, sys.AllowedGroup()))
	if err != nil {
		t.Fatal(err)
	}
	if err := harness.AssignPolicy(ctx, sys, app, policy); err != nil {
		t.Fatal(err)
	}
	bob, err := harness.LoginAs(ctx, sys, allowedUser)
	if err != nil {
		t.Fatal(err)
	}
	carol, err := harness.LoginAs(ctx, sys, deniedUser)
	if err != nil {
		t.Fatal(err)
	}
	err = harness.Eventually(ctx, sys.Timeout(), func(ctx context.Context) (bool, error) {
		page, err := bob.Open(ctx, app.URL)
		return err == nil && page.Status == http.StatusOK && strings.Contains(page.Body, expect), err
	})
	if err != nil {
		t.Fatalf("allowed user never reached the target: %v", err)
	}
	page, err := carol.Open(ctx, app.URL)
	if err != nil {
		t.Fatal(err)
	}
	requireDenied(t, page, app, "policy_denied", expect)
	if err := bob.Logout(ctx); err != nil {
		t.Fatal(err)
	}

	spec, err := metrics.LoadSpec()
	if err != nil {
		t.Fatal(err)
	}
	types := map[string]metrics.Type{}
	for _, defs := range spec {
		for _, d := range defs {
			types[d.Name] = d.Type
		}
	}
	_, referenced, err := grafana.Referenced(func(n string) bool { return types[n] == metrics.Histogram })
	if err != nil {
		t.Fatal(err)
	}
	afterEvent, err := grafana.AfterEvent()
	if err != nil {
		t.Fatal(err)
	}

	// Gauges such as the ray count are refreshed periodically, so the
	// scrape is repeated until everything is there or the timeout ends.
	var problems []string
	var pending map[string]string
	err = harness.Eventually(ctx, sys.Timeout(), func(ctx context.Context) (bool, error) {
		exported, conformance, err := scrape(ctx, hook, rayName, spec)
		if err != nil {
			return false, err
		}
		problems, pending = conformance, map[string]string{}
		for _, name := range referenced {
			if exported[name] {
				continue
			}
			if why, ok := afterEvent[name]; ok {
				pending[name] = why
				continue
			}
			problems = append(problems, name+": used by the dashboards or alert rules but not exported")
		}
		return len(problems) == 0, nil
	})
	for name, why := range pending {
		t.Logf("%s is not exported; documented to appear after an event: %s", name, why)
	}
	for name := range afterEvent {
		if !slices.Contains(referenced, name) {
			t.Errorf("%s: listed in %s but not used by the dashboards or alert rules", name, grafana.AfterEventFile)
		}
	}
	sort.Strings(problems)
	for _, p := range problems {
		t.Error(p)
	}
	if err != nil && len(problems) == 0 {
		t.Fatal(err)
	}
	t.Logf("%d metrics referenced by %v and %s checked", len(referenced), grafana.Dashboards, grafana.Rules)
}

// scrape runs the hook and returns the zeroray_* families exported by any
// instance and the conformance problems of each exposition.
func scrape(ctx context.Context, hook, rayName string, spec metrics.Spec) (map[string]bool, []string, error) {
	dir, err := os.MkdirTemp("", "zeroray-scrape-")
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, "sh", "-c", hook) //nolint:gosec // operator-supplied hook
	cmd.Env = append(os.Environ(), "ZERORAY_E2E_SCRAPE_DIR="+dir, "ZERORAY_E2E_RAY_NAME="+rayName)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return nil, nil, fmt.Errorf("scrape hook: %w: %s", err, strings.TrimSpace(out.String()))
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.prom"))
	if err != nil {
		return nil, nil, err
	}
	exported := map[string]bool{}
	seen := map[string]int{}
	var problems []string
	for _, f := range files {
		component, _, _ := strings.Cut(filepath.Base(f), "-")
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, nil, err
		}
		mfs, err := metrics.ParseExposition(bytes.NewReader(raw))
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", filepath.Base(f), err))
			continue
		}
		seen[component]++
		for _, e := range metrics.CheckExposition(spec, component, mfs) {
			problems = append(problems, fmt.Sprintf("%s: %v", filepath.Base(f), e))
		}
		for _, mf := range mfs {
			if len(mf.GetMetric()) > 0 {
				exported[mf.GetName()] = true
			}
		}
	}
	for _, c := range metrics.Components {
		if seen[c] == 0 {
			return nil, nil, errors.New("scrape hook wrote no exposition of the " + c)
		}
	}
	return exported, problems, nil
}
