package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// logsCmdEnv names the log hook of a live installation: a shell command
// that writes the recent stdout of every control plane and data plane
// instance and of the ray named in ZERORAY_E2E_RAY_NAME to
// ZERORAY_E2E_LOGS_DIR, one <component>-<instance>.log file each, covering
// the last ZERORAY_E2E_LOGS_SINCE seconds (deploy/ci/e2e-logs.sh on k3d).
const logsCmdEnv = "ZERORAY_E2E_LOGS_CMD"

// requestIDComponents are the components one request through a ray must
// reach, with the record each one writes for it: the control plane's
// access decision, the data plane's tunnel stream and the ray's accepted
// stream. Only the request_id field is required to match; the messages are
// reported to make a failure readable.
var requestIDComponents = []string{"controlplane", "dataplane", "ray"}

// TestRequestIDInAllLogs_FR_MON_01 follows one user request through a live
// installation: the request ID the browser gets in X-Request-ID must
// appear as request_id in a JSON record on stdout of the control plane, the
// data plane and the ray (FR-MON-01, api/spec/observability.md section 4,
// issue #267).
//
// Only a request that needs a new access decision reaches all three: a
// cached grant is served by the data plane alone, and an open tunnel stream
// is reused. The test therefore switches the application between two
// equivalent policies, which revokes its grants on every data plane
// replica (section 7.5), and then sends requests; the first request on each
// replica after the revocation is authorized again by the control plane
// and opens a new stream to the ray, with its own request ID. A request
// whose ID the control plane logged must then be in the other two logs too.
func TestRequestIDInAllLogs_FR_MON_01(t *testing.T) {
	sys := newSystem(t)
	if sys.Mode() != harness.ModeLive {
		t.Skip("reads component logs of a live installation; the simulated system has none")
	}
	hook := os.Getenv(logsCmdEnv)
	if hook == "" {
		t.Skip(logsCmdEnv + " is not set; the k3d install writes it to the e2e settings")
	}
	ctx := testContext(t)
	run := harness.RunID()
	start := time.Now()
	allowedUser, _ := sys.Users()
	_, _, expect := sys.Target()

	idp, err := sys.IdPID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rayName := "e2e-reqid-" + run
	ray, err := harness.EnrollRay(ctx, sys, rayName)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ray.Stop)
	app, err := harness.CreateHTTPApp(ctx, sys, ray.GroupID, "e2e-reqid-"+run, "E2E request ID "+run)
	if err != nil {
		t.Fatal(err)
	}
	// One cleanup, registered right after the application exists, removes
	// the application and then the policies created so far: a policy still
	// assigned to an application cannot be deleted (issue #360).
	var policies []uuid.UUID
	t.Cleanup(func() {
		if err := harness.DeleteHTTPApp(context.Background(), sys, app); err != nil {
			t.Logf("cleanup: %v", err)
		}
		for _, p := range policies {
			if err := harness.DeletePolicy(context.Background(), sys, p); err != nil {
				t.Logf("cleanup: %v", err)
			}
		}
	})
	rule := harness.GroupRule(idp, sys.AllowedGroup())
	policyA, err := harness.CreatePolicy(ctx, sys, "e2e-reqid-a-"+run, rule)
	if err != nil {
		t.Fatal(err)
	}
	policies = append(policies, policyA)
	policyB, err := harness.CreatePolicy(ctx, sys, "e2e-reqid-b-"+run, rule)
	if err != nil {
		t.Fatal(err)
	}
	policies = append(policies, policyB)
	if err := harness.AssignPolicy(ctx, sys, app, policyA); err != nil {
		t.Fatal(err)
	}
	bob, err := harness.LoginAs(ctx, sys, allowedUser)
	if err != nil {
		t.Fatal(err)
	}
	// Positive control: the session reaches the target, so the application
	// cookie is set and later requests go straight to the proxy.
	waitTarget(t, sys, bob.Browser, app.URL, expect)

	var partial []string
	for attempt := range 4 {
		p := policyB // alternate, so every assignment changes the policy
		if attempt%2 == 1 {
			p = policyA
		}
		if err := harness.AssignPolicy(ctx, sys, app, p); err != nil {
			t.Fatal(err)
		}
		ids := proxiedRequestIDs(ctx, bob.Browser, app.URL, expect, 8*time.Second)
		if len(ids) == 0 {
			partial = append(partial, fmt.Sprintf("attempt %d (policy %s): no request reached the target", attempt+1, p))
			continue
		}
		since := int(time.Since(start).Seconds()) + 60
		logs, err := collectLogs(ctx, hook, rayName, since)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range requestIDComponents {
			if len(logs.files[c]) == 0 {
				t.Fatalf("log hook wrote no log of the %s", c)
			}
		}
		for _, bad := range logs.wrongComponent {
			t.Errorf("record with request_id in a log of another component: %s", bad)
		}
		for _, id := range ids {
			cp := logs.records["controlplane"][id]
			if len(cp) == 0 {
				continue // served with a cached grant: no decision for this request
			}
			dp, rl := logs.records["dataplane"][id], logs.records["ray"][id]
			if len(dp) > 0 && len(rl) > 0 {
				t.Logf("request ID %s: control plane %v, data plane %v, ray %v", id, cp, dp, rl)
				return
			}
			partial = append(partial, fmt.Sprintf("request ID %s: control plane %v, data plane %v, ray %v", id, cp, dp, rl))
		}
		partial = append(partial, fmt.Sprintf("attempt %d: none of %d request IDs in the control plane log", attempt+1, len(ids)))
	}
	t.Fatalf("no request ID appeared in the logs of the control plane, the data plane and the ray (%s):\n%s",
		strings.Join(requestIDComponents, ", "), strings.Join(partial, "\n"))
}

// proxiedRequestIDs requests rawURL repeatedly for d and returns the
// X-Request-ID of every response that came from the target without a
// redirect, so each ID belongs to one request the proxy served.
func proxiedRequestIDs(ctx context.Context, b *harness.Browser, rawURL, expect string, d time.Duration) []string {
	var ids []string
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		page, err := b.Get(rctx, rawURL)
		cancel()
		if err == nil && page.Status == http.StatusOK && len(page.Hops) == 0 && strings.Contains(page.Body, expect) {
			if id := page.Header.Get("X-Request-ID"); id != "" {
				ids = append(ids, id)
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return ids
}

// componentLogs holds the JSON records with a request_id of each
// component, keyed by request ID; the values are the records' messages.
type componentLogs struct {
	files   map[string][]string
	records map[string]map[string][]string
	// wrongComponent lists records whose component field names another
	// component than the file they came from.
	wrongComponent []string
}

// collectLogs runs the hook and parses what it wrote. Lines that are not
// JSON objects (a container runtime's own output) are skipped.
func collectLogs(ctx context.Context, hook, rayName string, sinceSeconds int) (*componentLogs, error) {
	dir, err := os.MkdirTemp("", "zeroray-logs-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, "sh", "-c", hook) //nolint:gosec // operator-supplied hook
	cmd.Env = append(os.Environ(), "ZERORAY_E2E_LOGS_DIR="+dir, "ZERORAY_E2E_RAY_NAME="+rayName,
		"ZERORAY_E2E_LOGS_SINCE="+strconv.Itoa(sinceSeconds))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("log hook: %w: %s", err, strings.TrimSpace(out.String()))
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.log"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	l := &componentLogs{files: map[string][]string{}, records: map[string]map[string][]string{}}
	for _, f := range files {
		component, _, _ := strings.Cut(filepath.Base(f), "-")
		l.files[component] = append(l.files[component], filepath.Base(f))
		if l.records[component] == nil {
			l.records[component] = map[string][]string{}
		}
		if err := parseLog(f, component, l); err != nil {
			return nil, err
		}
	}
	return l, nil
}

func parseLog(path, component string, l *componentLogs) error {
	f, err := os.Open(path) //nolint:gosec // file written by the hook into our temporary directory
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var rec struct {
			Msg       string `json:"msg"`
			Component string `json:"component"`
			RequestID string `json:"request_id"`
		}
		if json.Unmarshal(line, &rec) != nil || rec.RequestID == "" {
			continue
		}
		if rec.Component != component {
			l.wrongComponent = append(l.wrongComponent, fmt.Sprintf("%s: component %q, msg %q", filepath.Base(path), rec.Component, rec.Msg))
			continue
		}
		l.records[component][rec.RequestID] = append(l.records[component][rec.RequestID], rec.Msg)
	}
	return sc.Err()
}
