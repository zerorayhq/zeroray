// Command hacheck is the login load of the control plane high availability
// check on k3d (deploy/ci/k3d-ha.sh, issue #278, ADR-0082, NFR-HA-02). It
// runs against a live installation described by the ZERORAY_E2E_* variables
// that deploy/ci/k3d-install.sh writes to E2E_ENV_FILE, and runs a command
// (a rolling restart of the control plane) while it keeps three kinds of
// requests going through the portal:
//
//   - full logins through the identity provider (password and TOTP), one
//     lane per test user; a user can log in once per TOTP period, because
//     the identity provider refuses a code twice;
//   - login starts (GET /api/portal/v1/auth/start), each of which makes the
//     control plane create a pending login and redirect to the identity
//     provider;
//   - requests of an established portal session (GET /api/portal/v1/me),
//     which the control plane answers from the session.
//
// With two or more control plane replicas in the network HSM mode none of
// them may fail: the rolling update starts a new replica before an old one
// stops (maxUnavailable 0). It exits non-zero when any request failed or
// when too few full logins ran during the window to be conclusive.
//
//	set -a; . "$E2E_ENV_FILE"; set +a
//	go run ./deploy/ci/hacheck -cmd 'kubectl -n zeroray-controlplane rollout restart deployment/zeroray-controlplane && ...'
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

type failure struct {
	at     time.Time
	kind   string
	detail string
}

type tally struct {
	mu       sync.Mutex
	counts   map[string]int
	failures []failure
	// logins holds the start and end of every successful full login.
	logins [][2]time.Time
}

func (t *tally) add(kind string, err error) {
	t.addSince(kind, time.Time{}, err)
}

// addSince records a request that started at begin (zero: not tracked).
func (t *tally) addSince(kind string, begin time.Time, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.counts[kind]++
	if err != nil {
		t.failures = append(t.failures, failure{at: time.Now(), kind: kind, detail: err.Error()})
		return
	}
	if kind == "login" && !begin.IsZero() {
		t.logins = append(t.logins, [2]time.Time{begin, time.Now()})
	}
}

// during counts the successful full logins that were under way at some
// point in [from, to], the time the command ran.
func (t *tally) during(from, to time.Time) int {
	n := 0
	for _, l := range t.logins {
		if !l[1].Before(from) && !l[0].After(to) {
			n++
		}
	}
	return n
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "hacheck:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("hacheck", flag.ContinueOnError)
	cmd := fs.String("cmd", "", "shell command to run under load (required)")
	settle := fs.Duration("settle", 30*time.Second, "how long the load continues after the command returned")
	warmup := fs.Duration("warmup", 10*time.Second, "how long the load runs before the command starts")
	interval := fs.Duration("interval", time.Second, "pause between two requests of a login start or session lane")
	minLogins := fs.Int("min-logins", 4, "full logins the window must contain to be conclusive")
	minDuring := fs.Int("min-logins-during", 0, "full logins that must have been under way while the command ran")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*cmd) == "" {
		return errors.New("-cmd is required")
	}
	cfg, err := harness.LoadConfig(harness.EnvFromOS)
	if err != nil {
		return err
	}
	if cfg.Mode != harness.ModeLive {
		return errors.New("needs a live installation (ZERORAY_E2E_TARGET=live)")
	}
	sys, err := harness.NewLive(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	loginTimeout := max(sys.Timeout(), 45*time.Second)
	allowed, denied := sys.Users()
	users := []harness.User{allowed}
	if denied.Username != "" && denied.Username != allowed.Username {
		// Section 5.3 denies this user's applications, not the login.
		users = append(users, denied)
	}

	// Every user logs in once before the load (and enrolls TOTP on a first
	// login); the first session serves the session lane.
	var session *harness.PortalSession
	for _, u := range users {
		lctx, lcancel := context.WithTimeout(ctx, 2*loginTimeout)
		s, err := harness.LoginAs(lctx, sys, u)
		lcancel()
		if err != nil {
			return fmt.Errorf("login before the load: %w", err)
		}
		if session == nil {
			session = s
		}
	}
	idp, err := sys.IdPID(ctx)
	if err != nil {
		return err
	}
	portal, err := url.Parse(sys.PortalURL())
	if err != nil {
		return err
	}
	startURL := sys.PortalURL() + "/api/portal/v1/auth/start?" + url.Values{
		"idp": {idp.String()}, "return_to": {sys.PortalURL() + "/api/portal/v1/me"},
	}.Encode()
	meURL := sys.PortalURL() + "/api/portal/v1/me"

	res := &tally{counts: map[string]int{}}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	pause := func(d time.Duration) bool {
		select {
		case <-stop:
			return false
		case <-time.After(d):
			return true
		}
	}
	for _, u := range users {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				begin := time.Now()
				lctx, lcancel := context.WithTimeout(ctx, 2*loginTimeout)
				_, err := harness.LoginAs(lctx, sys, u)
				lcancel()
				res.addSince("login", begin, err)
				if !pause(time.Second) {
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		b := harness.NewBrowser(sys.Transport())
		for {
			rctx, rcancel := context.WithTimeout(ctx, 30*time.Second)
			page, err := b.GetNoFollow(rctx, startURL)
			rcancel()
			if err == nil {
				err = checkStart(page, portal.Hostname())
			}
			res.add("login start", err)
			if !pause(*interval) {
				return
			}
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			rctx, rcancel := context.WithTimeout(ctx, 30*time.Second)
			page, err := session.Browser.Get(rctx, meURL)
			rcancel()
			if err == nil && (page.Status != http.StatusOK || page.URL.Path != "/api/portal/v1/me") {
				err = fmt.Errorf("status %d at %s", page.Status, page.URL.Path)
			}
			res.add("session", err)
			if !pause(*interval) {
				return
			}
		}
	}()

	time.Sleep(*warmup)
	started := time.Now()
	_, _ = fmt.Fprintf(out, "hacheck: running under load: %s\n", *cmd)
	output, cmdErr := exec.CommandContext(ctx, "bash", "-c", *cmd).CombinedOutput() //nolint:gosec // the CI job supplies the command
	_, _ = fmt.Fprintf(out, "%s", output)
	took := time.Since(started)
	ended := time.Now()
	if cmdErr == nil {
		time.Sleep(*settle)
	}
	close(stop)
	wg.Wait()
	if cmdErr != nil {
		return fmt.Errorf("the command failed after %s: %w", took.Round(time.Second), cmdErr)
	}

	res.mu.Lock()
	defer res.mu.Unlock()
	during := res.during(started, ended)
	_, _ = fmt.Fprintf(out, "hacheck: command took %s; logins %d (%d while it ran), login starts %d, session requests %d, failed %d\n",
		took.Round(time.Second), res.counts["login"], during, res.counts["login start"], res.counts["session"], len(res.failures))
	for i, f := range res.failures {
		if i == 20 {
			_, _ = fmt.Fprintf(out, "hacheck: ... %d more failures\n", len(res.failures)-i)
			break
		}
		_, _ = fmt.Fprintf(out, "hacheck: %s failed at %+ds: %s\n", f.kind, int(f.at.Sub(started).Seconds()), f.detail)
	}
	if len(res.failures) > 0 {
		return fmt.Errorf("%d requests failed during the command (NFR-HA-02)", len(res.failures))
	}
	if res.counts["login"] < *minLogins {
		return fmt.Errorf("inconclusive: only %d full logins ran during the window, want at least %d", res.counts["login"], *minLogins)
	}
	if during < *minDuring {
		return fmt.Errorf("inconclusive: only %d full logins were under way while the command ran, want at least %d", during, *minDuring)
	}
	return nil
}

// checkStart accepts a login start that redirects the browser away from the
// portal to the identity provider.
func checkStart(page *harness.Page, portalHost string) error {
	if page.Status < 300 || page.Status > 399 {
		return fmt.Errorf("status %d, want a redirect to the identity provider", page.Status)
	}
	loc, err := url.Parse(page.Header.Get("Location"))
	if err != nil || loc.Hostname() == "" || strings.EqualFold(loc.Hostname(), portalHost) {
		return fmt.Errorf("redirect to %q, want the identity provider", page.Header.Get("Location"))
	}
	return nil
}
