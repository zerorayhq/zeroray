// Command operatorflow runs flow A (section 4.3) through an application
// that the Kubernetes operator declared and that reaches its target through
// the operator's in-cluster rays (deploy/ci/k3d-operator.sh, ADR-0085
// decision 3.4, issue #314; FR-ADM-08, FR-CON-01). It runs against a live
// installation described by the ZERORAY_E2E_* variables that
// deploy/ci/k3d-install.sh writes to E2E_ENV_FILE:
//
//	set -a; . "$E2E_ENV_FILE"; set +a
//	go run ./deploy/ci/operatorflow -app <application ID> -slug <slug>
//
// The allowed user logs in through the identity provider (password and
// TOTP), sees the application in the launcher, launches it and gets the
// target's answer on the application's own host name; the denied user does
// not see it, its launch is refused with 403 and opening the application
// ends on the data plane's denied page. It exits non-zero on any deviation.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "operatorflow:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("operatorflow", flag.ContinueOnError)
	appID := fs.String("app", "", "ID of the application (.status.id of the Application object, required)")
	slug := fs.String("slug", "", "slug of the application (required)")
	expect := fs.String("expect", "", "text the target's answer contains (default: ZERORAY_E2E_TARGET_EXPECT)")
	timeout := fs.Duration("timeout", 3*time.Minute, "how long each positive state may take to appear")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, err := uuid.Parse(*appID)
	if err != nil {
		return fmt.Errorf("-app: %w", err)
	}
	if *slug == "" {
		return errors.New("-slug is required")
	}
	cfg, err := harness.LoadConfig(harness.EnvFromOS)
	if err != nil {
		return err
	}
	if cfg.Mode != harness.ModeLive {
		return errors.New("needs a live installation (ZERORAY_E2E_TARGET=live)")
	}
	want := *expect
	if want == "" {
		want = cfg.TargetExpect
	}
	sys, err := harness.NewLive(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	return flowA(ctx, sys, id, sys.AppURL(*slug), want, *timeout, out)
}

// flowA checks the allowed user first (positive control), then the denied
// user on the same path.
func flowA(ctx context.Context, sys harness.System, id uuid.UUID, appURL, expect string, timeout time.Duration, out io.Writer) error {
	allowedUser, deniedUser := sys.Users()
	allowed, err := harness.LoginAs(ctx, sys, allowedUser)
	if err != nil {
		return fmt.Errorf("login of %s: %w", allowedUser.Username, err)
	}
	if err := allowed.WaitListed(ctx, timeout, id, true); err != nil {
		return fmt.Errorf("the launcher of %s never listed application %s: %w", allowedUser.Username, id, err)
	}
	var page *harness.Page
	err = harness.Eventually(ctx, timeout, func(ctx context.Context) (bool, error) {
		res, err := allowed.Launch(ctx, id)
		if err != nil {
			return false, err
		}
		if res.JSON200 == nil || res.JSON200.Url == nil {
			return false, fmt.Errorf("launch: status %d", res.StatusCode())
		}
		if page, err = allowed.Open(ctx, *res.JSON200.Url); err != nil {
			return false, err
		}
		return reachedTarget(page, expect), nil
	})
	if err != nil {
		status := 0
		if page != nil {
			status = page.Status
		}
		return fmt.Errorf("application never showed the target (%q) through the in-cluster rays, last status %d: %w", expect, status, err)
	}
	if !strings.EqualFold(page.URL.Hostname(), hostOf(appURL)) {
		return fmt.Errorf("application served on %s, want its own host name %s", page.URL.Hostname(), hostOf(appURL))
	}
	_, _ = fmt.Fprintf(out, "operatorflow: %s opened %s through the in-cluster rays\n", allowedUser.Username, hostOf(appURL))

	denied, err := harness.LoginAs(ctx, sys, deniedUser)
	if err != nil {
		return fmt.Errorf("login of %s: %w", deniedUser.Username, err)
	}
	if err := denied.WaitListed(ctx, timeout, id, false); err != nil {
		return fmt.Errorf("the launcher of %s lists application %s: %w", deniedUser.Username, id, err)
	}
	res, err := denied.Launch(ctx, id)
	if err != nil {
		return err
	}
	if res.StatusCode() != http.StatusForbidden {
		return fmt.Errorf("launch by %s: status %d, want 403", deniedUser.Username, res.StatusCode())
	}
	if page, err = denied.Open(ctx, appURL); err != nil {
		return err
	}
	if err := deniedPage(page, appURL, expect); err != nil {
		return fmt.Errorf("%s: %w", deniedUser.Username, err)
	}
	_, _ = fmt.Fprintf(out, "operatorflow: %s was denied on %s\n", deniedUser.Username, hostOf(appURL))
	return nil
}

func reachedTarget(p *harness.Page, expect string) bool {
	return p.Status == http.StatusOK && strings.Contains(p.Body, expect)
}

// deniedPage: the data plane's denied page on the application host
// (reason policy_denied), never the target.
func deniedPage(p *harness.Page, appURL, expect string) error {
	if strings.Contains(p.Body, expect) {
		return fmt.Errorf("reached the target (status %d)", p.Status)
	}
	if p.Status != http.StatusForbidden {
		return fmt.Errorf("denied page: status %d, want 403", p.Status)
	}
	if !strings.EqualFold(p.URL.Hostname(), hostOf(appURL)) || p.URL.Path != "/.zeroray/denied" {
		return fmt.Errorf("denied navigation ended on %s, want %s/.zeroray/denied", p.URL.Redacted(), hostOf(appURL))
	}
	if got := p.URL.Query().Get("reason"); got != "policy_denied" {
		return fmt.Errorf("denied reason %q, want policy_denied", got)
	}
	return nil
}

func hostOf(raw string) string {
	h := strings.TrimPrefix(strings.TrimPrefix(raw, "https://"), "http://")
	h, _, _ = strings.Cut(h, "/")
	if i := strings.LastIndex(h, ":"); i >= 0 {
		h = h[:i]
	}
	return h
}
