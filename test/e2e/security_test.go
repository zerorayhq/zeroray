package e2e

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// User agents of a current Chrome and Firefox on Linux, as the policy
// engine's parser recognizes them (internal/policy/useragent).
const (
	uaChrome  = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	uaFirefox = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
)

// TestSecurity_StolenSessionCookie is the WS13 security test of the threat
// "stolen session cookie replayed from another device" (section 8.4): the
// portal session cookie and the application cookie of a logged-in user are
// copied into another browser. The data plane binds each grant to the
// client address and user agent and re-authorizes when they change, so the
// copy is evaluated against the policy with its own context; a policy that
// allows only the victim's browser family denies it, and the deny is
// audited against the victim's session. The victim keeps access.
//
// The test changes the user agent only: the end-to-end runner has one
// client address. Address changes take the same path in the data plane
// (internal/dataplane/edge, context hash of address and user agent).
func TestSecurity_StolenSessionCookie(t *testing.T) {
	sys := newSystem(t)
	ctx := testContext(t)
	run := harness.RunID()
	start := time.Now()
	allowedUser, _ := sys.Users()
	_, _, expect := sys.Target()

	idp, err := sys.IdPID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := harness.EnrollRay(ctx, sys, "e2e-sec-cookie-"+run)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Stop)
	app, err := harness.CreateHTTPApp(ctx, sys, conn.GroupID, "e2e-sec-cookie-"+run, "E2E stolen cookie "+run)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := harness.CreatePolicy(ctx, sys, "e2e-sec-cookie-"+run,
		harness.All(harness.GroupRule(idp, sys.AllowedGroup()), harness.BrowserRule("chrome")))
	if err != nil {
		t.Fatal(err)
	}
	if err := harness.AssignPolicy(ctx, sys, app, policy); err != nil {
		t.Fatal(err)
	}

	victim, err := harness.LoginWithAgent(ctx, sys, allowedUser, uaChrome)
	if err != nil {
		t.Fatal(err)
	}
	// Positive control: the victim's own browser reaches the target.
	waitTarget(t, sys, victim.Browser, app.URL, expect)

	t.Run("FR-POL-02 FR-POL-04 cookies replayed from another browser are re-authorized and denied", func(t *testing.T) {
		thief, err := victim.Browser.CopyCookies(sys.Transport(), uaFirefox, sys.PortalURL(), app.URL)
		if err != nil {
			t.Fatal(err)
		}
		page, err := thief.Get(ctx, app.URL)
		if err != nil {
			t.Fatal(err)
		}
		requireDenied(t, page, app, "policy_denied", expect)
		sess := victim.Me.Session.Id
		if _, err := harness.FindAudit(ctx, sys, harness.AuditQuery{Class: adminapi.ListAuditEventsParamsClassAccess, Action: "deny",
			SessionID: &sess, TargetID: &app.ID, Since: start}); err != nil {
			t.Error(err)
		}
	})

	t.Run("FR-POL-04 the victim keeps access from the original browser", func(t *testing.T) {
		waitTarget(t, sys, victim.Browser, app.URL, expect)
	})
}

// TestSecurity_MFAPerPolicy checks that a policy can require MFA (FR-IDN-04):
// the harness logs in with password and TOTP, so a policy that requires the
// amr method "otp" allows the user and one that requires a method the login
// did not use ("hwk", a hardware key) denies. The test skips when the
// identity provider sends no amr claim with "otp", because then the
// installation cannot prove the positive case; the skip does not count as
// evidence (NFR-QA-01).
func TestSecurity_MFAPerPolicy(t *testing.T) {
	sys := newSystem(t)
	ctx := testContext(t)
	run := harness.RunID()
	start := time.Now()
	allowedUser, _ := sys.Users()
	_, _, expect := sys.Target()

	idp, err := sys.IdPID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// One login is enough: a first login that enrolls TOTP (the realm's
	// setup subflow with the configure-TOTP action) counts as a TOTP login
	// as well, amr ["pwd","otp"] (issue #169). When this login is the one
	// that enrolls, an amr with "pwd" but without "otp" is that bug.
	_, hadSecret := sys.TOTP().Secret(allowedUser.Username)
	user, err := harness.LoginAs(ctx, sys, allowedUser)
	if err != nil {
		t.Fatal(err)
	}
	res, err := sys.Admin().GetSessionWithResponse(ctx, user.Me.Session.Id)
	if err != nil {
		t.Fatal(err)
	}
	if res.JSON200 == nil {
		t.Fatalf("get session: status %d", res.StatusCode())
	}
	amr := deref(res.JSON200.Amr)
	_, hasSecret := sys.TOTP().Secret(allowedUser.Username)
	if !hadSecret && hasSecret && slices.Contains(amr, "pwd") && !slices.Contains(amr, "otp") {
		t.Fatalf("FR-IDN-04: the login that set up TOTP has amr %v, want otp as well (issue #169)", amr)
	}
	if !slices.Contains(amr, "otp") {
		t.Skipf("the identity provider sent no amr claim with otp for a TOTP login (session amr %v): the realm needs an amr mapper", amr)
	}

	conn, err := harness.EnrollRay(ctx, sys, "e2e-sec-mfa-"+run)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Stop)
	otpApp, err := harness.CreateHTTPApp(ctx, sys, conn.GroupID, "e2e-sec-otp-"+run, "E2E MFA otp "+run)
	if err != nil {
		t.Fatal(err)
	}
	hwkApp, err := harness.CreateHTTPApp(ctx, sys, conn.GroupID, "e2e-sec-hwk-"+run, "E2E MFA hwk "+run)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		app    *harness.HTTPApp
		method string
	}{{otpApp, "otp"}, {hwkApp, "hwk"}} {
		p, err := harness.CreatePolicy(ctx, sys, "e2e-sec-mfa-"+x.method+"-"+run,
			harness.All(harness.GroupRule(idp, sys.AllowedGroup()), harness.MFARule(x.method)))
		if err != nil {
			t.Fatal(err)
		}
		if err := harness.AssignPolicy(ctx, sys, x.app, p); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("FR-IDN-04 FR-POL-03 policy requiring the login's MFA method allows", func(t *testing.T) {
		requireListed(t, sys, user, otpApp.ID, true)
		waitTarget(t, sys, user.Browser, otpApp.URL, expect)
	})

	t.Run("FR-IDN-04 policy requiring an MFA method the login did not use denies", func(t *testing.T) {
		requireListed(t, sys, user, hwkApp.ID, false)
		page, err := user.Open(ctx, hwkApp.URL)
		if err != nil {
			t.Fatal(err)
		}
		// Only the MFA rule fails, so the reason names the missing second
		// factor (policy-evaluation.md section 4.2, ADR-0065).
		requireDenied(t, page, hwkApp, "second_factor_required", expect)
		sess := user.Me.Session.Id
		if _, err := harness.FindAudit(ctx, sys, harness.AuditQuery{Class: adminapi.ListAuditEventsParamsClassAccess, Action: "deny",
			SessionID: &sess, TargetID: &hwkApp.ID, Since: start}); err != nil {
			t.Error(err)
		}
	})
}

// waitTarget waits until navigating b to rawURL shows the target.
func waitTarget(t *testing.T, sys harness.System, b *harness.Browser, rawURL, expect string) {
	t.Helper()
	var page *harness.Page
	err := harness.Eventually(t.Context(), sys.Timeout(), func(ctx context.Context) (bool, error) {
		var err error
		if page, err = b.Get(ctx, rawURL); err != nil {
			return false, err
		}
		return page.Status == http.StatusOK && strings.Contains(page.Body, expect), nil
	})
	if err != nil {
		status := 0
		if page != nil {
			status = page.Status
		}
		probeReplicas(t, sys, b, rawURL, expect)
		t.Fatalf("%s never showed the target (%q), last status %d: %v", rawURL, expect, status, err)
	}
}

// queryInText matches the query of a URL inside an error message.
var queryInText = regexp.MustCompile(`\?[^\s"']*`)

// probeError describes a probe failure without any URL query: a redirect
// hop to the login callback carries the authorization code there, and a
// *url.Error prints its whole URL.
func probeError(err error) string {
	return queryInText.ReplaceAllString(err.Error(), "?[query removed]")
}

// probeReplicas is the diagnosis of a waitTarget failure. b keeps one
// pooled connection, so every retry lands on the same data plane replica;
// a fault that only one replica has (for example a failing peer relay
// towards the replica that holds the tunnel, section 6.4) then looks like
// a permanent failure. The probe repeats the request with b's cookies and
// user agent over fresh connections, which the load balancer spreads over
// the replicas, and logs how many reached the target. It never turns a
// failure into a pass.
func probeReplicas(t *testing.T, sys harness.System, b *harness.Browser, rawURL, expect string) {
	t.Helper()
	base, ok := sys.Transport().(*http.Transport)
	if !ok {
		return
	}
	const n = 8
	reached, outcomes := 0, map[string]int{}
	for i := 0; i < n; i++ {
		rt := base.Clone()
		rt.DisableKeepAlives = true
		fresh, err := b.CopyCookies(rt, b.UserAgent, sys.PortalURL(), rawURL)
		if err != nil {
			t.Logf("replica probe: %v", err)
			return
		}
		pctx, pcancel := context.WithTimeout(t.Context(), 10*time.Second)
		page, err := fresh.Get(pctx, rawURL)
		pcancel()
		switch {
		case err != nil:
			outcomes["error: "+probeError(err)]++
		case page.Status == http.StatusOK && strings.Contains(page.Body, expect):
			reached++
		default:
			// Host and path only: a redirect to the identity provider carries
			// login parameters in its query.
			outcomes[fmt.Sprintf("status %d at %s%s", page.Status, page.URL.Host, page.URL.Path)]++
		}
		rt.CloseIdleConnections()
	}
	t.Logf("replica probe: %d of %d fresh connections reached the target; other outcomes %v", reached, n, outcomes)
}

func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}

// The replica probe never logs a URL query (authorization codes).
//
//reqtrace:ignore
func TestProbeErrorRemovesQueries(t *testing.T) {
	err := &url.Error{Op: "Get", URL: "https://portal.x.test/api/portal/v1/auth/callback?code=secret&state=s", Err: errors.New("EOF")}
	got := probeError(err)
	if strings.Contains(got, "secret") || !strings.Contains(got, "portal.x.test/api/portal/v1/auth/callback") {
		t.Errorf("probeError = %q", got)
	}
}
