package edge_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// appHostLoginStart checks a redirect of GET /.zeroray/login to the
// portal's /auth/start and returns its query.
func appHostLoginStart(t *testing.T, r response) url.Values {
	t.Helper()
	loc := r.Header.Get("Location")
	if r.StatusCode != http.StatusFound || !strings.HasPrefix(loc, "https://"+portalHost+"/api/portal/v1/auth/start?") {
		t.Fatalf("/.zeroray/login: %d %q, want a redirect to /auth/start", r.StatusCode, loc)
	}
	if rp := r.Header.Get("Referrer-Policy"); rp != "no-referrer" {
		t.Fatalf("/.zeroray/login Referrer-Policy %q, want no-referrer", rp)
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

// TestAppHostLoginWithoutAppCookie_FR_IDN_04 covers IF-6 appHostLogin
// (ADR-0065): without an application cookie /.zeroray/login sets the
// handoff cookie and redirects to /auth/start with prompt=login, the
// binding of that cookie and return_to on this host; the portal then
// starts a forced identity provider login for the application host.
func TestAppHostLoginWithoutAppCookie_FR_IDN_04(t *testing.T) {
	h := newHarness(t)
	var starts []*edgev1.StartLoginRequest
	h.api.Handle(edgev1.AuthService_StartLogin_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.StartLoginRequest) (*edgev1.StartLoginResponse, error) {
			starts = append(starts, r)
			return &edgev1.StartLoginResponse{AuthorizationUrl: "https://idp.example.test/auth?state=s1&prompt=login", BrowserBinding: "control-plane-binding"}, nil
		}))
	c := h.browser()
	login(c, aliceToken)
	r, _ := get(t, c, "https://"+crmHost+"/.zeroray/login?prompt=login&return_to="+url.QueryEscape("/reports?year=2026"))
	q := appHostLoginStart(t, r)
	hc, ok := cookieOf(r, edge.CookieHandoff)
	if !ok || !hc.Secure || !hc.HttpOnly || hc.MaxAge != 600 || hc.Path != "/" || hc.SameSite != http.SameSiteLaxMode {
		t.Fatalf("handoff cookie %+v, want Secure, HttpOnly, SameSite=Lax, Path=/, Max-Age=600", hc)
	}
	want := "https://" + crmHost + "/reports?year=2026"
	if q.Get("prompt") != "login" || q.Get("return_to") != want || len(q.Get("binding")) != 43 {
		t.Fatalf("/auth/start query %v, want prompt=login, return_to %q and a binding", q, want)
	}
	if _, ok := cookieOf(r, edge.CookieApp); ok {
		t.Fatal("/.zeroray/login touched the application cookie")
	}
	r, _ = get(t, c, r.Header.Get("Location"))
	if r.StatusCode != http.StatusFound || !strings.HasPrefix(r.Header.Get("Location"), "https://idp.example.test/") {
		t.Fatalf("/auth/start: %d %q, want the identity provider", r.StatusCode, r.Header.Get("Location"))
	}
	if len(starts) != 1 || starts[0].GetPrompt() != "login" || starts[0].GetReturnUrl() != want {
		t.Fatalf("StartLogin requests %v, want one with prompt login and return URL %q", starts, want)
	}
	if h.tunnels.openCount() != 0 {
		t.Fatal("/.zeroray/login reached the target")
	}

	// A second request reuses the handoff cookie and its binding; without
	// prompt none is forwarded.
	r2, _ := get(t, c, "https://"+crmHost+"/.zeroray/login")
	q2 := appHostLoginStart(t, r2)
	if q2.Get("binding") != q.Get("binding") || q2.Has("prompt") || q2.Get("return_to") != "https://"+crmHost+"/" {
		t.Fatalf("second /.zeroray/login query %v, want the same binding, no prompt and return_to /", q2)
	}
}

// TestAppHostLoginWithAppCookie_FR_IDN_04 covers IF-6 appHostLogin and
// the exception to "Handoff binding" step 5 (ADR-0065): a browser with a
// valid application cookie still starts a handoff at /.zeroray/login, the
// application cookie is neither cleared nor sent, and no byte reaches the
// target.
func TestAppHostLoginWithAppCookie_FR_IDN_04(t *testing.T) {
	h := newHarness(t)
	c := h.browser()
	login(c, aliceToken)
	tu, _ := ticketURL(t, c, "https://"+crmHost+"/")
	if r, _ := get(t, c, tu); r.StatusCode != http.StatusFound {
		t.Fatalf("redemption: %d", r.StatusCode)
	}
	u, _ := url.Parse("https://" + crmHost + "/")
	hasApp := func() bool {
		for _, ck := range c.Jar.Cookies(u) {
			if ck.Name == edge.CookieApp {
				return true
			}
		}
		return false
	}
	if !hasApp() {
		t.Fatal("no application cookie after redemption")
	}
	opened := h.tunnels.openCount()
	r, _ := get(t, c, "https://"+crmHost+"/.zeroray/login?prompt=login&return_to=%2Fsecret")
	q := appHostLoginStart(t, r)
	if q.Get("prompt") != "login" || q.Get("return_to") != "https://"+crmHost+"/secret" || len(q.Get("binding")) != 43 {
		t.Fatalf("/auth/start query %v", q)
	}
	if _, ok := cookieOf(r, edge.CookieApp); ok {
		t.Fatal("/.zeroray/login cleared or replaced the application cookie")
	}
	if !hasApp() {
		t.Fatal("application cookie gone after /.zeroray/login")
	}
	if h.tunnels.openCount() != opened {
		t.Fatal("/.zeroray/login reached the target")
	}
}

// TestAppHostLoginInvalidPrompt_FR_IDN_04 covers IF-6 appHostLogin: a
// prompt other than login redirects to the error page with code
// prompt_invalid, sets no handoff cookie, and the built-in error page
// explains the code.
func TestAppHostLoginInvalidPrompt_FR_IDN_04(t *testing.T) {
	h := newHarness(t)
	c := h.browser()
	for _, bad := range []string{"consent", "", "LOGIN", "none"} {
		r, _ := get(t, c, "https://"+crmHost+"/.zeroray/login?prompt="+url.QueryEscape(bad))
		loc, err := url.Parse(r.Header.Get("Location"))
		if r.StatusCode != http.StatusFound || err != nil || loc.Host != "" || loc.Path != "/.zeroray/error" || loc.Query().Get("code") != "prompt_invalid" {
			t.Errorf("prompt=%q: %d %q, want /.zeroray/error?code=prompt_invalid", bad, r.StatusCode, r.Header.Get("Location"))
		}
		if _, ok := cookieOf(r, edge.CookieHandoff); ok {
			t.Errorf("prompt=%q: handoff cookie set", bad)
		}
	}
	r, body := get(t, c, "https://"+crmHost+"/.zeroray/error?code=prompt_invalid")
	if r.StatusCode != http.StatusOK || !strings.Contains(string(body), "The sign-in link is not valid.") {
		t.Fatalf("error page for prompt_invalid: %d %s", r.StatusCode, body)
	}
}

// TestAppHostLoginOpenRedirect_FR_IDN_04 covers IF-6 appHostLogin and
// section 8.3 (open redirect prevention): a return_to that is not a local
// path on this host is replaced by /, so /auth/start only ever returns to
// the application host itself.
func TestAppHostLoginOpenRedirect_FR_IDN_04(t *testing.T) {
	h := newHarness(t)
	c := h.browser()
	for _, bad := range []string{
		"//evil.example",
		"/\\evil.example",
		"\\\\evil.example",
		"https://evil.example/",
		"evil.example",
		"/\t/evil.example",
		"//" + crmHost + "@evil.example",
		"javascript:alert(1)",
	} {
		r, _ := get(t, c, "https://"+crmHost+"/.zeroray/login?prompt=login&return_to="+url.QueryEscape(bad))
		q := appHostLoginStart(t, r)
		if got := q.Get("return_to"); got != "https://"+crmHost+"/" {
			t.Errorf("return_to=%q: forwarded %q, want https://%s/", bad, got, crmHost)
		}
	}
}

// TestAppHostLoginRateLimited_FR_IDN_04 covers IF-6 appHostLogin and
// section 8.3: /.zeroray/login is rate limited per client IP like
// /auth/start.
func TestAppHostLoginRateLimited_FR_IDN_04(t *testing.T) {
	h := newHarness(t)
	frozen := time.Now()
	h.edge.SetClock(func() time.Time { return frozen })
	c := h.browser()
	for range 60 {
		r, _ := get(t, c, "https://"+crmHost+"/.zeroray/login?prompt=login")
		if r.StatusCode == http.StatusTooManyRequests {
			if r.Header.Get("Retry-After") == "" {
				t.Fatal("429 without Retry-After")
			}
			return
		}
		appHostLoginStart(t, r)
	}
	t.Fatal("/.zeroray/login never rate limited")
}
