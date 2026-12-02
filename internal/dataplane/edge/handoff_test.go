package edge_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// browser is a test client that does not follow redirects, so each hop
// of the handoff can be checked.
func (h *harness) browser() *http.Client {
	c := h.client(false)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func cookieOf(r response, name string) (*http.Cookie, bool) {
	for _, c := range r.Cookies() {
		if c.Name == name {
			return c, true
		}
	}
	return nil, false
}

// ticketURL walks a logged-in browser from the application host to the
// ticket redirect of the portal host (flow A, ADR-0043) and returns the
// ticket URL and the binding sent to /auth/start.
func ticketURL(t *testing.T, c *http.Client, app string) (string, string) {
	t.Helper()
	r, _ := get(t, c, app)
	loc := r.Header.Get("Location")
	if r.StatusCode != http.StatusFound || !strings.HasPrefix(loc, "https://"+portalHost+"/api/portal/v1/auth/start?") {
		t.Fatalf("application host: %d %q, want a redirect to /auth/start", r.StatusCode, loc)
	}
	hc, ok := cookieOf(r, edge.CookieHandoff)
	if !ok || !hc.Secure || !hc.HttpOnly || hc.MaxAge != 600 || hc.Path != "/" || hc.SameSite != http.SameSiteLaxMode {
		t.Fatalf("handoff cookie %+v, want Secure, HttpOnly, SameSite=Lax, Path=/, Max-Age=600", hc)
	}
	u, _ := url.Parse(loc)
	binding := u.Query().Get("binding")
	if len(binding) != 43 {
		t.Fatalf("binding %q, want 43 characters", binding)
	}
	r, _ = get(t, c, loc)
	loc = r.Header.Get("Location")
	if r.StatusCode != http.StatusFound || !strings.Contains(loc, "/.zeroray/auth?") {
		t.Fatalf("/auth/start: %d %q, want the ticket redirect", r.StatusCode, loc)
	}
	if rp := r.Header.Get("Referrer-Policy"); rp != "no-referrer" {
		t.Fatalf("ticket redirect Referrer-Policy %q, want no-referrer", rp)
	}
	return loc, binding
}

// TestHandoffTicketSingleUse covers IF-6 and FR-IDN-05: a handoff ticket
// works once, only on the application it was issued for, and its
// redemption sets the application cookie, clears the handoff cookie and
// sends no Referer.
func TestHandoffTicketSingleUse(t *testing.T) {
	h := newHarness(t)
	c := h.browser()
	login(c, aliceToken)
	tu, _ := ticketURL(t, c, "https://"+crmHost+"/")
	// Wrong application host.
	wrong := strings.Replace(tu, crmHost, wikiHost, 1)
	if r, _ := get(t, c, wrong); !strings.Contains(r.Header.Get("Location"), "ticket_invalid") {
		t.Fatalf("ticket accepted on another application: %v", r.Header)
	}
	r, _ := get(t, c, tu)
	if r.Header.Get("Location") != "/" {
		t.Fatalf("first redemption: %d %v", r.StatusCode, r.Header)
	}
	if _, ok := cookieOf(r, edge.CookieApp); !ok {
		t.Fatal("redemption set no application cookie")
	}
	if hc, ok := cookieOf(r, edge.CookieHandoff); !ok || hc.MaxAge >= 0 {
		t.Fatalf("redemption did not clear the handoff cookie: %+v", hc)
	}
	if rp := r.Header.Get("Referrer-Policy"); rp != "no-referrer" {
		t.Fatalf("redemption Referrer-Policy %q, want no-referrer", rp)
	}
	if r, _ := get(t, c, tu); !strings.Contains(r.Header.Get("Location"), "ticket_invalid") {
		t.Fatalf("ticket redeemed twice: %v", r.Header)
	}
}

// TestHandoffBindingOtherBrowser covers FR-IDN-05, section 8.3 and
// ADR-0043 decision 3 (threat model F10): a ticket URL opened in another
// browser fails with handoff_binding_mismatch, sets no application cookie
// and is consumed, so the launching browser cannot use it afterwards
// either.
func TestHandoffBindingOtherBrowser(t *testing.T) {
	h := newHarness(t)
	victim := h.browser()
	login(victim, aliceToken)
	tu, _ := ticketURL(t, victim, "https://"+crmHost+"/")

	attacker := h.browser()
	r, _ := get(t, attacker, tu)
	if !strings.Contains(r.Header.Get("Location"), "/.zeroray/error?code=handoff_binding_mismatch") {
		t.Fatalf("ticket in another browser: %d %v", r.StatusCode, r.Header)
	}
	if _, ok := cookieOf(r, edge.CookieApp); ok {
		t.Fatal("application cookie set for a browser without the binding cookie")
	}
	if r, _ := get(t, victim, tu); !strings.Contains(r.Header.Get("Location"), "ticket_invalid") {
		t.Fatalf("ticket still valid after a failed binding check: %v", r.Header)
	}
	if h.tunnels.openCount() != 0 {
		t.Fatal("tunnel stream opened without an application session")
	}
}

// TestHandoffBindingForeignCookie covers FR-IDN-05 and ADR-0043: a browser
// with its own handoff cookie cannot redeem a ticket bound to another
// browser's cookie.
func TestHandoffBindingForeignCookie(t *testing.T) {
	h := newHarness(t)
	victim := h.browser()
	login(victim, aliceToken)
	tu, _ := ticketURL(t, victim, "https://"+crmHost+"/")

	attacker := h.browser()
	// The attacker's browser gets a handoff cookie of its own.
	if r, _ := get(t, attacker, "https://"+crmHost+"/"); r.StatusCode != http.StatusFound {
		t.Fatalf("attacker's first request: %d", r.StatusCode)
	}
	if r, _ := get(t, attacker, tu); !strings.Contains(r.Header.Get("Location"), "handoff_binding_mismatch") {
		t.Fatalf("ticket bound to another cookie redeemed: %v", r.Header)
	}
}

// TestHandoffCookieReused covers FR-IDN-05 and ADR-0043 decision 1: a well-formed
// handoff cookie is reused, so parallel tabs share one binding, and a
// malformed one is replaced.
func TestHandoffCookieReused(t *testing.T) {
	h := newHarness(t)
	c := h.browser()
	binding := func() string {
		t.Helper()
		r, _ := get(t, c, "https://"+crmHost+"/")
		u, _ := url.Parse(r.Header.Get("Location"))
		return u.Query().Get("binding")
	}
	first := binding()
	if second := binding(); second != first {
		t.Fatalf("binding changed between tabs: %q then %q", first, second)
	}
	u, _ := url.Parse("https://" + crmHost + "/")
	c.Jar.SetCookies(u, []*http.Cookie{{Name: edge.CookieHandoff, Value: "short", Path: "/"}})
	if third := binding(); third == first || len(third) != 43 {
		t.Fatalf("malformed cookie not replaced: binding %q", third)
	}
}

// TestAuthStartRequiresBinding covers FR-IDN-05 and ADR-0043 decision 2: /auth/start
// refuses a return_to on an application host without a well-formed
// binding, with or without a portal session.
func TestAuthStartRequiresBinding(t *testing.T) {
	h := newHarness(t)
	for _, token := range []string{"", aliceToken} {
		for _, b := range []string{"", "&binding=short", "&binding=" + strings.Repeat("%2B", 43)} {
			c := h.browser()
			if token != "" {
				login(c, token)
			}
			r, body := get(t, c, "https://"+portalHost+"/api/portal/v1/auth/start?return_to="+url.QueryEscape("https://"+crmHost+"/")+b)
			var p struct {
				Code string `json:"code"`
			}
			_ = json.Unmarshal(body, &p)
			if r.StatusCode != http.StatusBadRequest || p.Code != "handoff_binding_required" {
				t.Fatalf("session=%v binding=%q: %d %s", token != "", b, r.StatusCode, body)
			}
		}
	}
	// A portal return_to needs none.
	c := h.browser()
	login(c, aliceToken)
	if r, _ := get(t, c, "https://"+portalHost+"/api/portal/v1/auth/start?return_to="+url.QueryEscape("https://"+portalHost+"/apps")); r.StatusCode != http.StatusFound {
		t.Fatalf("portal return_to: %d", r.StatusCode)
	}
}

// TestHandoffBindingSurvivesLogin covers FR-IDN-05 and ADR-0043 decision
// 2: without a portal session, the binding is kept with the login state
// across the identity provider and /auth/callback, and the ticket issued
// after the login is redeemable by the browser that started it.
func TestHandoffBindingSurvivesLogin(t *testing.T) {
	h := newHarness(t)
	var gotBinding string
	h.api.Handle(edgev1.AuthService_StartLogin_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.StartLoginRequest) (*edgev1.StartLoginResponse, error) {
			return &edgev1.StartLoginResponse{AuthorizationUrl: "https://idp.example.test/auth?state=s1", BrowserBinding: "control-plane-binding"}, nil
		}))
	h.api.Handle(edgev1.AuthService_CompleteLogin_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.CompleteLoginRequest) (*edgev1.CompleteLoginResponse, error) {
			gotBinding = r.GetBrowserBinding()
			return &edgev1.CompleteLoginResponse{SessionToken: aliceToken, Session: h.session(aliceToken), ReturnUrl: "https://" + crmHost + "/x"}, nil
		}))
	c := h.browser()
	r, _ := get(t, c, "https://"+crmHost+"/x")
	start := r.Header.Get("Location")
	u, _ := url.Parse(start)
	binding := u.Query().Get("binding")
	if r, _ = get(t, c, start); !strings.HasPrefix(r.Header.Get("Location"), "https://idp.example.test/") {
		t.Fatalf("/auth/start without session: %v", r.Header)
	}
	if lc, ok := cookieOf(r, edge.CookieLogin); !ok || strings.Contains(lc.Value, "control-plane-binding") {
		t.Fatalf("login cookie %+v, want the sealed login state", lc)
	}
	r, _ = get(t, c, "https://"+portalHost+"/api/portal/v1/auth/callback?code=c1&state=s1")
	if gotBinding != "control-plane-binding" {
		t.Fatalf("CompleteLogin browser binding %q, want the StartLogin value", gotBinding)
	}
	next := r.Header.Get("Location")
	nu, err := url.Parse(next)
	if err != nil || nu.Path != "/api/portal/v1/auth/start" || nu.Query().Get("binding") != binding {
		t.Fatalf("callback redirect %q, want /auth/start with the original binding %q", next, binding)
	}
	r, _ = get(t, c, "https://"+portalHost+next)
	tu := r.Header.Get("Location")
	if r, _ = get(t, c, tu); r.Header.Get("Location") != "/x" {
		t.Fatalf("redemption after login: %d %v", r.StatusCode, r.Header)
	}
}

// TestLaunchReturnsApplicationURL covers FR-IDN-05 and ADR-0043 decision 4: launching an
// HTTP application returns the application URL on its own host, not a
// ticket, with the end of the authorization as expires_at.
func TestLaunchReturnsApplicationURL(t *testing.T) {
	h := newHarness(t)
	c := h.browser()
	login(c, aliceToken)
	req, _ := http.NewRequest(http.MethodPost, "https://"+portalHost+"/api/portal/v1/applications/"+crmID+":launch", nil)
	req.Header.Set(edge.HeaderCSRF, edge.CSRFToken(aliceToken))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var lr struct {
		Kind      string `json:"kind"`
		URL       string `json:"url"`
		ExpiresAt string `json:"expires_at"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&lr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || lr.Kind != "http" || lr.URL != "https://"+crmHost+"/" || lr.ExpiresAt == "" {
		t.Fatalf("launch %d %+v", resp.StatusCode, lr)
	}
}

// TestHandoffRedemptionRateLimited covers FR-IDN-05, section 8.3 and
// ADR-0043 decision 5: /.zeroray/auth is rate limited per client IP
// like /auth/start, so ticket guessing is throttled.
func TestHandoffRedemptionRateLimited(t *testing.T) {
	h := newHarness(t)
	frozen := time.Now()
	h.edge.SetClock(func() time.Time { return frozen })
	c := h.browser()
	limited := false
	for range 40 {
		r, _ := get(t, c, "https://"+crmHost+"/.zeroray/auth?ticket=guess")
		if r.StatusCode == http.StatusTooManyRequests {
			limited = true
			break
		}
		if !strings.Contains(r.Header.Get("Location"), "ticket_invalid") {
			t.Fatalf("invalid ticket: %d %v", r.StatusCode, r.Header)
		}
	}
	if !limited {
		t.Fatal("ticket redemption never rate limited")
	}
}

// TestHandoffBindingMismatchPage covers FR-IDN-05 and the UI language
// rule (German and English only): the built-in error page explains
// handoff_binding_mismatch in both languages.
func TestHandoffBindingMismatchPage(t *testing.T) {
	h := newHarness(t)
	c := h.browser()
	for lang, want := range map[string]string{
		"en": "opened in another browser",
		"de": "in einem anderen Browser",
	} {
		req, _ := http.NewRequest(http.MethodGet, "https://"+crmHost+"/.zeroray/error?code=handoff_binding_mismatch", nil)
		req.Header.Set("Accept-Language", lang)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !strings.Contains(string(body), want) {
			t.Errorf("%s error page lacks %q: %s", lang, want, body)
		}
	}
}

// TestCallbackWithoutLoginCookieReportsExpiry covers FR-IDN-01: a callback
// that arrives after the login cookie (which lives as long as the login
// transaction) expired sends the user to the portal error page with
// login_expired, so the page offers to sign in again; a failed callback
// with the cookie still reports login_failed.
func TestCallbackWithoutLoginCookieReportsExpiry(t *testing.T) {
	h := newHarness(t)
	h.api.Handle(edgev1.AuthService_StartLogin_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.StartLoginRequest) (*edgev1.StartLoginResponse, error) {
			return &edgev1.StartLoginResponse{AuthorizationUrl: "https://idp.example.test/auth?state=s1", BrowserBinding: "b1"}, nil
		}))
	h.api.Handle(edgev1.AuthService_CompleteLogin_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.CompleteLoginRequest) (*edgev1.CompleteLoginResponse, error) {
			return nil, status.Error(codes.Unauthenticated, "login failed")
		}))
	callback := "https://" + portalHost + "/api/portal/v1/auth/callback?code=c1&state=s1"

	c := h.browser()
	r, _ := get(t, c, callback)
	if loc := r.Header.Get("Location"); !strings.HasPrefix(loc, "/error?code=login_expired&") {
		t.Fatalf("callback without login cookie redirects to %q, want /error?code=login_expired", loc)
	}

	c = h.browser()
	if r, _ = get(t, c, "https://"+portalHost+"/api/portal/v1/auth/start"); !strings.HasPrefix(r.Header.Get("Location"), "https://idp.example.test/") {
		t.Fatalf("/auth/start: %v", r.Header)
	}
	r, _ = get(t, c, callback)
	if loc := r.Header.Get("Location"); !strings.HasPrefix(loc, "/error?code=login_failed&") {
		t.Fatalf("failed callback with login cookie redirects to %q, want /error?code=login_failed", loc)
	}
}
