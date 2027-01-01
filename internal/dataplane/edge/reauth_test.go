package edge_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// TestPromptLoginForcesLogin_FR_IDN_04 covers IF-6 /auth/start with
// prompt=login (#90, ADR-0065): another prompt value is refused with
// prompt_invalid; with a portal session the login starts anyway and
// StartLogin carries the prompt; several providers send it through the
// login page; the callback passes the current session cookie as
// previous_session_token and replaces the cookie on success; a
// FAILED_PRECONDITION from CompleteLogin leads to the error page with code
// reauthentication_failed and keeps the session cookie.
func TestPromptLoginForcesLogin_FR_IDN_04(t *testing.T) {
	h := newHarness(t)
	var starts []*edgev1.StartLoginRequest
	var previous []string
	reauthFails := false
	h.api.Handle(edgev1.AuthService_StartLogin_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.StartLoginRequest) (*edgev1.StartLoginResponse, error) {
			starts = append(starts, r)
			return &edgev1.StartLoginResponse{AuthorizationUrl: "https://idp.example.test/auth?state=s1&prompt=login", BrowserBinding: "control-plane-binding"}, nil
		}))
	h.api.Handle(edgev1.AuthService_CompleteLogin_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.CompleteLoginRequest) (*edgev1.CompleteLoginResponse, error) {
			previous = append(previous, r.GetPreviousSessionToken())
			if reauthFails {
				return nil, status.Error(codes.FailedPrecondition, "no new authentication")
			}
			return &edgev1.CompleteLoginResponse{SessionToken: bobToken, Session: h.session(bobToken), ReturnUrl: "https://" + portalHost + "/launch/x"}, nil
		}))
	c := h.browser()
	login(c, aliceToken)
	base := "https://" + portalHost + "/api/portal/v1/auth"

	for _, bad := range []string{"consent", "", "LOGIN"} {
		r, body := get(t, c, base+"/start?prompt="+url.QueryEscape(bad))
		if r.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), `"prompt_invalid"`) {
			t.Errorf("prompt=%q: status %d, body %s; want 400 prompt_invalid", bad, r.StatusCode, body)
		}
	}
	// Without prompt the session short-cuts the login.
	if r, _ := get(t, c, base+"/start"); r.StatusCode != http.StatusFound || r.Header.Get("Location") != "/" || len(starts) != 0 {
		t.Fatalf("/auth/start with a session: %d %q, StartLogin calls %d", r.StatusCode, r.Header.Get("Location"), len(starts))
	}

	ret := "https://" + portalHost + "/launch/x"
	r, _ := get(t, c, base+"/start?prompt=login&return_to="+url.QueryEscape(ret))
	if r.StatusCode != http.StatusFound || !strings.HasPrefix(r.Header.Get("Location"), "https://idp.example.test/") {
		t.Fatalf("/auth/start?prompt=login with a session: %d %q, want the identity provider", r.StatusCode, r.Header.Get("Location"))
	}
	if len(starts) != 1 || starts[0].GetPrompt() != "login" || starts[0].GetReturnUrl() != ret {
		t.Fatalf("StartLogin requests %v, want one with prompt login", starts)
	}
	r, _ = get(t, c, base+"/callback?code=c1&state=s1")
	if len(previous) != 1 || previous[0] != aliceToken {
		t.Fatalf("previous_session_token %q, want the portal session cookie", previous)
	}
	if pc, ok := cookieOf(r, edge.CookiePortal); !ok || pc.Value != bobToken {
		t.Fatalf("session cookie after a forced login: %+v, want the new session", pc)
	}
	if r.Header.Get("Location") != ret {
		t.Fatalf("callback redirect %q, want %q", r.Header.Get("Location"), ret)
	}

	// The identity provider reused its session: error page, cookie kept.
	login(c, aliceToken)
	reauthFails = true
	if r, _ = get(t, c, base+"/start?prompt=login"); r.StatusCode != http.StatusFound {
		t.Fatalf("/auth/start?prompt=login: %d", r.StatusCode)
	}
	r, _ = get(t, c, base+"/callback?code=c2&state=s1")
	loc, err := url.Parse(r.Header.Get("Location"))
	if err != nil || loc.Path != "/error" || loc.Query().Get("code") != "reauthentication_failed" {
		t.Fatalf("callback after FAILED_PRECONDITION: Location %q, want /error?code=reauthentication_failed", r.Header.Get("Location"))
	}
	if pc, ok := cookieOf(r, edge.CookiePortal); ok {
		t.Fatalf("callback after FAILED_PRECONDITION changed the session cookie: %+v", pc)
	}
}

// TestPromptLoginThroughLoginPage_FR_IDN_04: with several providers and
// none chosen, /auth/start?prompt=login sends the browser to the portal
// login page with prompt=login, even with a portal session (IF-6).
func TestPromptLoginThroughLoginPage_FR_IDN_04(t *testing.T) {
	h := newHarness(t, withProviders(
		&edgev1.IdentityProvider{IdpId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a80", DisplayName: "Company login"},
		&edgev1.IdentityProvider{IdpId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a81", DisplayName: "Partner login"}))
	c := h.browser()
	login(c, aliceToken)
	ret := "https://" + portalHost + "/launch/x"
	r, _ := get(t, c, "https://"+portalHost+"/api/portal/v1/auth/start?prompt=login&return_to="+url.QueryEscape(ret))
	loc, err := url.Parse(r.Header.Get("Location"))
	if r.StatusCode != http.StatusFound || err != nil || loc.Path != "/" || loc.Query().Get("prompt") != "login" || loc.Query().Get("return_to") != ret {
		t.Fatalf("status %d, Location %q, want the login page with prompt=login and return_to", r.StatusCode, r.Header.Get("Location"))
	}
}

// TestSecondFactorDenial_FR_IDN_04: a DENY_REASON_SECOND_FACTOR_REQUIRED
// decision reaches the denied page and the Portal API as
// second_factor_required, and the built-in denied page explains it.
func TestSecondFactorDenial_FR_IDN_04(t *testing.T) {
	h := newHarness(t)
	h.api.Handle(edgev1.AccessService_Authorize_FullMethodName, fakes.Unary(
		func(context.Context, *edgev1.AuthorizeRequest) (*edgev1.AuthorizeResponse, error) {
			return &edgev1.AuthorizeResponse{Decision: &edgev1.Decision{Outcome: &edgev1.Decision_Denial{
				Denial: &edgev1.Denial{Reason: edgev1.DenyReason_DENY_REASON_SECOND_FACTOR_REQUIRED, DecisionId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7e"}}}}, nil
		}))
	c := h.client(false)
	login(c, aliceToken)
	resp, body := get(t, c, "https://"+crmHost+"/secret")
	if resp.StatusCode != http.StatusForbidden || resp.Request.URL.Path != "/.zeroray/denied" || resp.Request.URL.Query().Get("reason") != "second_factor_required" {
		t.Fatalf("status %d at %s, want the denied page with reason second_factor_required", resp.StatusCode, resp.Request.URL)
	}
	if !strings.Contains(string(body), "Your sign-in did not use a second factor.") {
		t.Fatalf("denied page: %s", body)
	}
	// The built-in page links to the same-origin forced login (IF-6
	// appHostLogin, ADR-0065), which returns to the denied path (ADR-0094
	// item 4).
	if !strings.Contains(string(body), `<a href="/.zeroray/login?prompt=login&amp;return_to=%2Fsecret">Sign in again</a>`) {
		t.Fatalf("denied page without the /.zeroray/login link: %s", body)
	}
}

// TestBuiltinDeniedSignInLink_FR_IDN_04: the built-in denied page offers
// the /.zeroray/login link, localized, for second_factor_required only.
func TestBuiltinDeniedSignInLink_FR_IDN_04(t *testing.T) {
	h := newHarness(t)
	c := h.browser()
	page := func(reason, lang string) string {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, "https://"+crmHost+"/.zeroray/denied?reason="+reason, nil)
		req.Header.Set("Accept-Language", lang)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if body := page("second_factor_required", "cs"); !strings.Contains(body, `<a href="/.zeroray/login?prompt=login">Přihlásit se znovu</a>`) {
		t.Fatalf("Czech denied page without the sign-in link: %s", body)
	}
	for _, reason := range []string{"policy_denied", "no_policy", "bogus"} {
		if body := page(reason, "en"); strings.Contains(body, "/.zeroray/login") {
			t.Errorf("reason %s: sign-in link on the denied page: %s", reason, body)
		}
	}
}
