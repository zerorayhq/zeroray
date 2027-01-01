package edge_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
)

// denyWith makes every authorization of the harness answer a denial with
// reason while deny is set, and allow as usual otherwise.
func denyWith(h *harness, reason edgev1.DenyReason, deny *atomic.Bool) {
	allow := h.grant
	h.api.Handle(edgev1.AccessService_Authorize_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.AuthorizeRequest) (*edgev1.AuthorizeResponse, error) {
			if deny == nil || deny.Load() {
				return &edgev1.AuthorizeResponse{Decision: &edgev1.Decision{Outcome: &edgev1.Decision_Denial{
					Denial: &edgev1.Denial{Reason: reason, DecisionId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7f"}}}}, nil
			}
			return &edgev1.AuthorizeResponse{Decision: &edgev1.Decision{Outcome: &edgev1.Decision_Grant{
				Grant: allow(r.GetSessionToken(), r.GetApplicationId(), r.GetContext())}}}, nil
		}))
}

// TestPendingDenialKeepsRequestedPath_FR_POL_05: a pending webhook decision
// (section 7.4) sends the browser from the portal handoff to the waiting
// page with return_to set to the requested path and query, and the
// built-in waiting page retries exactly that path (IF-6 appHostDenied,
// ADR-0094 item 4).
func TestPendingDenialKeepsRequestedPath_FR_POL_05(t *testing.T) {
	h := newHarness(t)
	denyWith(h, edgev1.DenyReason_DENY_REASON_PENDING, nil)
	c := h.client(false)
	login(c, aliceToken)
	resp, body := get(t, c, "https://"+crmHost+"/reports/2026?view=month&n=1")
	u := resp.Request.URL
	if resp.StatusCode != http.StatusForbidden || u.Host != crmHost || u.Path != "/.zeroray/denied" || u.Query().Get("reason") != "pending" {
		t.Fatalf("status %d at %s, want the waiting page on %s", resp.StatusCode, u, crmHost)
	}
	if got := u.Query().Get("return_to"); got != "/reports/2026?view=month&n=1" {
		t.Fatalf("return_to = %q, want the requested path and query", got)
	}
	if !strings.Contains(string(body), `<meta http-equiv="refresh" content="2;url=/reports/2026?view=month&amp;n=1">`) {
		t.Fatalf("waiting page does not retry the requested path: %s", body)
	}
	if resp.Header.Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" {
		t.Fatalf("CSP changed: %q", resp.Header.Get("Content-Security-Policy"))
	}
}

// TestDeniedRedirectFromApplicationHost_FR_POL_05: with an application
// session, a denial on the application host itself redirects to the
// denied page with return_to; a root request carries none.
func TestDeniedRedirectFromApplicationHost_FR_POL_05(t *testing.T) {
	h := newHarness(t)
	var deny atomic.Bool
	denyWith(h, edgev1.DenyReason_DENY_REASON_PENDING, &deny)
	h.tunnels.backends[crmID] = echoBackend("crm")
	c := h.client(false)
	login(c, aliceToken)
	if resp, _ := get(t, c, "https://"+crmHost+"/"); resp.StatusCode != http.StatusOK || resp.Request.URL.Host != crmHost {
		t.Fatalf("allowed walk ended with %d at %s", resp.StatusCode, resp.Request.URL)
	}
	deny.Store(true)
	b := h.browser()
	b.Jar = c.Jar
	// A new user agent is a new request context, so the PEP asks the
	// control plane again instead of using the cached grant.
	for i, tc := range []struct{ path, want string }{
		{"/tickets/42?tab=notes", "/tickets/42?tab=notes"},
		{"/", ""},
	} {
		req, _ := http.NewRequest(http.MethodGet, "https://"+crmHost+tc.path, nil)
		req.Header.Set("User-Agent", "agent-"+string(rune('a'+i)))
		resp, err := b.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		loc, err := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != http.StatusFound || err != nil || loc.Host != "" || loc.Path != "/.zeroray/denied" || loc.Query().Get("reason") != "pending" {
			t.Fatalf("%s: %d %q, want a same-host redirect to the waiting page", tc.path, resp.StatusCode, resp.Header.Get("Location"))
		}
		if got, has := loc.Query().Get("return_to"), loc.Query().Has("return_to"); got != tc.want || has != (tc.want != "") {
			t.Fatalf("%s: return_to = %q (present %v), want %q", tc.path, got, has, tc.want)
		}
	}
}

// TestDeniedReturnToOmitted_FR_POL_05: return_to is left out when the
// Location would exceed 2048 bytes (IF-6 appHostDenied).
func TestDeniedReturnToOmitted_FR_POL_05(t *testing.T) {
	h := newHarness(t)
	denyWith(h, edgev1.DenyReason_DENY_REASON_PENDING, nil)
	c := h.client(false)
	var hops []string
	c.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		hops = append(hops, r.URL.String())
		return nil
	}
	login(c, aliceToken)
	long := "/search?q=" + strings.Repeat("a", 2000)
	resp, _ := get(t, c, "https://"+crmHost+long)
	u := resp.Request.URL
	if u.Path != "/.zeroray/denied" || u.Query().Has("return_to") {
		t.Fatalf("overlong path: ended at %s (hops %v), want the waiting page without return_to", u, hops)
	}
}

// TestBuiltinDeniedReturnTo_FR_POL_05_FR_IDN_04: the built-in denied page
// validates return_to like /.zeroray/login (FR-IDN-05, section 8.3): a
// value that could leave the host, a reserved /.zeroray/ path or an
// overlong value becomes "/"; a valid one is embedded only escaped into
// the waiting page's retry and the second-factor login link.
func TestBuiltinDeniedReturnTo_FR_POL_05_FR_IDN_04(t *testing.T) {
	h := newHarness(t)
	c := h.browser()
	page := func(reason, rt string) string {
		t.Helper()
		_, b := get(t, c, "https://"+crmHost+"/.zeroray/denied?reason="+reason+"&return_to="+url.QueryEscape(rt))
		return string(b)
	}
	refused := []string{
		"//evil.example/x",
		"/\\evil.example",
		"\\\\evil.example",
		"https://evil.example/",
		"javascript:alert(1)",
		"JaVaScRiPt:alert(1)",
		"data:text/html,x",
		"/\t/evil.example",
		"/\n/evil.example",
		"/\r/evil.example",
		"/x\x00y",
		"/x\x7f",
		"evil.example",
		"%2F%2Fevil.example",
		"/.zeroray/logout",
		"/.zeroray/denied?reason=pending",
		"/%2Ezeroray/logout",
		"/%2ezeroray/auth?ticket=x",
		"/a/../.zeroray/logout",
		"/./.zeroray/login",
		"/" + strings.Repeat("a", 2048),
		"",
	}
	for _, rt := range refused {
		if body := page("pending", rt); !strings.Contains(body, `content="2;url=/">`) {
			t.Errorf("return_to %q: waiting page does not fall back to /: %s", rt, body)
		}
		if body := page("second_factor_required", rt); !strings.Contains(body, `<a href="/.zeroray/login?prompt=login">`) {
			t.Errorf("return_to %q: sign-in link does not fall back to /: %s", rt, body)
		}
	}
	// Kept: same-host paths, including encoded forms that stay on the host.
	for rt, want := range map[string]string{
		"/reports/2026?view=month": `content="2;url=/reports/2026?view=month">`,
		"/%2F%2Fevil.example":      `content="2;url=/%2F%2Fevil.example">`,
		"/.zeroray-ish/page":       `content="2;url=/.zeroray-ish/page">`,
	} {
		if body := page("pending", rt); !strings.Contains(body, want) {
			t.Errorf("return_to %q: waiting page without %s: %s", rt, want, body)
		}
	}
	// Escaping for the attribute: quotes and angle brackets never break out.
	body := page("pending", `/x?a="><script>alert(1)</script>&b='`)
	if strings.Contains(body, "<script>") || !strings.Contains(body, `content="2;url=/x?a=&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;&amp;b=&#39;">`) {
		t.Fatalf("return_to not escaped in the waiting page: %s", body)
	}
	body = page("second_factor_required", `/x?a="><script>alert(1)</script>`)
	if strings.Contains(body, "<script>") || !strings.Contains(body, `<a href="/.zeroray/login?prompt=login&amp;return_to=%2Fx%3Fa%3D%22%3E%3Cscript%3Ealert%281%29%3C%2Fscript%3E">`) {
		t.Fatalf("return_to not escaped in the sign-in link: %s", body)
	}
	// Happy path of the second-factor link: it passes return_to on.
	body = page("second_factor_required", "/reports/2026?view=month&n=1")
	if !strings.Contains(body, `<a href="/.zeroray/login?prompt=login&amp;return_to=%2Freports%2F2026%3Fview%3Dmonth%26n%3D1">`) {
		t.Fatalf("sign-in link does not carry return_to: %s", body)
	}
	// Other reasons ignore it.
	if body := page("policy_denied", "/reports/2026"); strings.Contains(body, "/reports/2026") {
		t.Fatalf("policy_denied page embeds return_to: %s", body)
	}
}
