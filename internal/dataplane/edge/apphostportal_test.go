package edge_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// checkAppHostPortal checks a response of GET /.zeroray/portal: a 302 to
// the portal launcher, the security headers of the reserved paths and no
// Set-Cookie header at all.
func checkAppHostPortal(t *testing.T, label string, r response) {
	t.Helper()
	if r.StatusCode != http.StatusFound || r.Header.Get("Location") != "https://"+portalHost+"/" {
		t.Fatalf("%s: %d %q, want 302 to https://%s/", label, r.StatusCode, r.Header.Get("Location"), portalHost)
	}
	if sc := r.Header.Values("Set-Cookie"); len(sc) != 0 {
		t.Fatalf("%s: Set-Cookie %q, want none", label, sc)
	}
	for k, v := range map[string]string{
		"Cache-Control":          "no-store",
		"Referrer-Policy":        "no-referrer",
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
	} {
		if got := r.Header.Get(k); got != v {
			t.Fatalf("%s: %s %q, want %q", label, k, got, v)
		}
	}
	if r.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("%s: no Content-Security-Policy", label)
	}
}

// TestAppHostPortalWithoutSession_FR_ACC_01 covers IF-6 appHostPortal
// (FR-ACC-01, FR-IDN-06): without any cookie /.zeroray/portal redirects to
// the portal launcher, sets no cookie (not even the handoff cookie) and
// never reaches the target.
func TestAppHostPortalWithoutSession_FR_ACC_01(t *testing.T) {
	h := newHarness(t)
	c := h.browser()
	r, _ := get(t, c, "https://"+crmHost+"/.zeroray/portal")
	checkAppHostPortal(t, "/.zeroray/portal", r)
	if h.tunnels.openCount() != 0 {
		t.Fatal("/.zeroray/portal reached the target")
	}
}

// TestAppHostPortalKeepsSessions_FR_IDN_06 covers IF-6 appHostPortal
// (FR-IDN-06, FR-ACC-01): with a portal session and an application
// cookie, /.zeroray/portal leaves both alone, unlike /.zeroray/logout;
// the application stays reachable afterwards without a new handoff.
func TestAppHostPortalKeepsSessions_FR_IDN_06(t *testing.T) {
	h := newHarness(t)
	h.tunnels.backends[crmID] = echoBackend("crm")
	c := h.browser()
	login(c, aliceToken)
	tu, _ := ticketURL(t, c, "https://"+crmHost+"/")
	if r, _ := get(t, c, tu); r.StatusCode != http.StatusFound {
		t.Fatalf("redemption: %d", r.StatusCode)
	}
	u, _ := url.Parse("https://" + crmHost + "/")
	appCookie := func() string {
		for _, ck := range c.Jar.Cookies(u) {
			if ck.Name == edge.CookieApp {
				return ck.Value
			}
		}
		return ""
	}
	before := appCookie()
	if before == "" {
		t.Fatal("no application cookie after redemption")
	}
	opened := h.tunnels.openCount()
	r, _ := get(t, c, "https://"+crmHost+"/.zeroray/portal")
	checkAppHostPortal(t, "/.zeroray/portal", r)
	if appCookie() != before {
		t.Fatal("/.zeroray/portal changed the application cookie")
	}
	if h.tunnels.openCount() != opened {
		t.Fatal("/.zeroray/portal reached the target")
	}
	if r, body := get(t, c, "https://"+crmHost+"/"); r.StatusCode != http.StatusOK {
		t.Fatalf("application after /.zeroray/portal: %d %s", r.StatusCode, body)
	}
	if r, _ := get(t, c, "https://"+portalHost+"/api/portal/v1/me"); r.StatusCode != http.StatusOK {
		t.Fatalf("portal session after /.zeroray/portal: %d", r.StatusCode)
	}
}

// TestAppHostPortalIgnoresQuery_FR_ACC_01 covers IF-6 appHostPortal and
// section 8.3 (open redirect prevention): the path takes no parameters, so
// any query, including return URLs, still redirects to the launcher only.
// HEAD behaves like GET; other methods are not served.
func TestAppHostPortalIgnoresQuery_FR_ACC_01(t *testing.T) {
	h := newHarness(t)
	c := h.browser()
	for _, q := range []string{
		"?return_to=" + url.QueryEscape("https://evil.example/"),
		"?return_to=" + url.QueryEscape("//evil.example"),
		"?next=https://evil.example/&url=https://evil.example/",
		"?",
	} {
		r, _ := get(t, c, "https://"+crmHost+"/.zeroray/portal"+q)
		checkAppHostPortal(t, "/.zeroray/portal"+q, r)
	}
	req, _ := http.NewRequest(http.MethodHead, "https://"+crmHost+"/.zeroray/portal", nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "https://"+portalHost+"/" {
		t.Fatalf("HEAD /.zeroray/portal: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	req, _ = http.NewRequest(http.MethodPost, "https://"+crmHost+"/.zeroray/portal", nil)
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("POST /.zeroray/portal: %d, want 404", resp.StatusCode)
	}
}
