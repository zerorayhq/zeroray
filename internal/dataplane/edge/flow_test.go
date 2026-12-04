package edge_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// echoBackend reports what reached the target and sets a target cookie
// with a Domain attribute for the base domain.
func echoBackend(name string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", wsEcho)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: name + "-session", Value: "v1", Domain: baseDomain, Path: "/"})
		w.Header().Add("Set-Cookie", edge.CookiePortal+"=forged; Path=/; Secure")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"app":     name,
			"path":    r.URL.RequestURI(),
			"host":    r.Host,
			"cookies": r.Header.Values("Cookie"),
			"xff":     r.Header.Get("X-Forwarded-For"),
			"user":    r.Header.Get("X-Zeroray-User"),
		})
	})
	return mux
}

// wsEcho accepts a WebSocket-style upgrade and echoes bytes.
func wsEcho(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "upgrade required", http.StatusUpgradeRequired)
		return
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	_ = brw.Flush()
	_, _ = io.Copy(conn, brw)
}

type echoed struct {
	App     string   `json:"app"`
	Path    string   `json:"path"`
	Host    string   `json:"host"`
	Cookies []string `json:"cookies"`
	XFF     string   `json:"xff"`
	User    string   `json:"user"`
}

// response is a response whose body get has already read and closed.
type response struct{ *http.Response }

func get(t *testing.T, c *http.Client, u string) (response, []byte) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return response{resp}, b
}

// TestAllowedUserReachesApplication covers FR-ACC-02 and FR-IDN-05: an
// allowed user with a portal session opens an application by its hostname,
// is handed off through the portal host without logging in again, and the
// request reaches the target through a tunnel stream carrying the grant.
func TestAllowedUserReachesApplication(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%v", h2), func(t *testing.T) {
			h := newHarness(t)
			h.tunnels.backends[crmID] = echoBackend("crm")
			c := h.client(h2)
			login(c, aliceToken)
			resp, body := get(t, c, "https://"+crmHost+"/reports?q=1")
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
			if h2 && resp.ProtoMajor != 2 {
				t.Fatalf("protocol %s, want HTTP/2 from the browser side", resp.Proto)
			}
			var e echoed
			if err := json.Unmarshal(body, &e); err != nil {
				t.Fatal(err)
			}
			if e.App != "crm" || e.Path != "/reports?q=1" || e.Host != crmHost || e.XFF != "127.0.0.1" {
				t.Fatalf("target saw %+v", e)
			}
			if h.tunnels.openCount() == 0 {
				t.Fatal("no tunnel stream opened")
			}
			open := h.tunnels.opens[0]
			if open.GetStreamType() != tunnelv1.StreamType_STREAM_TYPE_TCP || open.GetApplicationId() != crmID || open.GetAccessGrant() == "" || open.GetRequestId() == "" {
				t.Fatalf("StreamOpen %v", open)
			}
			if n := len(h.api.CallsTo(edgev1.AccessService_Authorize_FullMethodName)); n != 1 {
				t.Fatalf("%d Authorize calls, want 1", n)
			}
			// A second request reuses the cached grant.
			if resp, _ := get(t, c, "https://"+crmHost+"/again"); resp.StatusCode != http.StatusOK {
				t.Fatalf("second request status %d", resp.StatusCode)
			}
			if n := len(h.api.CallsTo(edgev1.AccessService_Authorize_FullMethodName)); n != 1 {
				t.Fatalf("%d Authorize calls after the second request, want 1 (grant cache)", n)
			}
		})
	}
}

// TestDeniedUserGetsDeniedPage covers FR-POL-01: a denied user gets the
// access-denied page and no byte reaches a tunnel.
func TestDeniedUserGetsDeniedPage(t *testing.T) {
	h := newHarness(t)
	h.tunnels.backends[crmID] = echoBackend("crm")
	c := h.client(false)
	login(c, bobToken)
	resp, body := get(t, c, "https://"+crmHost+"/secret")
	if resp.StatusCode != http.StatusForbidden || resp.Request.URL.Host != crmHost || resp.Request.URL.Path != "/.zeroray/denied" {
		t.Fatalf("status %d at %s: %s", resp.StatusCode, resp.Request.URL, body)
	}
	if !strings.Contains(string(body), "Access denied") || resp.Request.URL.Query().Get("reason") != "policy_denied" {
		t.Fatalf("denied page: %s", body)
	}
	if n := h.tunnels.openCount(); n != 0 {
		t.Fatalf("%d tunnel streams opened for a denied user", n)
	}
	// German page for a German browser (FR-UI-01).
	req, _ := http.NewRequest(http.MethodGet, "https://"+crmHost+"/.zeroray/denied?reason=policy_denied", nil)
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	r2, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if !strings.Contains(string(b2), "Zugriff verweigert") {
		t.Fatalf("German denied page: %s", b2)
	}
}

// TestNoSessionStartsLogin covers FR-IDN-05, FR-IDN-02, section 5.2 and
// IF-6 /auth/start (#146, #147): without a session and with several
// providers, an application request is redirected through the portal to
// the portal login page, which lists the providers, with the application
// URL as return_to and the handoff binding; auth/start without a provider
// never reaches StartLogin. Choosing a provider there starts the identity
// provider login with the application URL as return URL. A login_hint
// that routes to a provider starts its login; one that does not is passed
// on to the login page.
func TestNoSessionStartsLogin(t *testing.T) {
	h := newHarness(t, withProviders(
		&edgev1.IdentityProvider{IdpId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a80", DisplayName: "Company login"},
		&edgev1.IdentityProvider{IdpId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a81", DisplayName: "Partner login", EmailDomains: []string{"partner.example"}}))
	c := h.client(false)
	c.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host != crmHost && (r.URL.Host != portalHost || r.URL.Path == "/") {
			return http.ErrUseLastResponse
		}
		return nil
	}
	resp, _ := get(t, c, "https://"+crmHost+"/x")
	loc, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil || loc.Path != "/" {
		t.Fatalf("status %d, Location %q, want the portal login page", resp.StatusCode, resp.Header.Get("Location"))
	}
	ret, bind := loc.Query().Get("return_to"), loc.Query().Get("binding")
	if ret != "https://"+crmHost+"/x" || bind == "" {
		t.Fatalf("login page return_to %q binding %q, want the application URL and its handoff binding", ret, bind)
	}
	if calls := h.api.CallsTo(edgev1.AuthService_StartLogin_FullMethodName); len(calls) != 0 {
		t.Fatalf("StartLogin called without a provider: %v", calls)
	}

	// The login page starts the login with the chosen provider.
	const idp = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a80"
	start := "https://" + portalHost + "/api/portal/v1/auth/start?return_to=" + url.QueryEscape(ret) + "&binding=" + url.QueryEscape(bind)
	resp, _ = get(t, c, start+"&idp="+idp)
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "https://") {
		t.Fatalf("status %d, Location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	calls := h.api.CallsTo(edgev1.AuthService_StartLogin_FullMethodName)
	if len(calls) != 1 {
		t.Fatalf("StartLogin calls %v", calls)
	}
	if req := calls[0].Requests[0].(*edgev1.StartLoginRequest); req.GetReturnUrl() != ret || req.GetIdpId() != idp {
		t.Fatalf("StartLogin request %v", req)
	}
	var binding bool
	for _, sc := range resp.Cookies() {
		binding = binding || sc.Name == edge.CookieLogin
	}
	if !binding {
		t.Fatal("no browser binding cookie set by /auth/start")
	}
	if h.tunnels.openCount() != 0 {
		t.Fatal("tunnel stream opened without a session")
	}

	// An unrouted login_hint goes on to the login page.
	resp, _ = get(t, c, start+"&login_hint="+url.QueryEscape("alice@unknown.example"))
	loc, err = url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil || loc.Path != "/" || loc.Query().Get("login_hint") != "alice@unknown.example" ||
		loc.Query().Get("binding") != bind || loc.Query().Get("return_to") != ret {
		t.Fatalf("unrouted login_hint: status %d, Location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// A routed login_hint starts the login with its provider.
	resp, _ = get(t, c, start+"&login_hint="+url.QueryEscape("bob@partner.example"))
	calls = h.api.CallsTo(edgev1.AuthService_StartLogin_FullMethodName)
	if resp.StatusCode != http.StatusFound || len(calls) != 2 ||
		calls[1].Requests[0].(*edgev1.StartLoginRequest).GetIdpId() != "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a81" {
		t.Fatalf("routed login_hint: status %d, StartLogin calls %d", resp.StatusCode, len(calls))
	}
}

// TestNoSessionSingleProvider covers FR-IDN-05 and IF-6 /auth/start
// (#146): with exactly one enabled provider, a direct visit to an
// application hostname goes straight to that provider's login.
func TestNoSessionSingleProvider(t *testing.T) {
	const idp = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a80"
	h := newHarness(t, withProviders(&edgev1.IdentityProvider{IdpId: idp, DisplayName: "Company login"}))
	c := h.client(false)
	c.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host != crmHost && r.URL.Host != portalHost {
			return http.ErrUseLastResponse
		}
		return nil
	}
	resp, _ := get(t, c, "https://"+crmHost+"/x")
	if resp.StatusCode != http.StatusFound || resp.Request.URL.Path != "/api/portal/v1/auth/start" {
		t.Fatalf("status %d at %s, want the redirect to the provider", resp.StatusCode, resp.Request.URL)
	}
	calls := h.api.CallsTo(edgev1.AuthService_StartLogin_FullMethodName)
	if len(calls) != 1 {
		t.Fatalf("StartLogin calls %v", calls)
	}
	if req := calls[0].Requests[0].(*edgev1.StartLoginRequest); req.GetIdpId() != idp || req.GetReturnUrl() != "https://"+crmHost+"/x" {
		t.Fatalf("StartLogin request %v", req)
	}
}

func withProviders(idps ...*edgev1.IdentityProvider) harnessOption {
	return func(h *harness, _ *edge.Options) {
		h.snapHook = func(s *edgev1.ConfigSnapshot) { s.IdentityProviders = idps }
	}
}

// TestOpenRedirectRefused covers section 8.3: return_to outside the portal
// and application hostnames is refused.
func TestOpenRedirectRefused(t *testing.T) {
	h := newHarness(t)
	c := h.client(false)
	login(c, aliceToken)
	resp, body := get(t, c, "https://"+portalHost+"/api/portal/v1/auth/start?return_to="+url.QueryEscape("https://evil.example.com/"))
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "return_to_not_allowed") {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
}

// TestCookieIsolation covers FR-IDN-05 and section 8.3 with two
// applications: ZeroRay cookies never reach a target, and a target
// cookie set for the base domain stays host-only on its application.
func TestCookieIsolation(t *testing.T) {
	h := newHarness(t)
	h.tunnels.backends[crmID] = echoBackend("crm")
	h.tunnels.backends[wikiID] = echoBackend("wiki")
	c := h.client(false)
	login(c, aliceToken)
	for _, host := range []string{crmHost, wikiHost, crmHost, wikiHost} {
		resp, body := get(t, c, "https://"+host+"/")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d: %s", host, resp.StatusCode, body)
		}
		var e echoed
		_ = json.Unmarshal(body, &e)
		all := strings.Join(e.Cookies, ";")
		if strings.Contains(all, "zeroray") {
			t.Fatalf("%s: ZeroRay cookie reached the target: %q", host, all)
		}
		other := map[string]string{crmHost: "wiki-session", wikiHost: "crm-session"}[host]
		if strings.Contains(all, other) {
			t.Fatalf("%s: cookie of the other application leaked: %q", host, all)
		}
	}
	// The target's own cookie works on its host, and the forged portal
	// cookie from the target was dropped.
	u, _ := url.Parse("https://" + crmHost + "/")
	var own bool
	for _, ck := range c.Jar.Cookies(u) {
		own = own || ck.Name == "crm-session"
	}
	if !own {
		t.Fatal("target cookie not kept on its own host")
	}
	pu, _ := url.Parse("https://" + portalHost + "/")
	for _, ck := range c.Jar.Cookies(pu) {
		if ck.Name == edge.CookiePortal && ck.Value != aliceToken {
			t.Fatal("target overwrote the portal cookie")
		}
	}
}

// appCookie runs the handoff once and returns the Cookie header for the
// application host.
func appCookie(t *testing.T, h *harness, host string) string {
	t.Helper()
	c := h.client(false)
	login(c, aliceToken)
	if resp, body := get(t, c, "https://"+host+"/"); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	u, _ := url.Parse("https://" + host + "/")
	var parts []string
	for _, ck := range c.Jar.Cookies(u) {
		parts = append(parts, ck.Name+"="+ck.Value)
	}
	return strings.Join(parts, "; ")
}

// openWebSocket upgrades /ws on host and returns the connection.
func openWebSocket(t *testing.T, h *harness, host, cookie string) (io.ReadWriter, *bufio.Reader) {
	t.Helper()
	conn, br := h.rawTLS(host)
	_, _ = fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nUser-Agent: Go-http-client/1.1\r\nCookie: %s\r\n\r\n", host, cookie)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A 101 response has no body; the upgraded stream continues in br.
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade status %d", resp.StatusCode)
	}
	return conn, br
}

// TestWebSocket covers FR-ACC-02: WebSocket upgrades pass through the proxy
// in both directions.
func TestWebSocket(t *testing.T) {
	h := newHarness(t)
	h.tunnels.backends[crmID] = echoBackend("crm")
	conn, br := openWebSocket(t, h, crmHost, appCookie(t, h, crmHost))
	for _, msg := range []string{"hello", "world"} {
		if _, err := io.WriteString(conn, msg); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(br, buf); err != nil || string(buf) != msg {
			t.Fatalf("echo %q, %v", buf, err)
		}
	}
}

// TestRevocationClosesStreams covers FR-IDN-06 and section 7.5: a
// revocation of the session received on WatchRevocations closes its open
// streams within 2 seconds, and the next request is authorized again.
func TestRevocationClosesStreams(t *testing.T) {
	cases := map[string]*edgev1.Revocation{
		"session": {Target: &edgev1.Revocation_SessionTokenSha256{SessionTokenSha256: sessionHash(aliceToken)}, SessionId: aliceSessID, Reason: edgev1.RevocationReason_REVOCATION_REASON_LOGOUT},
		"user":    {Target: &edgev1.Revocation_UserId{UserId: aliceUserID}, Reason: edgev1.RevocationReason_REVOCATION_REASON_USER_CHANGED},
		"app":     {Target: &edgev1.Revocation_ApplicationId{ApplicationId: crmID}, Reason: edgev1.RevocationReason_REVOCATION_REASON_POLICY_CHANGED},
	}
	for name, rev := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.tunnels.backends[crmID] = echoBackend("crm")
			cookie := appCookie(t, h, crmHost)
			conn, br := openWebSocket(t, h, crmHost, cookie)
			now := time.Now()
			rev.Sequence = 7
			rev.RevokedAt = timestamppbNow(now.Add(2 * time.Second))
			rev.KeepUntil = timestamppbNow(now.Add(330 * time.Second))
			h.revs <- &edgev1.WatchRevocationsResponse{Revocations: []*edgev1.Revocation{rev}}
			done := make(chan error, 1)
			go func() {
				_, err := br.ReadByte()
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("read data after revocation")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("stream still open 2 seconds after the revocation")
			}
			_ = conn
			before := len(h.api.CallsTo(edgev1.AccessService_Authorize_FullMethodName))
			c := h.client(false)
			u, _ := url.Parse("https://" + crmHost + "/")
			for _, kv := range strings.Split(cookie, "; ") {
				n, v, _ := strings.Cut(kv, "=")
				c.Jar.SetCookies(u, []*http.Cookie{{Name: n, Value: v, Path: "/", Secure: true}})
			}
			login(c, aliceToken)
			_, _ = get(t, c, "https://"+crmHost+"/after")
			if after := len(h.api.CallsTo(edgev1.AccessService_Authorize_FullMethodName)); after <= before {
				t.Fatal("no new Authorize after the revocation")
			}
		})
	}
}

// TestLogoutClosesStreams covers FR-IDN-06: logout through the Portal API
// ends the session and closes the replica's streams at once.
func TestLogoutClosesStreams(t *testing.T) {
	h := newHarness(t)
	h.tunnels.backends[crmID] = echoBackend("crm")
	_, br := openWebSocket(t, h, crmHost, appCookie(t, h, crmHost))
	c := h.client(false)
	login(c, aliceToken)
	req, _ := http.NewRequest(http.MethodPost, "https://"+portalHost+"/api/portal/v1/logout", nil)
	req.Header.Set(edge.HeaderCSRF, edge.CSRFToken(aliceToken))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout status %d", resp.StatusCode)
	}
	done := make(chan error, 1)
	go func() { _, err := br.ReadByte(); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stream delivered data after logout")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream open after logout")
	}
}

// TestCSRFRequired covers section 8.3: state-changing Portal API calls
// need the session-bound CSRF token.
func TestCSRFRequired(t *testing.T) {
	h := newHarness(t)
	c := h.client(false)
	login(c, aliceToken)
	for _, tok := range []string{"", "wrong", edge.CSRFToken(bobToken)} {
		req, _ := http.NewRequest(http.MethodPost, "https://"+portalHost+"/api/portal/v1/applications/"+crmID+":launch", nil)
		if tok != "" {
			req.Header.Set(edge.HeaderCSRF, tok)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "csrf_token_invalid") {
			t.Fatalf("token %q: status %d %s", tok, resp.StatusCode, b)
		}
	}
}

// TestStreamRejectShowsErrorPage covers flow A step 8: a ray reject
// ends in the error page, not in a target response.
func TestStreamRejectShowsErrorPage(t *testing.T) {
	h := newHarness(t)
	h.tunnels.reject = &tunnelv1.StreamReject{Code: tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_TARGET_UNREACHABLE}
	c := h.client(false)
	login(c, aliceToken)
	resp, body := get(t, c, "https://"+crmHost+"/")
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "cannot be reached") {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
}

// TestPortalMounting covers FR-ACC-04 and the WS8 mounting of ADR-0011: the
// portal build serves every portal host path outside the Portal API, and the
// denied, error and asset paths under /.zeroray/ on application hosts;
// the data plane keeps the API, the handoff, the logout and the way back
// to the launcher.
func TestPortalMounting(t *testing.T) {
	var mu sync.Mutex
	var served []string
	portal := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		served = append(served, r.Host+r.URL.Path)
		mu.Unlock()
		_, _ = io.WriteString(w, "portal build")
	})
	h := newHarness(t, withOptions(func(o *edge.Options) { o.Portal = portal }))
	c := h.client(false)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, u := range []string{
		"https://" + portalHost + "/",
		"https://" + portalHost + "/launcher",
		"https://" + portalHost + "/api/portal/v1/me",
		"https://" + crmHost + "/.zeroray/denied?reason=policy_denied",
		"https://" + crmHost + "/.zeroray/error?code=ticket_invalid",
		"https://" + crmHost + "/.zeroray/assets/index.js",
		"https://" + crmHost + "/.zeroray/auth?ticket=x",
		"https://" + crmHost + "/.zeroray/logout",
		"https://" + crmHost + "/.zeroray/portal",
	} {
		_, _ = get(t, c, u)
	}
	want := []string{
		portalHost + "/", portalHost + "/launcher",
		crmHost + "/.zeroray/denied", crmHost + "/.zeroray/error", crmHost + "/.zeroray/assets/index.js",
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(served, " ") != strings.Join(want, " ") {
		t.Fatalf("portal build served %v, want %v", served, want)
	}
}

// TestStaticCertificateHandoff covers FR-CRT-01 (M part) and FR-IDN-05: with
// the portal served by a static certificate (Kubernetes secret source) and
// no server certificates in the snapshot, the handoff still works.
func TestStaticCertificateHandoff(t *testing.T) {
	h := newHarness(t, withStaticCertificate())
	h.tunnels.backends[crmID] = echoBackend("crm")
	c := h.client(false)
	login(c, aliceToken)
	if resp, body := get(t, c, "https://"+crmHost+"/"); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
}

// TestSlowAuthorizeDoesNotDelayRevocation covers FR-POL-01 and section 4.3
// step 9: while one authorization waits on a slow control plane, a
// revocation of the same session still closes its other streams within
// 2 seconds.
func TestSlowAuthorizeDoesNotDelayRevocation(t *testing.T) {
	h := newHarness(t, withSlowAuthorize(wikiID))
	h.tunnels.backends[crmID] = echoBackend("crm")
	_, br := openWebSocket(t, h, crmHost, appCookie(t, h, crmHost))

	before := len(h.api.CallsTo(edgev1.AccessService_Authorize_FullMethodName))
	slow := h.client(false)
	slow.Timeout = 30 * time.Second
	login(slow, aliceToken)
	go func() {
		if resp, err := slow.Get("https://" + wikiHost + "/"); err == nil {
			_ = resp.Body.Close()
		}
	}()
	waitFor(t, 5*time.Second, func() bool {
		return len(h.api.CallsTo(edgev1.AccessService_Authorize_FullMethodName)) > before
	})

	now := time.Now()
	// The first revocation matches nothing but visits every entry,
	// including the one whose authorization is in flight.
	h.revs <- &edgev1.WatchRevocationsResponse{Revocations: []*edgev1.Revocation{{
		Sequence: 1, Target: &edgev1.Revocation_GrantJti{GrantJti: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6aff"},
		Reason: edgev1.RevocationReason_REVOCATION_REASON_SESSION_TERMINATED, RevokedAt: timestamppbNow(now), KeepUntil: timestamppbNow(now.Add(330 * time.Second)),
	}, {
		Sequence: 2, Target: &edgev1.Revocation_SessionTokenSha256{SessionTokenSha256: sessionHash(aliceToken)}, SessionId: aliceSessID,
		Reason: edgev1.RevocationReason_REVOCATION_REASON_LOGOUT, RevokedAt: timestamppbNow(now), KeepUntil: timestamppbNow(now.Add(330 * time.Second)),
	}}}
	done := make(chan error, 1)
	go func() { _, err := br.ReadByte(); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read data after revocation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream still open 2 seconds after the revocation while another authorization is slow")
	}
}
