package identity

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const testAdminURL = "https://admin.example.org"

// rawCall sends one Admin API request without following redirects and
// returns the status, the decoded JSON body (if any) and the headers.
func rawCall(t *testing.T, base, method, path string, body any, cookies map[string]string, headers ...string) (int, map[string]any, http.Header) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, base+"/api/admin/v1"+path, rd)
	if body != nil {
		ct := "application/json"
		if method == http.MethodPatch {
			ct = "application/merge-patch+json"
		}
		req.Header.Set("Content-Type", ct)
	}
	for k, v := range cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return resp.StatusCode, m, resp.Header
}

// cookieFrom returns the value of a Set-Cookie header for name ("" when
// absent or cleared) and checks the host-only attributes (section 8.3).
func cookieFrom(t *testing.T, hdr http.Header, name string) string {
	t.Helper()
	for _, c := range (&http.Response{Header: hdr}).Cookies() {
		if c.Name != name {
			continue
		}
		if !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" {
			t.Errorf("cookie %s is not host-only, Secure and HttpOnly: %+v", name, c)
		}
		if c.MaxAge < 0 {
			return ""
		}
		return c.Value
	}
	return ""
}

// seedAdminClient gives a seeded provider an admin client (the fake IdP
// knows one client, so the admin client reuses its credentials).
func (h *harness) seedAdminClient(id string, f *fakeIdP) {
	h.t.Helper()
	ctx := context.Background()
	sealed, err := h.s.sealSecret(ctx, "identity_providers", id, "admin_client_secret", f.clientSecret)
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.db.Exec(ctx, `UPDATE identity_providers SET admin_client_id = $2, admin_client_secret_sealed = $3 WHERE id = $1`,
		id, f.clientID, sealed); err != nil {
		h.t.Fatal(err)
	}
}

// adminLogin runs the admin OIDC flow through the HTTP API and returns the
// callback response.
func adminLogin(t *testing.T, base string, f *fakeIdP, idpID, username, returnTo string, headers ...string) (int, map[string]any, http.Header) {
	t.Helper()
	q := url.Values{"idp": {idpID}}
	if returnTo != "" {
		q.Set("return_to", returnTo)
	}
	code, body, hdr := rawCall(t, base, "GET", "/auth/start?"+q.Encode(), nil, nil)
	if code != http.StatusFound {
		t.Fatalf("start admin login = %d %v", code, body)
	}
	binding := cookieFrom(t, hdr, adminLoginCookie)
	if binding == "" {
		t.Fatal("start admin login set no login cookie")
	}
	authURL := hdr.Get("Location")
	u, _ := url.Parse(authURL)
	if got := u.Query().Get("redirect_uri"); got != testAdminURL+adminCallbackPath {
		t.Fatalf("admin redirect_uri = %q", got)
	}
	c, state := f.authorize(authURL, username)
	cb := url.Values{"code": {c}, "state": {state}}
	return rawCall(t, base, "GET", "/auth/callback?"+cb.Encode(), nil, map[string]string{adminLoginCookie: binding}, headers...)
}

// TestAdminRoleMappings covers FR-ADM-02 and IF-1 for admin role
// mappings: create, read, list, update and delete with ETags, the
// duplicate conflict and the rule that the last way to log in as System
// Administrator cannot be removed while break-glass is disabled.
func TestAdminRoleMappings(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass })
	f := newFakeIdP(t, "zeroray-admin", "test-client-secret-rm", h.clock.Now)
	h.seedIdP(idpA, f, providerKeycloak)
	srv := adminServer(t, h)
	c := &apiClient{t: t, srv: srv, token: testBreakGlass}

	code, sys, hdr := c.do("POST", "/admin-role-mappings", map[string]any{"idp_id": idpA, "group_id": "/zeroray-admins", "role": RoleSystemAdministrator})
	if code != 201 || sys["etag"] != hdr.Get("ETag") || hdr.Get("Location") != "/api/admin/v1/admin-role-mappings/"+sys["id"].(string) {
		t.Fatalf("create = %d %v %v", code, sys, hdr)
	}
	if code, _, _ := c.do("POST", "/admin-role-mappings", map[string]any{"idp_id": idpA, "group_id": "/zeroray-admins", "role": RoleSystemAdministrator}); code != 409 {
		t.Errorf("duplicate mapping = %d, want 409", code)
	}
	if code, body, _ := c.do("POST", "/admin-role-mappings", map[string]any{"idp_id": idpB, "group_id": "x", "role": RoleAuditor}); code != 422 {
		t.Errorf("mapping for unknown provider = %d %v, want 422", code, body)
	}
	code, aud, _ := c.do("POST", "/admin-role-mappings", map[string]any{"idp_id": idpA, "group_id": "auditors", "group_display_name": "Auditors", "role": RoleAuditor})
	if code != 201 {
		t.Fatalf("create auditor mapping = %d %v", code, aud)
	}
	code, list, _ := c.do("GET", "/admin-role-mappings?role=Auditor", nil)
	if code != 200 || len(list["items"].([]any)) != 1 {
		t.Errorf("list by role = %d %v", code, list)
	}
	code, list, _ = c.do("GET", "/admin-role-mappings?limit=1", nil)
	if code != 200 || len(list["items"].([]any)) != 1 || list["next_cursor"] == nil {
		t.Errorf("first page = %d %v", code, list)
	}

	sysID := sys["id"].(string)
	if code, _, _ := c.do("PATCH", "/admin-role-mappings/"+sysID, map[string]any{"role": RoleAuditor}); code != 428 && code != 400 {
		t.Errorf("update without If-Match = %d", code)
	}
	if code, _, _ := c.do("PATCH", "/admin-role-mappings/"+sysID, map[string]any{"role": RoleAuditor}, "If-Match", `"99"`); code != 412 {
		t.Errorf("update with stale If-Match = %d", code)
	}
	// The only System Administrator mapping cannot go while break-glass is
	// disabled.
	if code, body, _ := c.do("PATCH", "/admin-role-mappings/"+sysID, map[string]any{"role": RoleAuditor}, "If-Match", sys["etag"].(string)); code != 409 {
		t.Errorf("demote last System Administrator mapping = %d %v, want 409", code, body)
	}
	if code, _, _ := c.do("DELETE", "/admin-role-mappings/"+sysID, nil, "If-Match", sys["etag"].(string)); code != 409 {
		t.Errorf("delete last System Administrator mapping = %d, want 409", code)
	}
	code, upd, hdr := c.do("PATCH", "/admin-role-mappings/"+sysID, map[string]any{"group_display_name": "ZeroRay admins"}, "If-Match", sys["etag"].(string))
	if code != 200 || upd["group_display_name"] != "ZeroRay admins" || upd["etag"] == sys["etag"] || hdr.Get("ETag") != upd["etag"] {
		t.Fatalf("rename = %d %v", code, upd)
	}
	code, got, _ := c.do("GET", "/admin-role-mappings/"+sysID, nil)
	if code != 200 || got["etag"] != upd["etag"] {
		t.Errorf("get = %d %v", code, got)
	}
	audID := aud["id"].(string)
	if code, _, _ := c.do("DELETE", "/admin-role-mappings/"+audID, nil, "If-Match", aud["etag"].(string)); code != 204 {
		t.Errorf("delete auditor mapping = %d", code)
	}
	if code, _, _ := c.do("GET", "/admin-role-mappings/"+audID, nil); code != 404 {
		t.Errorf("get deleted = %d", code)
	}
	h.flush()
	if n := len(h.audit.find("admin", "create")); n != 2 {
		t.Errorf("admin create events = %d", n)
	}
	if n := len(h.audit.find("admin", "update")) + len(h.audit.find("admin", "delete")); n != 2 {
		t.Errorf("admin update and delete events = %d", n)
	}
}

// TestAdminOIDCLogin covers FR-ADM-02 and sections 5.2 and 8.3: admin
// login through the provider's admin client maps IdP groups to roles (the
// union of all mapped groups), a user without a mapped group gets 403 and
// no session, the login is bound to the browser, state-changing calls with
// the session cookie need the CSRF token, roles follow mapping changes at
// once, and logout ends the session.
func TestAdminOIDCLogin(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass; c.AdminURL = testAdminURL })
	f := newFakeIdP(t, "zeroray-admin", "test-client-secret-al", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice", email: "alice@example.org", groups: []string{"/zeroray-admins", "/auditors"}})
	f.addUser(&fakeUser{sub: "sub-bob", username: "bob", groups: []string{"/staff"}})
	h.seedIdP(idpA, f, providerKeycloak)
	srv := adminServer(t, h)
	bg := &apiClient{t: t, srv: srv, token: testBreakGlass}

	code, opts, _ := rawCall(t, srv.URL, "GET", "/auth/login-options", nil, nil)
	if code != 200 || len(opts["providers"].([]any)) != 0 {
		t.Fatalf("login options without admin client = %d %v", code, opts)
	}
	h.seedAdminClient(idpA, f)
	if code, opts, _ = rawCall(t, srv.URL, "GET", "/auth/login-options", nil, nil); len(opts["providers"].([]any)) != 1 || opts["break_glass_enabled"] != false {
		t.Fatalf("login options = %d %v", code, opts)
	}
	code, sys, _ := bg.do("POST", "/admin-role-mappings", map[string]any{"idp_id": idpA, "group_id": "/zeroray-admins", "role": RoleSystemAdministrator})
	if code != 201 {
		t.Fatal(code, sys)
	}
	if code, _, _ := bg.do("POST", "/admin-role-mappings", map[string]any{"idp_id": idpA, "group_id": "/auditors", "role": RoleAuditor}); code != 201 {
		t.Fatal(code)
	}

	// No mapped group: 403 and no session.
	if code, body, _ := adminLogin(t, srv.URL, f, idpA, "bob", ""); code != 403 {
		t.Errorf("login without mapped group = %d %v, want 403", code, body)
	}
	var n int
	if err := h.db.QueryRow(context.Background(), `SELECT count(*) FROM sessions WHERE kind = 'admin'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("admin sessions after refused login = %d %v", n, err)
	}
	// #394: the refusal names the user (never stored, so the ID is unknown).
	h.flush()
	refused := 0
	var refusedRequestIDs []string
	for _, e := range h.audit.find("auth", "login") {
		if d := e["details"].(map[string]any); d["reason"] == "no_admin_role" {
			refused++
			if id, _ := e["request_id"].(string); id != "" {
				refusedRequestIDs = append(refusedRequestIDs, id)
			}
			if a := e["actor"].(map[string]any); a["id"] != "unknown" || a["name"] != "bob" || d["subject"] != "sub-bob" {
				t.Errorf("no_admin_role actor %v details %v", a, d)
			}
		}
	}
	if refused != 1 || len(refusedRequestIDs) != 1 {
		t.Errorf("no_admin_role events = %d with request IDs %v, want 1 with one", refused, refusedRequestIDs)
	}
	// #395: a browser navigation ends on the admin UI's sign-in page with
	// the reason, not on problem JSON, and the login cookie is cleared.
	for _, hdrs := range [][]string{{"Sec-Fetch-Mode", "navigate"}, {"Accept", "text/html,application/xhtml+xml"}} {
		code, body, hdr := adminLogin(t, srv.URL, f, idpA, "bob", "", hdrs...)
		loc, _ := url.Parse(hdr.Get("Location"))
		if code != http.StatusFound || loc == nil || loc.Scheme+"://"+loc.Host+loc.Path != testAdminURL+"/ui/" ||
			loc.Query().Get("login_error") != "no_admin_role" {
			t.Errorf("browser login without mapped group (%s) = %d %v Location %q", hdrs[0], code, body, hdr.Get("Location"))
		}
		if !slices.ContainsFunc(hdr.Values("Set-Cookie"), func(c string) bool { return strings.HasPrefix(c, adminLoginCookie+"=;") }) {
			t.Errorf("browser login failure kept the login cookie: %v", hdr.Values("Set-Cookie"))
		}
		// The request ID on the page is the one of the audit event (#397 review).
		if loc == nil {
			continue
		}
		rid := loc.Query().Get("request_id")
		h.flush()
		found := false
		for _, e := range h.audit.find("auth", "login") {
			if e["details"].(map[string]any)["reason"] == "no_admin_role" && e["request_id"] == rid {
				found = true
			}
		}
		if rid == "" || !found {
			t.Errorf("browser login failure request_id %q has no no_admin_role audit event with it", rid)
		}
	}
	// A callback that fails before the provider (unknown state) says login_failed.
	code, _, cbHdr := rawCall(t, srv.URL, "GET", "/auth/callback?state=unknown-state&code=x", nil, nil, "Sec-Fetch-Mode", "navigate")
	if loc, _ := url.Parse(cbHdr.Get("Location")); code != http.StatusFound || loc == nil || loc.Query().Get("login_error") != "login_failed" {
		t.Errorf("browser callback with unknown state = %d Location %q", code, cbHdr.Get("Location"))
	}

	// Open redirects are refused.
	if code, _, _ := rawCall(t, srv.URL, "GET", "/auth/start?idp="+idpA+"&return_to=//evil.example", nil, nil); code != 400 {
		t.Errorf("return_to //evil.example = %d, want 400", code)
	}
	// A callback from another browser (no login cookie) fails.
	code, _, hdr := rawCall(t, srv.URL, "GET", "/auth/start?idp="+idpA, nil, nil)
	if code != 302 {
		t.Fatal(code)
	}
	c1, st1 := f.authorize(hdr.Get("Location"), "alice")
	if code, _, _ := rawCall(t, srv.URL, "GET", "/auth/callback?code="+c1+"&state="+st1, nil,
		map[string]string{adminLoginCookie: "another-browser"}); code != 400 {
		t.Errorf("callback with foreign binding = %d, want 400", code)
	}

	code, body, hdr := adminLogin(t, srv.URL, f, idpA, "alice", "/ui/policies")
	if code != 302 || hdr.Get("Location") != testAdminURL+"/ui/policies" {
		t.Fatalf("callback = %d %v %v", code, body, hdr)
	}
	token := cookieFrom(t, hdr, AdminSessionCookie)
	if token == "" {
		t.Fatal("no session cookie")
	}
	if strings.Contains(hdr.Get("Location"), token) {
		t.Error("session token in redirect")
	}
	jar := map[string]string{AdminSessionCookie: token}
	code, me, _ := rawCall(t, srv.URL, "GET", "/me", nil, jar)
	if code != 200 || me["type"] != "admin_user" || me["email"] != "alice@example.org" || me["csrf_token"] == nil || me["session_expires_at"] == nil {
		t.Fatalf("/me = %d %v", code, me)
	}
	roles := me["roles"].([]any)
	if len(roles) != 2 || roles[0] != RoleSystemAdministrator || roles[1] != RoleAuditor {
		t.Errorf("roles = %v, want union of both mappings", roles)
	}
	csrf := me["csrf_token"].(string)

	// CSRF (section 8.3): a mutating call with the cookie needs the token.
	tok := map[string]any{"name": "ci", "role": "Auditor", "expires_at": h.clock.Now().Add(24 * time.Hour).Format(time.RFC3339)}
	if code, _, _ := rawCall(t, srv.URL, "POST", "/api-tokens", tok, jar); code != 403 {
		t.Errorf("POST with cookie and no CSRF token = %d, want 403", code)
	}
	if code, _, _ := rawCall(t, srv.URL, "POST", "/api-tokens", tok, jar, AdminCSRFHeader, "wrong"); code != 403 {
		t.Errorf("POST with a wrong CSRF token = %d, want 403", code)
	}
	if code, _, _ := rawCall(t, srv.URL, "POST", "/api-tokens", tok, jar, AdminCSRFHeader, csrf); code != 201 {
		t.Errorf("POST with CSRF token = %d, want 201", code)
	}
	// API tokens need no CSRF token.
	if code, _, _ := bg.do("POST", "/api-tokens", tok); code != 201 {
		t.Errorf("POST with bearer token = %d", code)
	}

	// Roles follow the mappings on every request.
	if code, _, _ := bg.do("DELETE", "/admin-role-mappings/"+sys["id"].(string), nil, "If-Match", sys["etag"].(string)); code != 409 {
		t.Errorf("delete last System Administrator mapping = %d", code)
	}
	h.settings.mu.Lock()
	h.settings.breakGlass = true
	h.settings.mu.Unlock()
	if code, _, _ := bg.do("DELETE", "/admin-role-mappings/"+sys["id"].(string), nil, "If-Match", sys["etag"].(string)); code != 409 {
		t.Errorf("delete with break-glass enabled but no account = %d, want 409", code)
	}

	// Logout ends the session and clears the cookie.
	code, _, hdr = rawCall(t, srv.URL, "POST", "/auth/logout", nil, jar, AdminCSRFHeader, csrf)
	if code != 204 || !strings.Contains(hdr.Get("Set-Cookie"), "Max-Age=0") {
		t.Fatalf("logout = %d %v", code, hdr)
	}
	if code, _, _ := rawCall(t, srv.URL, "GET", "/me", nil, jar); code != 401 {
		t.Errorf("/me after logout = %d", code)
	}
	h.flush()
	var adminLogins int
	for _, e := range h.audit.find("auth", "login") {
		d := e["details"].(map[string]any)
		if e["outcome"] == "success" && d["session_kind"] == "admin" && d["method"] == nil {
			adminLogins++
		}
	}
	if adminLogins != 1 {
		t.Errorf("admin login events = %d", adminLogins)
	}
	if n := len(h.audit.find("auth", "logout")); n != 1 {
		t.Errorf("logout events = %d", n)
	}
	secrets := append(f.secrets(), token)
	h.assertNoSecrets("logs", h.logs.String(), secrets)
}

const testTOTPSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

func testBreakGlassAccount(t *testing.T) func(*Config) {
	t.Helper()
	hash, err := HashBreakGlassPassword("correct horse battery staple", []byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	return func(c *Config) {
		c.BreakGlassPasswordHash = hash
		c.BreakGlassTOTPSecret = testTOTPSecret
	}
}

func totpNow(t *testing.T, now time.Time) string {
	t.Helper()
	k, err := base32.StdEncoding.DecodeString(testTOTPSecret)
	if err != nil {
		t.Fatal(err)
	}
	return totpCode(k, totpStepAt(now))
}

// TestBreakGlassAccount covers section 5.2 and 8.3: the local break-glass
// account (Argon2id password plus TOTP) logs in only while enabled, a TOTP
// code works once, five failures lock the account with an audited lockout,
// and disabling break-glass ends its sessions.
func TestBreakGlassAccount(t *testing.T) {
	h := newHarness(t, testBreakGlassAccount(t))
	srv := adminServer(t, h)
	login := func(user, pass, code string) (int, map[string]any, http.Header) {
		return rawCall(t, srv.URL, "POST", "/auth/break-glass", map[string]any{"username": user, "password": pass, "totp_code": code}, nil)
	}
	const pass = "correct horse battery staple"

	if code, _, _ := login("breakglass", pass, totpNow(t, h.clock.Now())); code != 403 {
		t.Errorf("login while disabled = %d, want 403", code)
	}
	h.settings.mu.Lock()
	h.settings.breakGlass = true
	h.settings.mu.Unlock()
	if _, opts, _ := rawCall(t, srv.URL, "GET", "/auth/login-options", nil, nil); opts["break_glass_enabled"] != true {
		t.Errorf("login options = %v", opts)
	}

	code, _, hdr := login("breakglass", pass, totpNow(t, h.clock.Now()))
	if code != 204 {
		t.Fatalf("login = %d", code)
	}
	token := cookieFrom(t, hdr, AdminSessionCookie)
	jar := map[string]string{AdminSessionCookie: token}
	code, me, _ := rawCall(t, srv.URL, "GET", "/me", nil, jar)
	if code != 200 || me["type"] != "break_glass" || me["roles"].([]any)[0] != RoleSystemAdministrator || me["csrf_token"] == nil {
		t.Fatalf("/me = %d %v", code, me)
	}
	// The same code works once (RFC 6238 section 5.2).
	if code, _, _ := login("breakglass", pass, totpNow(t, h.clock.Now())); code != 401 {
		t.Errorf("replayed TOTP code = %d, want 401", code)
	}
	// Four more failures lock the account.
	for i := range 4 {
		if code, _, _ := login("breakglass", "wrong", "000000"); code != 401 {
			t.Fatalf("failure %d = %d", i, code)
		}
	}
	h.clock.Add(totpStep)
	if code, _, _ := login("breakglass", pass, totpNow(t, h.clock.Now())); code != 429 {
		t.Errorf("login while locked = %d, want 429", code)
	}
	h.clock.Add(breakGlassLockout)
	if code, _, _ := login("breakglass", pass, totpNow(t, h.clock.Now())); code != 204 {
		t.Errorf("login after lockout = %d, want 204", code)
	}

	// Disabling break-glass ends its sessions.
	h.settings.mu.Lock()
	h.settings.breakGlass = false
	h.settings.mu.Unlock()
	if code, _, _ := rawCall(t, srv.URL, "GET", "/me", nil, jar); code != 401 {
		t.Errorf("/me after disabling = %d, want 401", code)
	}
	if _, err := h.s.SweepExpired(context.Background()); err != nil {
		t.Fatal(err)
	}
	var active int
	if err := h.db.QueryRow(context.Background(), `SELECT count(*) FROM break_glass_sessions WHERE ended_at IS NULL`).Scan(&active); err != nil || active != 0 {
		t.Errorf("active break-glass sessions = %d %v", active, err)
	}

	h.flush()
	if n := len(h.audit.find("auth", "lockout")); n != 1 {
		t.Errorf("lockout events = %d, want 1", n)
	}
	var ok, failed int
	for _, e := range h.audit.find("auth", "login") {
		if e["outcome"] == "success" {
			ok++
		} else {
			failed++
		}
	}
	if ok != 2 || failed != 7 {
		t.Errorf("login events: %d success, %d failure; want 2 and 7", ok, failed)
	}
	h.assertNoSecrets("logs", h.logs.String(), []string{token, pass, testTOTPSecret})
}

// TestBreakGlassConfig covers NFR-SEC-04 for the break-glass account
// settings: both values are required together, weak Argon2id parameters
// and short TOTP secrets are refused.
func TestBreakGlassConfig(t *testing.T) {
	good, _ := HashBreakGlassPassword("pw", []byte("0123456789abcdef"))
	for name, c := range map[string]Config{
		"hash without totp": {BreakGlassPasswordHash: good},
		"totp without hash": {BreakGlassTOTPSecret: testTOTPSecret},
		"weak argon2":       {BreakGlassPasswordHash: "$argon2id$v=19$m=1024,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZg", BreakGlassTOTPSecret: testTOTPSecret},
		"bcrypt":            {BreakGlassPasswordHash: "$2y$10$abcdefghijklmnopqrstuv", BreakGlassTOTPSecret: testTOTPSecret},
		"short totp":        {BreakGlassPasswordHash: good, BreakGlassTOTPSecret: "JBSWY3DP"},
		"admin url path":    {AdminURL: "https://admin.example.org/x"},
	} {
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := (Config{BreakGlassPasswordHash: good, BreakGlassTOTPSecret: testTOTPSecret, AdminURL: testAdminURL}).Validate(); err != nil {
		t.Errorf("valid configuration refused: %v", err)
	}
	if !strings.Contains(Config{BreakGlassPasswordHash: good, BreakGlassTOTPSecret: testTOTPSecret}.LogValue().String(), "argon2") {
		return
	}
	t.Error("LogValue shows the break-glass password hash")
}

// TestLastSystemAdministratorConcurrent covers FR-ADM-02 and the IF-1
// delete rule under concurrency: deleting the last two System
// Administrator mappings at the same time leaves one of them (ADR-0044
// decision 10).
func TestLastSystemAdministratorConcurrent(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass })
	f := newFakeIdP(t, "zeroray-admin", "test-client-secret-cc", h.clock.Now)
	h.seedIdP(idpA, f, providerKeycloak)
	srv := adminServer(t, h)
	c := &apiClient{t: t, srv: srv, token: testBreakGlass}
	for round := range 5 {
		var ms []map[string]any
		for _, g := range []string{"a", "b"} {
			code, m, _ := c.do("POST", "/admin-role-mappings", map[string]any{"idp_id": idpA, "group_id": fmt.Sprintf("%s-%d", g, round), "role": RoleSystemAdministrator})
			if code != 201 {
				t.Fatal(code, m)
			}
			ms = append(ms, m)
		}
		codes := make(chan int, 2)
		var wg sync.WaitGroup
		for _, m := range ms {
			wg.Go(func() {
				code, _, _ := c.do("DELETE", "/admin-role-mappings/"+m["id"].(string), nil, "If-Match", m["etag"].(string))
				codes <- code
			})
		}
		wg.Wait()
		close(codes)
		got := map[int]int{}
		for code := range codes {
			got[code]++
		}
		if got[204] != 1 || got[409] != 1 {
			t.Fatalf("round %d: concurrent deletes answered %v, want one 204 and one 409", round, got)
		}
		var left int
		if err := h.db.QueryRow(context.Background(), `SELECT count(*) FROM admin_role_mappings WHERE role = $1`, RoleSystemAdministrator).Scan(&left); err != nil || left != 1 {
			t.Fatalf("round %d: %d System Administrator mappings left (%v)", round, left, err)
		}
		if _, err := h.db.Exec(context.Background(), `DELETE FROM admin_role_mappings`); err != nil {
			t.Fatal(err)
		}
	}
}
