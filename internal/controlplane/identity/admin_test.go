package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
)

type apiClient struct {
	t     *testing.T
	srv   *httptest.Server
	token string
}

func (c *apiClient) do(method, path string, body any, headers ...string) (int, map[string]any, http.Header) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.srv.URL+"/api/admin/v1"+path, rd)
	if body != nil {
		ct := "application/json"
		if method == http.MethodPatch {
			ct = "application/merge-patch+json"
		}
		req.Header.Set("Content-Type", ct)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := c.srv.Client().Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return resp.StatusCode, m, resp.Header
}

// TestAPITokens covers FR-ADM-03, FR-AUD-01, section 6.1 and the issue #31 criterion that an API
// token authenticates Admin API calls with its role, and that the
// break-glass token works only when configured, with every use audited.
func TestAPITokens(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass })
	srv := adminServer(t, h)
	bg := &apiClient{t: t, srv: srv, token: testBreakGlass}

	code, me, _ := bg.do("GET", "/me", nil)
	if code != 200 || me["type"] != "break_glass" || me["roles"].([]any)[0] != RoleSystemAdministrator {
		t.Fatalf("/me with break-glass = %d %v", code, me)
	}

	expires := h.clock.Now().Add(90 * 24 * time.Hour).Format(time.RFC3339)
	code, issued, _ := bg.do("POST", "/api-tokens", map[string]any{"name": "terraform-ci", "role": "Auditor", "expires_at": expires})
	if code != 201 {
		t.Fatalf("create token = %d %v", code, issued)
	}
	token := issued["token"].(string)
	if !strings.HasPrefix(token, apiTokenPrefix) || len(token) < 40 {
		t.Errorf("token %q", token[:8])
	}
	if issued["created_by"] != "break-glass" {
		t.Errorf("created_by = %v", issued["created_by"])
	}
	var stored int
	_ = h.db.QueryRow(context.Background(), `SELECT count(*) FROM api_tokens WHERE token_sha256 = $1`, hashSecret(token)).Scan(&stored)
	if stored != 1 {
		t.Fatal("token not stored as its SHA-256")
	}

	auditor := &apiClient{t: t, srv: srv, token: token}
	code, me, _ = auditor.do("GET", "/me", nil)
	if code != 200 || me["type"] != "api_token" || me["id"] != issued["id"] || len(me["roles"].([]any)) != 1 || me["roles"].([]any)[0] != "Auditor" || me["csrf_token"] != nil {
		t.Fatalf("/me with API token = %d %v", code, me)
	}
	code, got, _ := bg.do("GET", "/api-tokens/"+issued["id"].(string), nil)
	if code != 200 || got["last_used_at"] == nil || got["token"] != nil {
		t.Errorf("get token = %d %v", code, got)
	}
	code, list, _ := bg.do("GET", "/api-tokens?role=Auditor", nil)
	if code != 200 || len(list["items"].([]any)) != 1 {
		t.Errorf("list tokens = %d %v", code, list)
	}

	// Validation.
	for _, body := range []map[string]any{
		{"name": "x", "role": "Auditor", "expires_at": h.clock.Now().Add(-time.Hour).Format(time.RFC3339)},
		{"name": "x", "role": "Auditor", "expires_at": h.clock.Now().Add(400 * 24 * time.Hour).Format(time.RFC3339)},
		{"name": "x", "role": "Root", "expires_at": expires},
	} {
		if code, p, _ := bg.do("POST", "/api-tokens", body); code != 422 && code != 400 {
			t.Errorf("invalid token %v accepted: %d %v", body, code, p)
		}
	}

	// Expiry.
	h.clock.Add(91 * 24 * time.Hour)
	if code, _, _ := auditor.do("GET", "/me", nil); code != 401 {
		t.Errorf("expired token: %d", code)
	}
	h.flush() // the failure event is due at the moved clock
	h.clock.Add(-91 * 24 * time.Hour)

	// Deletion revokes at once.
	if code, _, _ := bg.do("DELETE", "/api-tokens/"+issued["id"].(string), nil); code != 204 {
		t.Fatalf("delete token: %d", code)
	}
	if code, _, _ := auditor.do("GET", "/me", nil); code != 401 {
		t.Errorf("deleted token: %d", code)
	}
	if code, _, _ := (&apiClient{t: t, srv: srv, token: "osat_forged"}).do("GET", "/me", nil); code != 401 {
		t.Errorf("forged token: %d", code)
	}

	h.flush()
	uses := 0
	failures := 0
	for _, e := range h.audit.find("auth", "login") {
		d := e["details"].(map[string]any)
		if d["method"] == "break_glass_token" && e["outcome"] == "success" {
			uses++
		}
		if d["reason"] == "invalid_bearer_token" {
			failures++
		}
	}
	if uses < 6 || failures != 3 {
		t.Errorf("audited break-glass uses %d (want >= 6), failures %d (want 3)", uses, failures)
	}
	if len(h.audit.find("admin", "create")) != 1 || len(h.audit.find("admin", "delete")) != 1 {
		t.Errorf("admin events: %v", h.audit.all())
	}
	h.assertNoSecrets("audit events", mustJSON(h.audit.all()), []string{token, testBreakGlass})
	h.assertNoSecrets("logs", h.logs.String(), []string{token, testBreakGlass})

	// Without configuration the break-glass token is refused.
	h2 := newHarness(t, nil)
	srv2 := adminServer(t, h2)
	if code, _, _ := (&apiClient{t: t, srv: srv2, token: testBreakGlass}).do("GET", "/me", nil); code != 401 {
		t.Errorf("unconfigured break-glass token: %d", code)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestIdentityProviderAdmin covers FR-IDN-01, FR-IDN-02, NFR-SEC-04 and
// FR-AUD-02 for the identity provider resource: secrets are sealed and
// never returned, optimistic concurrency, validation, domain uniqueness,
// referential checks on delete, and admin audit events without secrets.
func TestIdentityProviderAdmin(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass })
	srv := adminServer(t, h)
	c := &apiClient{t: t, srv: srv, token: testBreakGlass}
	f := newFakeIdP(t, "zeroray-portal", "first-secret-value", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-erin", username: "erin", groups: []string{"ops"}})
	ctx := context.Background()

	code, idp, hdr := c.do("POST", "/identity-providers", map[string]any{
		"display_name": "Staff", "type": "keycloak", "issuer": f.issuer(), "client_id": "zeroray-portal",
		"client_secret": "first-secret-value", "email_domains": []string{"Staff.Example.org"},
		"admin_client": map[string]any{"client_id": "zeroray-admin", "client_secret": "admin-secret-value"},
	})
	if code != 201 {
		t.Fatalf("create = %d %v", code, idp)
	}
	id := idp["id"].(string)
	if idp["client_secret_set"] != true || idp["client_secret"] != nil || idp["admin_client"].(map[string]any)["client_secret_set"] != true {
		t.Errorf("secret fields = %v", idp)
	}
	if hdr.Get("ETag") != idp["etag"] || hdr.Get("Location") != "/api/admin/v1/identity-providers/"+id {
		t.Errorf("headers = %v", hdr)
	}
	if d := idp["email_domains"].([]any); d[0] != "staff.example.org" {
		t.Errorf("domains not normalized: %v", d)
	}
	var raw []byte
	_ = h.db.QueryRow(ctx, `SELECT client_secret_sealed FROM identity_providers WHERE id = $1`, id).Scan(&raw)
	if bytes.Contains(raw, []byte("first-secret-value")) {
		t.Fatal("client secret stored in plain text")
	}

	// The created provider works for login.
	res := h.login(f, id, "erin", "")
	if res.Session.User.IdpId != id {
		t.Fatalf("login through created provider: %v", res.Session.User)
	}

	// Optimistic concurrency.
	if code, _, _ := c.do("PATCH", "/identity-providers/"+id, map[string]any{"display_name": "X"}, "If-Match", `"99"`); code != 412 {
		t.Errorf("stale If-Match: %d", code)
	}
	if code, _, _ := c.do("PATCH", "/identity-providers/"+id, map[string]any{"display_name": "X"}); code != 428 && code != 400 {
		t.Errorf("missing If-Match: %d", code)
	}
	code, upd, _ := c.do("PATCH", "/identity-providers/"+id, map[string]any{"display_name": "Staff login", "client_secret": "rotated-secret-value"},
		"If-Match", idp["etag"].(string))
	if code != 200 || upd["display_name"] != "Staff login" || upd["etag"] == idp["etag"] {
		t.Fatalf("update = %d %v", code, upd)
	}
	f.clientSecret = "rotated-secret-value"
	h.login(f, id, "erin", "") // the rotated secret is used, the cached client was dropped

	// Validation and conflicts.
	for name, body := range map[string]map[string]any{
		"entra without tenant": {"display_name": "E", "type": "entra", "issuer": "https://login.example.net/v2.0", "client_id": "c", "client_secret": "s"},
		"keycloak with entra": {"display_name": "K", "type": "keycloak", "issuer": "https://sso.example.net", "client_id": "c", "client_secret": "s",
			"entra": map[string]any{"tenant_id": "8f6c2a3e-1b4d-4e5f-9a6b-7c8d9e0f1a2b"}},
		"no openid scope": {"display_name": "K", "type": "keycloak", "issuer": "https://sso.example.net", "client_id": "c", "client_secret": "s", "scopes": []string{"profile"}},
		"admin client without secret": {"display_name": "K", "type": "keycloak", "issuer": "https://sso.example.net", "client_id": "c", "client_secret": "s",
			"admin_client": map[string]any{"client_id": "a"}},
	} {
		if code, p, _ := c.do("POST", "/identity-providers", body); code != 422 && code != 400 {
			t.Errorf("%s accepted: %d %v", name, code, p)
		}
	}
	if code, _, _ := c.do("POST", "/identity-providers", map[string]any{"display_name": "Dup", "type": "keycloak",
		"issuer": "https://sso.example.net", "client_id": "c", "client_secret": "s", "email_domains": []string{"staff.example.org"}}); code != 409 {
		t.Errorf("duplicate email domain: %d", code)
	}

	// Delete is refused while a session is active.
	_, cur, _ := c.do("GET", "/identity-providers/"+id, nil)
	if code, _, _ := c.do("DELETE", "/identity-providers/"+id, nil, "If-Match", cur["etag"].(string)); code != 409 {
		t.Errorf("delete with active sessions: %d", code)
	}
	if _, err := h.client.Logout(ctx, &edgev1.LogoutRequest{SessionToken: res.SessionToken}); err != nil {
		t.Fatal(err)
	}
	if err := h.s.terminateUserSessions(ctx, res.Session.User.UserId, "test"); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := c.do("DELETE", "/identity-providers/"+id, nil, "If-Match", cur["etag"].(string)); code != 204 {
		t.Errorf("delete: %d", code)
	}
	if code, _, _ := c.do("GET", "/identity-providers/"+id, nil); code != 404 {
		t.Errorf("get after delete: %d", code)
	}

	h.flush()
	upEv := h.audit.find("admin", "update")
	if len(upEv) != 1 {
		t.Fatalf("update events: %v", upEv)
	}
	d := upEv[0]["details"].(map[string]any)
	if d["before"].(map[string]any)["display_name"] != "Staff" || d["after"].(map[string]any)["display_name"] != "Staff login" ||
		d["after"].(map[string]any)["client_secret"] != redacted {
		t.Errorf("update details = %v", d)
	}
	if len(h.audit.find("admin", "create")) != 1 || len(h.audit.find("admin", "delete")) != 1 {
		t.Errorf("admin events: %v", h.audit.all())
	}
	all := mustJSON(h.audit.all())
	h.assertNoSecrets("audit events", all, []string{"first-secret-value", "rotated-secret-value", "admin-secret-value"})
	h.assertNoSecrets("logs", h.logs.String(), append(f.secrets(), "first-secret-value", "admin-secret-value"))
}

// TestTerminateSession covers FR-IDN-07 and FR-AUD-01: an administrator
// terminates a session through the Admin API, idempotently; WS3 ends all
// sessions of a user through SessionTerminator.
func TestTerminateSession(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass })
	srv := adminServer(t, h)
	c := &apiClient{t: t, srv: srv, token: testBreakGlass}
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-t", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice", email: "alice@example.org"})
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()
	s1 := h.login(f, idpA, "alice", "")
	s2 := h.login(f, idpA, "alice", "")
	s3 := h.login(f, idpA, "alice", "")

	code, list, _ := c.do("GET", "/sessions?active=true&limit=2", nil)
	if code != 200 || len(list["items"].([]any)) != 2 || list["next_cursor"] == nil {
		t.Fatalf("list = %d %v", code, list)
	}
	code, page2, _ := c.do("GET", "/sessions?active=true&limit=2&cursor="+list["next_cursor"].(string), nil)
	if code != 200 || len(page2["items"].([]any)) != 1 || page2["next_cursor"] != nil {
		t.Fatalf("page 2 = %d %v", code, page2)
	}

	code, ended, _ := c.do("POST", "/sessions/"+s1.Session.SessionId+":terminate", map[string]any{"reason": "Lost laptop reported"})
	if code != 200 || ended["ended_reason"] != "terminated" || ended["ended_at"] == nil {
		t.Fatalf("terminate = %d %v", code, ended)
	}
	if code, again, _ := c.do("POST", "/sessions/"+s1.Session.SessionId+":terminate", nil); code != 200 || again["ended_reason"] != "terminated" {
		t.Errorf("second terminate = %d %v", code, again)
	}
	if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: s1.SessionToken}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("terminated session still valid: %v", err)
	}
	if code, _, _ := c.do("POST", "/sessions/0193a6f0-2c11-7d4e-8b9a-5f1e2d3c4b5a:terminate", nil); code != 404 {
		t.Errorf("unknown session: %d", code)
	}

	if err := h.s.SessionTerminator().TerminateUserSessions(ctx, s2.Session.User.UserId, "webhook deny"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*edgev1.CompleteLoginResponse{s2, s3} {
		if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: s.SessionToken}); status.Code(err) != codes.Unauthenticated {
			t.Errorf("session of terminated user still valid: %v", err)
		}
	}
	got, err := h.s.SessionReader().GetSession(ctx, s2.Session.SessionId)
	if err != nil || got.EndedReason == nil || *got.EndedReason != "revoked" {
		t.Errorf("SessionReader = %v %v", got, err)
	}

	h.flush()
	if inv := h.audit.find("admin", "invoke"); len(inv) != 2 || inv[0]["details"].(map[string]any)["operation"] != "terminate" {
		t.Errorf("admin invoke events = %v", inv)
	}
	if term := h.audit.find("auth", "terminate"); len(term) != 3 {
		t.Errorf("terminate events = %d: %v", len(term), term)
	}
	if rv := h.revoker.list(); len(rv) != 3 {
		t.Errorf("revocations = %v", rv)
	}
}

// TestBearerRateLimit covers section 8.3 for the Admin API: only failed
// bearer attempts count towards the per-IP limit, so automation with a
// valid token is never throttled, while guessing is.
func TestBearerRateLimit(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass; c.LoginRatePerMinute = 3 })
	srv := adminServer(t, h)
	bg := &apiClient{t: t, srv: srv, token: testBreakGlass}
	bad := &apiClient{t: t, srv: srv, token: "osat_not-a-real-token"}
	for i := range 10 {
		if code, _, _ := bg.do("GET", "/me", nil); code != 200 {
			t.Fatalf("valid call %d = %d", i, code)
		}
	}
	for i := range 3 {
		if code, _, _ := bad.do("GET", "/me", nil); code != 401 {
			t.Fatalf("bad call %d = %d", i, code)
		}
	}
	if code, _, _ := bad.do("GET", "/me", nil); code != 429 {
		t.Errorf("bad call after the limit = %d, want 429", code)
	}
	h.clock.Add(time.Minute)
	if code, _, _ := bg.do("GET", "/me", nil); code != 200 {
		t.Errorf("valid call after the window = %d", code)
	}
}

// TestRefreshRejected covers section 5.2 (ADR-0018 decision 3): only 400,
// 401 and 403 from the token endpoint end a session; 429 and 5xx answers,
// even with an OAuth error body, and transport errors are transient.
func TestRefreshRejected(t *testing.T) {
	for status, want := range map[int]bool{400: true, 401: true, 403: true, 429: false, 500: false, 503: false} {
		err := &oauth2.RetrieveError{Response: &http.Response{StatusCode: status}, ErrorCode: "unknown_error"}
		if got := refreshRejected(err); got != want {
			t.Errorf("status %d: rejected = %v, want %v", status, got, want)
		}
	}
	if refreshRejected(errors.New("connection refused")) {
		t.Error("transport error counted as rejection")
	}
}

// TestSessionTokenHashLookups covers the issue #51 SessionReader methods
// that WS3 uses to bind decisions to sessions (FR-IDN-06): lookup by token
// hash includes ended sessions, and the reverse lookup returns the hash.
func TestSessionTokenHashLookups(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-e", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice"})
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()
	res := h.login(f, idpA, "alice", "")
	r := h.s.SessionReader()
	want := sha256.Sum256([]byte(res.SessionToken))
	got, err := r.SessionTokenHash(ctx, res.Session.SessionId)
	if err != nil || got != want {
		t.Fatalf("SessionTokenHash = %x, %v", got, err)
	}
	if _, err := r.SessionTokenHash(ctx, newID()); !errors.Is(err, contracts.ErrNotFound) {
		t.Errorf("unknown session: %v", err)
	}
	if _, err := h.client.Logout(ctx, &edgev1.LogoutRequest{SessionToken: res.SessionToken}); err != nil {
		t.Fatal(err)
	}
	s, err := r.SessionByTokenHash(ctx, want)
	if err != nil || s.Id.String() != res.Session.SessionId || s.EndedAt == nil {
		t.Fatalf("SessionByTokenHash after logout = %+v, %v", s, err)
	}
	if _, err := r.SessionByTokenHash(ctx, sha256.Sum256([]byte("unknown"))); !errors.Is(err, contracts.ErrNotFound) {
		t.Errorf("unknown hash: %v", err)
	}
}
