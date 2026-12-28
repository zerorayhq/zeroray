package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// fakeGraph serves the recorded Microsoft Graph pages of testdata/entra
// for access tokens issued by the fake identity provider.
type fakeGraph struct {
	t   *testing.T
	f   *fakeIdP
	srv *httptest.Server

	mu      sync.Mutex
	removed bool // serve graph_after_removal.json
	down    bool
	calls   int
}

func newFakeGraph(t *testing.T, f *fakeIdP) *fakeGraph {
	t.Helper()
	g := &fakeGraph{t: t, f: f}
	g.srv = httptest.NewServer(http.HandlerFunc(g.serve))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *fakeGraph) serve(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	g.calls++
	removed, down := g.removed, g.down
	g.mu.Unlock()
	if down {
		// A Graph error answer: only error.code may reach the log (#394).
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":{"code":"serviceNotAvailable","message":"graph-message-not-for-logs"}}`)
		return
	}
	g.f.mu.Lock()
	_, ok := g.f.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	g.f.mu.Unlock()
	if !ok || r.URL.Path != "/v1.0/me/transitiveMemberOf/microsoft.graph.group" || r.URL.Query().Get("$select") != "id" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	file := "graph_page1.json"
	switch {
	case removed:
		file = "graph_after_removal.json"
	case r.URL.Query().Get("$skiptoken") != "":
		file = "graph_page2.json"
	}
	b := readFixture(g.t, file, map[string]string{"{{graph}}": g.srv.URL})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func readFixture(t *testing.T, name string, repl map[string]string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "entra", name))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for k, v := range repl {
		s = strings.ReplaceAll(s, k, v)
	}
	return []byte(s)
}

// entraUser loads the recorded ID token claims of the overage user.
func entraUser(t *testing.T) *fakeUser {
	t.Helper()
	var claims map[string]any
	if err := json.Unmarshal(readFixture(t, "id_token_overage.json", nil), &claims); err != nil {
		t.Fatal(err)
	}
	return &fakeUser{sub: claims["sub"].(string), username: "erin", fixture: claims}
}

// TestEntraGroupOverage covers FR-IDN-01 (Entra ID part), FR-IDN-03 and the
// WS2 criterion that login, refresh and logout pass against a recorded
// Entra ID fixture including group overage through Microsoft Graph: the
// groups come from transitiveMemberOf across pages, a refresh picks up a
// removal and revokes the user's grants, a Graph outage fails the login
// but only postpones a refresh, and no access token reaches the logs.
func TestEntraGroupOverage(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-entra", "test-client-secret-e", h.clock.Now)
	u := entraUser(t)
	f.addUser(u)
	h.seedIdP(idpB, f, providerEntra)
	g := newFakeGraph(t, f)
	h.s.graphURL = g.srv.URL
	ctx := context.Background()

	res := h.login(f, idpB, "erin", "")
	want := []string{"0b8f8b5e-55b4-4d6c-9a43-1d1f6d3c2a01", "1c9a9c6f-66c5-4e7d-8b54-2e2a7e4d3b02", "2dab0d70-77d6-4f8e-9c65-3f3b8f5e4c03"}
	got := groupNames(res.Session.Groups)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("groups after overage = %v, want %v", got, want)
	}
	if res.Session.User.Email != "erin@tenant-a.example" || res.Session.User.Subject != u.sub {
		t.Errorf("user = %v", res.Session.User)
	}

	// Removed from two groups in Entra ID: the next refresh drops them.
	g.mu.Lock()
	g.removed = true
	g.mu.Unlock()
	if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
		t.Fatal(err)
	}
	sess, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: res.SessionToken})
	if err != nil {
		t.Fatal(err)
	}
	if got := groupNames(sess.Session.Groups); !slices.Equal(got, want[:1]) {
		t.Errorf("groups after refresh = %v, want %v", got, want[:1])
	}
	h.flush()
	if rv := h.revoker.list(); len(rv) != 1 || rv[0].kind != "user" {
		t.Errorf("revocations after group removal = %v", rv)
	}

	// A Graph outage postpones a refresh (transient) ...
	g.mu.Lock()
	g.down = true
	g.mu.Unlock()
	if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
		t.Fatal(err)
	}
	if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: res.SessionToken}); err != nil {
		t.Errorf("session ended on a Graph outage: %v", err)
	}
	// The provider rotated the refresh token before Graph failed; the new
	// token was kept, so the refresh after the outage succeeds.
	g.mu.Lock()
	g.down = false
	g.mu.Unlock()
	if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
		t.Fatal(err)
	}
	if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: res.SessionToken}); err != nil {
		t.Errorf("session ended on the refresh after a Graph outage: %v", err)
	}
	h.flush()
	if n := len(h.audit.find("auth", "refresh")); n < 2 {
		t.Errorf("refresh events = %d, want the refresh after the outage to succeed", n)
	}
	g.mu.Lock()
	g.down = true
	g.mu.Unlock()
	// ... and fails a login closed: incomplete groups never make a session.
	start, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpB, Context: testContext})
	if err != nil {
		t.Fatal(err)
	}
	code, state := f.authorize(start.AuthorizationUrl, "erin")
	if _, err := h.client.CompleteLogin(ctx, &edgev1.CompleteLoginRequest{Code: code, State: state,
		BrowserBinding: start.BrowserBinding, Context: testContext}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("login during Graph outage = %v, want Unauthenticated", err)
	}

	// FR-IDN-06 (#192): Entra ID gets logout_hint from the optional
	// login_hint claim, never an ID token, and returns to /logged-out.
	out, err := h.client.Logout(ctx, &edgev1.LogoutRequest{SessionToken: res.SessionToken, Context: testContext})
	if err != nil {
		t.Fatal(err)
	}
	if lu, err := url.Parse(out.EndSessionUrl); err != nil || lu.Query().Get("logout_hint") != "fixture-login-hint" ||
		lu.Query().Has("id_token_hint") || lu.Query().Get("post_logout_redirect_uri") != portalURL+"/logged-out" {
		t.Errorf("Entra end session URL = %q", out.EndSessionUrl)
	}
	h.flush()
	var reasons []string
	for _, e := range h.audit.find("auth", "login") {
		if r, ok := e["details"].(map[string]any)["reason"].(string); ok {
			reasons = append(reasons, r)
		}
	}
	if !slices.Contains(reasons, "group_resolution_failed") {
		t.Errorf("login failure reasons = %v", reasons)
	}
	// #394: a failure after the ID token was verified names the user, and
	// the log keeps Graph's error code but not its message.
	for _, e := range h.audit.find("auth", "login") {
		d := e["details"].(map[string]any)
		if d["reason"] != "group_resolution_failed" {
			continue
		}
		a := e["actor"].(map[string]any)
		if a["id"] != res.Session.User.UserId || a["name"] != "erin@tenant-a.example" || d["subject"] != u.sub {
			t.Errorf("group_resolution_failed actor %v details %v", a, d)
		}
	}
	if logs := h.logs.String(); !strings.Contains(logs, "error code serviceNotAvailable") || strings.Contains(logs, "graph-message-not-for-logs") {
		t.Errorf("Graph failure log lacks the error code or carries the message: %s", logs)
	}
	if len(h.audit.find("auth", "logout")) != 1 {
		t.Error("no logout event")
	}
	h.assertNoSecrets("logs", h.logs.String(), f.secrets())
}

// TestEntraTenantCheck covers FR-IDN-01 (Entra ID part) and section 8.3:
// an ID token whose tid differs from the configured tenant is refused.
func TestEntraTenantCheck(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-entra", "test-client-secret-e2", h.clock.Now)
	f.tid = "11111111-2222-4333-8444-555555555555"
	f.addUser(&fakeUser{sub: "sub-mallory", username: "mallory", groups: []string{"g"}})
	h.seedIdP(idpB, f, providerEntra)
	ctx := context.Background()
	start, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpB, Context: testContext})
	if err != nil {
		t.Fatal(err)
	}
	code, state := f.authorize(start.AuthorizationUrl, "mallory")
	if _, err := h.client.CompleteLogin(ctx, &edgev1.CompleteLoginRequest{Code: code, State: state,
		BrowserBinding: start.BrowserBinding, Context: testContext}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("login from a foreign tenant = %v, want Unauthenticated", err)
	}
	h.flush()
	failures := h.audit.find("auth", "login")
	if len(failures) != 1 || failures[0]["details"].(map[string]any)["reason"] != "tenant_mismatch" {
		t.Fatalf("events = %v", failures)
	}
	// #394: the refused user is named; never stored, so the ID stays unknown.
	if a, d := failures[0]["actor"].(map[string]any), failures[0]["details"].(map[string]any); a["id"] != "unknown" ||
		a["name"] != "mallory" || d["subject"] != "sub-mallory" {
		t.Errorf("tenant_mismatch actor %v details %v", a, d)
	}
}

// TestEntraRefreshTenant covers FR-IDN-01 (Entra ID part) and section 8.3
// on refresh: an ID token from another tenant, or one without tid, ends
// the session.
func TestEntraRefreshTenant(t *testing.T) {
	for _, tc := range []struct {
		name string
		tid  string // "" removes tid from the refreshed ID token
	}{{"foreign tid", "11111111-2222-4333-8444-555555555555"}, {"missing tid", ""}} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, nil)
			f := newFakeIdP(t, "zeroray-entra", "test-client-secret-r", h.clock.Now)
			f.tid = testTenant
			u := &fakeUser{sub: "sub-frank", username: "frank", groups: []string{"g"}}
			f.addUser(u)
			h.seedIdP(idpB, f, providerEntra)
			ctx := context.Background()
			res := h.login(f, idpB, "frank", "")
			f.mu.Lock()
			f.tid = tc.tid
			f.mu.Unlock()
			if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
				t.Fatal(err)
			}
			if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: res.SessionToken}); status.Code(err) != codes.Unauthenticated {
				t.Errorf("session after refresh with %s = %v, want ended", tc.name, err)
			}
		})
	}
}

// TestEntraOverageResolutionOff covers FR-IDN-03 with
// resolve_group_overage=false: an overage token gives the user no groups
// and Microsoft Graph is never called.
func TestEntraOverageResolutionOff(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-entra", "test-client-secret-o", h.clock.Now)
	f.addUser(entraUser(t))
	h.seedIdP(idpB, f, providerEntra)
	if _, err := h.db.Exec(context.Background(), `UPDATE identity_providers
		SET entra = jsonb_set(entra, '{resolve_group_overage}', 'false') WHERE id = $1`, idpB); err != nil {
		t.Fatal(err)
	}
	g := newFakeGraph(t, f)
	h.s.graphURL = g.srv.URL
	res := h.login(f, idpB, "erin", "")
	if got := groupNames(res.Session.Groups); len(got) != 0 {
		t.Errorf("groups = %v, want none", got)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.calls != 0 {
		t.Errorf("Graph calls = %d, want 0", g.calls)
	}
}

// TestGraphGroupsBounds covers FR-IDN-03 and section 8.3: overage
// resolution follows nextLink only to the Graph host (the access token
// never reaches another host), stops after graphMaxPages pages and refuses
// a body over graphMaxBody.
func TestGraphGroupsBounds(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	var foreign atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		foreign.Add(1)
		_, _ = w.Write([]byte(`{"value":[]}`))
	}))
	t.Cleanup(other.Close)

	var calls atomic.Int32
	var mode atomic.Value
	var self string
	graph := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load().(string) {
		case "foreign":
			_, _ = fmt.Fprintf(w, `{"value":[{"id":"a"}],"@odata.nextLink":%q}`, other.URL+"/v1.0/me/transitiveMemberOf/microsoft.graph.group?$skiptoken=x")
		case "endless":
			_, _ = fmt.Fprintf(w, `{"value":[{"id":"a"}],"@odata.nextLink":%q}`, self+"/v1.0/me/transitiveMemberOf/microsoft.graph.group?$skiptoken="+fmt.Sprint(calls.Load()))
		case "big":
			_, _ = w.Write([]byte(`{"value":[{"id":"` + strings.Repeat("a", graphMaxBody) + `"}]}`))
		}
	}))
	t.Cleanup(graph.Close)
	self = graph.URL
	h.s.graphURL = graph.URL

	for _, tc := range []struct {
		mode      string
		wantCalls int32
	}{{"foreign", 1}, {"endless", graphMaxPages}, {"big", 1}} {
		t.Run(tc.mode, func(t *testing.T) {
			mode.Store(tc.mode)
			calls.Store(0)
			groups, err := h.s.graphGroups(ctx, "at-test")
			if err == nil {
				t.Fatalf("graphGroups = %v, want an error", groups)
			}
			if n := calls.Load(); n != tc.wantCalls {
				t.Errorf("Graph calls = %d, want %d", n, tc.wantCalls)
			}
			if n := foreign.Load(); n != 0 {
				t.Errorf("requests to another host = %d, want 0", n)
			}
		})
	}
}

// TestGraphLinkAllowed covers section 8.3 for the nextLink check with
// literal URLs: only links below the Graph endpoint pass, not a host whose
// name starts with the Graph host, nor links with user information.
// TestGraphErrorCode covers #394 (FR-IDN-03): only a plain error.code of a
// Graph error answer is kept for the log.
func TestGraphErrorCode(t *testing.T) {
	for body, want := range map[string]string{
		`{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges"}}`: "Authorization_RequestDenied",
		`{"error":{"code":"InvalidAuthenticationToken"}}`:                                      "InvalidAuthenticationToken",
		`{"error":{"code":"bad code\nwith newline"}}`:                                          "",
		`{"error":{"message":"no code"}}`:                                                      "",
		`not json`:                                                                             "",
		`{"error":{"code":"` + strings.Repeat("a", 65) + `"}}`:                                 "",
	} {
		if got := graphErrorCode([]byte(body)); got != want {
			t.Errorf("graphErrorCode(%s) = %q, want %q", body, got, want)
		}
	}
}

func TestGraphLinkAllowed(t *testing.T) {
	const base = "https://graph.microsoft.com"
	for link, want := range map[string]bool{
		base + "/v1.0/me/transitiveMemberOf/microsoft.graph.group?$skiptoken=x": true,
		"https://graph.microsoft.com.evil.example/v1.0/me/transitiveMemberOf":   false,
		"https://graph.microsoft.comevil.example/v1.0/x":                        false,
		"https://evil.example/v1.0/x":                                           false,
		"https://user:pw@graph.microsoft.com/v1.0/x":                            false,
		"http://graph.microsoft.com/v1.0/x":                                     false,
		base:                                                                    false,
	} {
		if got := graphLinkAllowed(base, link); got != want {
			t.Errorf("graphLinkAllowed(%q) = %v, want %v", link, got, want)
		}
	}
}
