// Package server runs the portal build against the IF-6 fake
// (fakes.StartPortalAPI) for the Playwright flows in web/portal/e2e.
//
// It is a Go test so it can use the contract fake, and it runs only when
// ZERORAY_PORTAL_E2E_ADDR is set (playwright.config.ts does that):
//
//	ZERORAY_PORTAL_E2E_ADDR=127.0.0.1:4173 go test -run TestServePortalE2E -timeout 0 ./web/portal/e2e/server
//
// The front server on that address serves the embedded portal build with
// its real handler and headers, proxies /api/portal/v1/ to the fake, and
// plays the identity provider and an application host. The browser keeps a
// plain test cookie; the proxy turns it into the contract's
// __Host-zeroray-portal cookie, which a browser would not accept over
// plain HTTP. Each test picks a scenario with the e2e-scenario cookie, so
// tests in parallel do not share state.
package server

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	portal "github.com/zerorayhq/zeroray/web/portal"
)

const (
	idpCompany = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a71"
	idpPartner = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7f"

	appCRM     = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a72"
	appBastion = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a73"
	appFinance = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74"
	appPayroll = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75"
	appWiki    = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a76"
	appDesktop = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a77"

	sessionCookie  = "e2e-session"
	scenarioCookie = "e2e-scenario"
	portalCookie   = "__Host-zeroray-portal"
	sessionHeader  = "X-E2e-Session"
	scenarioHeader = "X-E2e-Scenario"
	publicIDPrefix = "0193a6f0-2c11-7d4e-8b9a-"
)

type session struct {
	scenario string
	idp      string
	pending  int
	launches []string
	loggedIn bool
	// forced is true for a session from a prompt=login login (FR-IDN-04).
	forced bool
	// requests are the session user's access requests, newest first
	// (requests_test.go); nil until first used.
	requests []map[string]any
}

type state struct {
	base     string
	mu       sync.Mutex
	sessions map[string]*session
	next     atomic.Int64
	channels channels
}

func (s *state) get(id string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[id]
}

func (s *state) loggedIn(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[id]
	return sess != nil && sess.loggedIn
}

func TestServePortalE2E(t *testing.T) {
	addr := os.Getenv("ZERORAY_PORTAL_E2E_ADDR")
	if addr == "" {
		t.Skip("ZERORAY_PORTAL_E2E_ADDR not set; started by the Playwright suite in web/portal")
	}
	if portal.Build() == nil {
		t.Fatal("no portal build embedded; run npm run build in web/portal first")
	}
	st := &state{base: "http://" + addr, sessions: map[string]*session{}, channels: channels{m: map[string]*channel{}}}
	fake := fakes.StartPortalAPI(t)
	program(fake, st)

	target, err := url.Parse(fake.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.ModifyResponse = func(resp *http.Response) error {
		// The fake answers completeLogin with the session ID in a header;
		// the browser gets the plain test cookie instead.
		if id := resp.Header.Get(sessionHeader); id != "" {
			resp.Header.Del(sessionHeader)
			resp.Header.Add("Set-Cookie", (&http.Cookie{Name: sessionCookie, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode}).String())
		}
		return nil
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/portal/v1/", func(w http.ResponseWriter, r *http.Request) {
		r2 := r.Clone(r.Context())
		r2.Header = r.Header.Clone()
		r2.Header.Del("Cookie")
		r2.Header.Del(sessionHeader)
		r2.Header.Del(scenarioHeader)
		if c, err := r.Cookie(scenarioCookie); err == nil {
			r2.Header.Set(scenarioHeader, c.Value)
		}
		if c, err := r.Cookie(sessionCookie); err == nil {
			if st.loggedIn(c.Value) {
				r2.Header.Set("Cookie", portalCookie+"="+c.Value)
				r2.Header.Set(sessionHeader, c.Value)
			}
		}
		proxy.ServeHTTP(w, r2)
	})
	// The identity provider: one page with a button back to the callback.
	mux.HandleFunc("/__idp/authorize", func(w http.ResponseWriter, r *http.Request) {
		cb := "/api/portal/v1/auth/callback?code=e2e-code&state=" + url.QueryEscape(r.URL.Query().Get("state"))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!doctype html><title>Test identity provider</title><h1>Test identity provider</h1><p id="idp">%s</p><p id="login-hint">%s</p><p id="prompt">%s</p><a id="continue" href="%s">Continue</a>`,
			html.EscapeString(r.URL.Query().Get("idp")), html.EscapeString(r.URL.Query().Get("login_hint")), html.EscapeString(r.URL.Query().Get("prompt")), html.EscapeString(cb))
	})
	mux.HandleFunc("/__idp/end-session", func(w http.ResponseWriter, r *http.Request) {
		// Like Keycloak and Entra ID: back to a registered post-logout URI
		// when the request names one (FR-IDN-06, the portal's /logged-out).
		if back := r.URL.Query().Get("post_logout_redirect_uri"); strings.HasPrefix(back, st.base+"/") {
			http.Redirect(w, r, back, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><title>Signed out at the identity provider</title><h1 id="idp-logged-out">Signed out at the identity provider</h1>`)
	})
	// An application host that accepted the handoff ticket.
	mux.HandleFunc("/__app/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!doctype html><title>Application</title><h1 id="app-home">%s</h1><p id="ticket">%s</p><p id="binding">%s</p>`,
			html.EscapeString(strings.TrimPrefix(r.URL.Path, "/__app/")), html.EscapeString(r.URL.Query().Get("ticket")), html.EscapeString(r.URL.Query().Get("binding")))
	})
	// Contract violations of the portal's requests, checked after each test.
	mux.HandleFunc("/__e2e/violations", func(w http.ResponseWriter, _ *http.Request) {
		var out []map[string]any
		for _, c := range fake.Calls() {
			// A request without the session cookie is how the portal learns
			// it has no session (401); that is not a contract violation.
			if len(c.Invalid) > 0 && (c.Status != http.StatusUnauthorized || !onlyMissingCookie(c.Invalid)) {
				out = append(out, map[string]any{"operation": c.Operation, "path": c.Request.Path, "invalid": c.Invalid})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"violations": out})
	})
	mux.HandleFunc("/__e2e/session", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		var s *session
		if err == nil {
			s = st.get(c.Value)
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if s == nil {
			_, _ = w.Write([]byte(`{"session":null}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"session": map[string]any{"idp": s.idp, "logged_in": s.loggedIn, "launches": append([]string{}, s.launches...)}})
	})
	// The IF-7 remote session channel and its test controls (remote_test.go).
	mux.HandleFunc("/remote/v1/connect", st.serveRemote)
	mux.HandleFunc("/__e2e/remote", st.serveRemoteControl)
	mux.HandleFunc("/__e2e/remote/", st.serveRemoteControl)
	mux.HandleFunc("/__e2e/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.Handle("/", portal.Handler())

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	t.Logf("portal e2e server on http://%s, fake Portal API on %s", addr, fake.URL)
	if err := srv.ListenAndServe(); err != nil {
		t.Fatal(err)
	}
}

func program(fake *fakes.REST, st *state) {
	providers := func(scenario string) []map[string]any {
		list := []map[string]any{{"id": idpCompany, "display_name": "Company login"}}
		if scenario == "two-idps" {
			list = append(list, map[string]any{"id": idpPartner, "display_name": "Partner login"})
		}
		return list
	}
	problem := func(status int, code, title string, extra map[string]any, header ...string) fakes.RESTResponse {
		body := map[string]any{"type": "urn:zeroray:problem:" + strings.ReplaceAll(code, "_", "-"), "title": title, "status": status, "code": code, "request_id": "req-e2e-" + code}
		for k, v := range extra {
			body[k] = v
		}
		h := http.Header{}
		for i := 0; i+1 < len(header); i += 2 {
			h.Set(header[i], header[i+1])
		}
		return fakes.RESTResponse{Status: status, Header: h, Body: body}
	}
	sessionOf := func(r *fakes.RESTRequest) (string, *session) {
		id := r.Header.Get(sessionHeader)
		return id, st.get(id)
	}

	fake.On("getLoginOptions", func(r *fakes.RESTRequest) fakes.RESTResponse {
		scenario := r.Header.Get(scenarioHeader)
		var routed any
		if hint := r.Query.Get("login_hint"); scenario == "two-idps" && strings.HasSuffix(hint, "@partner.example") {
			routed = idpPartner
		}
		return fakes.RESTResponse{Status: 200, Body: map[string]any{"providers": providers(scenario), "routed_idp": routed}}
	})
	fake.On("startLogin", func(r *fakes.RESTRequest) fakes.RESTResponse {
		idp := r.Query.Get("idp")
		if list := providers(r.Header.Get(scenarioHeader)); idp == "" && len(list) == 1 {
			// Like the data plane: the only provider is chosen without asking
			// (IF-6 /auth/start, #147); the denied page's prompt=login link
			// names no provider (FR-IDN-04).
			idp, _ = list[0]["id"].(string)
		}
		known := false
		for _, p := range providers(r.Header.Get(scenarioHeader)) {
			known = known || p["id"] == idp
		}
		if !known {
			return problem(400, "unknown_idp", "Unknown identity provider", nil)
		}
		// The state carries what auth/start received, so the callback can show
		// that return_to and binding came through (IF-6 startLogin, #146, #147).
		// prompt=login (FR-IDN-04) goes on to the provider like OIDC prompt.
		state := url.Values{"idp": {idp}, "return_to": {r.Query.Get("return_to")}, "binding": {r.Query.Get("binding")}, "prompt": {r.Query.Get("prompt")}}
		loc := st.base + "/__idp/authorize?idp=" + url.QueryEscape(idp) + "&login_hint=" + url.QueryEscape(r.Query.Get("login_hint")) +
			"&prompt=" + url.QueryEscape(r.Query.Get("prompt")) + "&state=" + url.QueryEscape(state.Encode())
		return fakes.RESTResponse{Status: 302, Header: http.Header{"Location": {loc}}}
	})
	fake.On("completeLogin", func(r *fakes.RESTRequest) fakes.RESTResponse {
		state, _ := url.ParseQuery(r.Query.Get("state"))
		idp, returnTo := state.Get("idp"), state.Get("return_to")
		if r.Query.Get("code") == "" {
			return fakes.RESTResponse{Status: 302, Header: http.Header{"Location": {st.base + "/error?code=login_failed&request_id=req-e2e-callback"}}}
		}
		id := fmt.Sprintf("%s%012d", publicIDPrefix, st.next.Add(1))
		st.mu.Lock()
		st.sessions[id] = &session{scenario: r.Header.Get(scenarioHeader), idp: idp, loggedIn: true, forced: state.Get("prompt") == "login"}
		st.mu.Unlock()
		next := st.base + "/"
		if strings.HasPrefix(returnTo, st.base+"/") {
			next = returnTo
			if b := state.Get("binding"); b != "" {
				u, err := url.Parse(returnTo)
				if err == nil {
					q := u.Query()
					q.Set("binding", b)
					u.RawQuery = q.Encode()
					next = u.String()
				}
			}
		}
		return fakes.RESTResponse{Status: 302, Header: http.Header{"Location": {next}, sessionHeader: {id}}}
	})
	fake.On("getMe", func(r *fakes.RESTRequest) fakes.RESTResponse {
		id, s := sessionOf(r)
		if s == nil {
			return problem(401, "unauthenticated", "Login required", nil)
		}
		name, email := "Alice Novak", "alice@example.com"
		if s.idp == idpPartner {
			name, email = "Bob Partner", "bob@partner.example"
		}
		return fakes.RESTResponse{Status: 200, Body: map[string]any{
			"user":       map[string]any{"id": "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a70", "display_name": name, "email": email, "idp_id": s.idp},
			"session":    map[string]any{"id": id, "created_at": "2026-11-23T07:58:00Z", "idle_expires_at": "2026-11-23T10:44:40Z", "expires_at": "2026-11-23T17:58:00Z", "amr": []string{"pwd", "otp"}},
			"csrf_token": "csrf-" + id,
		}}
	})
	fake.On("listApplications", func(r *fakes.RESTRequest) fakes.RESTResponse {
		_, s := sessionOf(r)
		if s == nil {
			return problem(401, "unauthenticated", "Login required", nil)
		}
		items := []map[string]any{}
		if s.scenario != "no-apps" {
			items = []map[string]any{
				{"id": appCRM, "name": "CRM", "description": "Sales CRM", "kind": "http", "url": "https://crm.access.example.com/", "recording": nil},
				{"id": appBastion, "name": "Ops bastion", "description": "", "kind": "remote", "protocol": "ssh", "url": nil,
					"recording": map[string]any{"mode": launchMode(appBastion, s.scenario), "notice": map[string]any{"en": "This session is recorded for audit purposes.", "de": "Diese Sitzung wird zu Prüfzwecken aufgezeichnet."}}},
				{"id": appFinance, "name": "Finance", "description": "Ledger and invoices", "kind": "http", "url": "https://finance.access.example.com/", "recording": nil},
				{"id": appPayroll, "name": "Payroll", "description": "Needs approval", "kind": "http", "url": "https://payroll.access.example.com/", "recording": nil},
				{"id": appDesktop, "name": "Design desktop", "description": "Workstation with prompted sign-in", "kind": "remote", "protocol": "rdp", "url": nil, "recording": nil},
				// Open through an approved access request (FR-POL-08, ADR-0069).
				{"id": appWiki, "name": "Wiki", "description": "Team knowledge base", "kind": "http", "url": "https://wiki.access.example.com/", "recording": nil, "temporary_access_until": wikiAccessUntil},
			}
		}
		return fakes.RESTResponse{Status: 200, Body: map[string]any{"items": items}}
	})
	fake.On("launchApplication", func(r *fakes.RESTRequest) fakes.RESTResponse {
		id, s := sessionOf(r)
		if s == nil {
			return problem(401, "unauthenticated", "Login required", nil)
		}
		if r.Header.Get("X-Zeroray-Csrf") != "csrf-"+id {
			return problem(403, "csrf_token_invalid", "CSRF token invalid", nil)
		}
		app := r.PathParams["id"]
		st.mu.Lock()
		s.launches = append(s.launches, app)
		st.mu.Unlock()
		var body struct {
			Ack bool `json:"recording_notice_acknowledged"`
		}
		_ = r.Decode(&body)
		handoff := func(name string) fakes.RESTResponse {
			return fakes.RESTResponse{Status: 200, Body: map[string]any{"kind": "http", "url": st.base + "/__app/" + name + "?ticket=e2e-ticket", "expires_at": "2026-11-23T10:16:00Z"}}
		}
		switch app {
		case appCRM, appWiki:
			return handoff(map[string]string{appCRM: "crm", appWiki: "wiki"}[app])
		case appFinance:
			// Scenario second-factor (FR-IDN-04): Finance needs a second
			// factor, which only a prompt=login login provides.
			if s.scenario == "second-factor" {
				if s.forced {
					return handoff("finance")
				}
				return problem(403, "access_denied", "Access denied", map[string]any{"reason": "second_factor_required"})
			}
			return problem(403, "access_denied", "Access denied", map[string]any{"reason": "policy_denied"})
		case appPayroll:
			st.mu.Lock()
			s.pending++
			n := s.pending
			st.mu.Unlock()
			if n <= 2 {
				return problem(403, "access_pending", "Waiting for an external check", map[string]any{"reason": "pending", "retry_after_seconds": 1}, "Retry-After", "1")
			}
			return handoff("payroll")
		case appBastion:
			if !body.Ack {
				return problem(422, "recording_notice_required", "Recording notice not acknowledged", nil)
			}
			notice := "This session is recorded for audit purposes."
			if strings.HasPrefix(r.Header.Get("Accept-Language"), "de") {
				notice = "Diese Sitzung wird zu Prüfzwecken aufgezeichnet."
			}
			return fakes.RESTResponse{Status: 200, Body: map[string]any{"kind": "remote", "expires_at": "2026-11-23T10:16:00Z",
				"remote": remoteLaunch(st.base, appBastion, "ssh", launchMode(appBastion, s.scenario), notice, false)}}
		case appDesktop:
			return fakes.RESTResponse{Status: 200, Body: map[string]any{"kind": "remote", "expires_at": "2026-11-23T10:16:00Z",
				"remote": remoteLaunch(st.base, appDesktop, "rdp", launchMode(appDesktop, s.scenario), nil, true)}}
		}
		return problem(404, "not_found", "Not found", nil)
	})
	programAccessRequests(fake, st, problem, sessionOf)
	fake.On("logout", func(r *fakes.RESTRequest) fakes.RESTResponse {
		id, s := sessionOf(r)
		if s == nil {
			return problem(401, "unauthenticated", "Login required", nil)
		}
		if r.Header.Get("X-Zeroray-Csrf") != "csrf-"+id {
			return problem(403, "csrf_token_invalid", "CSRF token invalid", nil)
		}
		st.mu.Lock()
		s.loggedIn = false
		st.mu.Unlock()
		var redirect any
		switch s.scenario {
		case "two-idps":
			redirect = st.base + "/__idp/end-session"
		case "idp-logout":
			// The end-session URL as the control plane builds it once it
			// returns to the portal's signed-out page (FR-IDN-06).
			redirect = st.base + "/__idp/end-session?client_id=portal&post_logout_redirect_uri=" + url.QueryEscape(st.base+"/logged-out")
		}
		return fakes.RESTResponse{Status: 200, Body: map[string]any{"redirect_url": redirect}}
	})
}

func onlyMissingCookie(invalid []string) bool {
	for _, msg := range invalid {
		if !strings.Contains(msg, portalCookie) || !strings.Contains(msg, "not found in cookies") {
			return false
		}
	}
	return true
}
