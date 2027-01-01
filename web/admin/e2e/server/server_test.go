// Package server runs the admin UI build against a stateful fake of the
// IF-1 Admin API (fakes.StartAdminAPI) for the Playwright suite in
// web/admin/e2e (WS7 acceptance criteria).
//
// It is a Go test so it can use the contract fake, and it runs only when
// ZERORAY_ADMIN_E2E_ADDR is set (playwright.config.ts does that):
//
//	ZERORAY_ADMIN_E2E_ADDR=127.0.0.1:4174 go test -run TestServeAdminE2E -timeout 0 ./web/admin/e2e/server
//
// The front server serves the embedded admin build with its real handler
// and headers and proxies /api/admin/v1/ to the fake, which validates every
// request and response against the contract. On top of the fake, this file
// keeps an in-memory store per test ("world", chosen with the e2e-world
// cookie) seeded from the contract examples, so create, update and delete
// are visible on the next read, with ETag and If-Match (412) and the role
// matrix of x-zeroray-roles (403). The browser keeps plain test cookies;
// the proxy turns them into the contract's __Host-zeroray-admin cookie,
// which a browser would not accept over plain HTTP.
package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pb33f/libopenapi/datamodel/high/base"

	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/oas"
	admin "github.com/zerorayhq/zeroray/web/admin"
)

const (
	worldCookie  = "e2e-world"
	roleCookie   = "e2e-role"
	adminCookie  = "__Host-zeroray-admin"
	worldHeader  = "X-E2e-World"
	roleHeader   = "X-E2e-Role"
	loginHeader  = "X-E2e-Login"
	logoutHeader = "X-E2e-Logout"
	apiBase      = "/api/admin/v1"

	breakGlassUser     = "breakglass"
	breakGlassPassword = "e2e-break-glass-password"
	breakGlassTOTP     = "123456"
)

// roleNames are the admin roles the test identity provider offers; Access
// Approver is the fourth role of ADR-0069 (priority L).
var roleNames = []string{"System Administrator", "Policy Administrator", "Auditor", "Access Approver"}

// principalID is the user ID of the e2e principal with a role.
func principalID(role string) string {
	return "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a9" + strconv.Itoa(slices.Index(roleNames, role))
}

type item = map[string]any

// collection is one IF-1 resource collection with its CRUD operations.
type collection struct {
	name                           string
	list, create, get, update, del string
	items                          []item
}

// world is the state of one test.
type world struct {
	colls    map[string]*collection
	settings item
	versions map[string][]item
	seq      int
	replays  int
	exports  int
	// tokens maps a replay token to the recording it was issued for.
	tokens map[string]string
	// failNext holds a problem the next call of an operation answers with
	// (POST /__e2e/fail/<operationId>), for error paths the store cannot
	// reach, such as a missing person identifier (ADR-0069).
	failNext map[string]item
	// pageSize caps the page size of every list (POST /__e2e/page-size), so
	// a few seeded rows span several pages.
	pageSize int
	// personKeyMissing makes the principals' sign-in carry no person
	// identifier (POST /__e2e/person-key-missing, ADR-0069 decision 5).
	personKeyMissing bool
	// caFingerprints are the CA fingerprints the control plane records on
	// every new enrollment token (ADR-0094); empty stands for a control plane
	// older than ADR-0094, whose tokens have none
	// (POST /__e2e/ca-fingerprints {"fingerprints":[]}).
	caFingerprints []string
}

// defaultCAFingerprints are the roots of a publish window: the root that
// signs, then the published one (IF-1 EnrollmentToken.ca_fingerprints).
var defaultCAFingerprints = []string{
	"3f0c9a1b5e7d2c4a6f8e0b1d3c5a7e9f2b4d6c8a0e1f3a5c7e9b1d3f5a7c9e0b",
	"8d2e4f6a0b1c3d5e7f9a1b3c5d7e9f0a2b4c6d8e0f1a3b5c7d9e1f3a5b7c9d0e",
}

type server struct {
	doc       *oas.Document
	mu        sync.Mutex
	worlds    map[string]*world
	byColl    map[string]*collection // templates: operation names, seed items
	schemas   map[string]*base.Schema
	templates map[string]item
	recording []byte
}

func TestServeAdminE2E(t *testing.T) {
	addr := os.Getenv("ZERORAY_ADMIN_E2E_ADDR")
	if addr == "" {
		t.Skip("ZERORAY_ADMIN_E2E_ADDR not set; started by the Playwright suite in web/admin")
	}
	if admin.Build() == nil {
		t.Fatal("no admin build embedded; run npm run build in web/admin first")
	}
	doc, err := oas.Load(oas.Admin)
	if err != nil {
		t.Fatal(err)
	}
	s := &server{doc: doc, worlds: map[string]*world{}, byColl: map[string]*collection{}, schemas: map[string]*base.Schema{}, templates: map[string]item{}}
	s.recording = readRecording(t, "ssh-sample.guac")
	s.discover(t)
	fake := fakes.StartAdminAPI(t)
	for _, op := range doc.Operations {
		fake.On(op.ID, s.guard(op, s.handler(op)))
	}

	target, err := url.Parse(fake.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.ModifyResponse = func(resp *http.Response) error {
		// The fake signals login and logout with headers; the browser gets
		// the plain role cookie instead of the session cookie.
		if role := resp.Header.Get(loginHeader); role != "" {
			resp.Header.Del(loginHeader)
			resp.Header.Add("Set-Cookie", (&http.Cookie{Name: roleCookie, Value: url.QueryEscape(role), Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode}).String())
		}
		if resp.Header.Get(logoutHeader) != "" {
			resp.Header.Del(logoutHeader)
			resp.Header.Add("Set-Cookie", (&http.Cookie{Name: roleCookie, Value: "", Path: "/", MaxAge: -1}).String())
		}
		return nil
	}

	mux := http.NewServeMux()
	mux.HandleFunc(apiBase+"/", func(w http.ResponseWriter, r *http.Request) {
		r2 := r.Clone(r.Context())
		r2.Header = r.Header.Clone()
		r2.Header.Del("Cookie")
		r2.Header.Del(worldHeader)
		r2.Header.Del(roleHeader)
		worldID := cookie(r, worldCookie)
		if worldID == "" {
			worldID = "default"
		}
		r2.Header.Set(worldHeader, worldID)
		if role := cookie(r, roleCookie); slices.Contains(roleNames, role) {
			r2.Header.Set("Cookie", adminCookie+"="+url.QueryEscape(worldID))
			r2.Header.Set(roleHeader, role)
		}
		proxy.ServeHTTP(w, r2)
	})
	// The identity provider: one page per role with a link back to the
	// callback; the code names the role.
	mux.HandleFunc("/__idp/authorize", func(w http.ResponseWriter, r *http.Request) {
		state := r.URL.Query().Get("state")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var links strings.Builder
		for i, role := range roleNames {
			cb := apiBase + "/auth/callback?code=" + url.QueryEscape(fmt.Sprintf("role-%d", i)) + "&state=" + url.QueryEscape(state)
			fmt.Fprintf(&links, `<li><a href="%s">%s</a></li>`, html.EscapeString(cb), html.EscapeString(role))
		}
		cb := apiBase + "/auth/callback?error=access_denied&state=" + url.QueryEscape(state)
		fmt.Fprintf(&links, `<li><a href="%s">Cancel</a></li>`, html.EscapeString(cb))
		_, _ = fmt.Fprintf(w, `<!doctype html><title>Test identity provider</title><h1>Test identity provider</h1><p id="idp">%s</p><ul>%s</ul>`,
			html.EscapeString(r.URL.Query().Get("idp")), links.String())
	})
	// Contract violations of this world's requests and responses.
	mux.HandleFunc("/__e2e/violations", func(w http.ResponseWriter, r *http.Request) {
		worldID := cookie(r, worldCookie)
		out := []map[string]any{}
		for _, c := range fake.Calls() {
			if c.Request.Header.Get(worldHeader) != worldID {
				continue
			}
			// A request without the session cookie is how the UI learns it
			// has no session (401); that is not a contract violation.
			if len(c.Invalid) > 0 && (c.Status != http.StatusUnauthorized || !onlyMissingCookie(c.Invalid)) {
				out = append(out, map[string]any{"operation": c.Operation, "path": c.Request.Path, "invalid": c.Invalid})
			}
			if c.Status == http.StatusInternalServerError {
				out = append(out, map[string]any{"operation": c.Operation, "path": c.Request.Path, "invalid": []string{"fake response violates the contract (see go test output)"}})
			}
		}
		writeJSON(w, map[string]any{"violations": out})
	})
	// The store of this world, for assertions after UI actions.
	mux.HandleFunc("/__e2e/store/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/__e2e/store/")
		s.mu.Lock()
		defer s.mu.Unlock()
		wd := s.world(cookie(r, worldCookie))
		switch {
		case name == "settings":
			writeJSON(w, wd.settings)
		case name == "counters":
			writeJSON(w, map[string]int{"replays": wd.replays, "exports": wd.exports})
		case wd.colls[name] != nil:
			writeJSON(w, map[string]any{"items": wd.colls[name].items})
		default:
			http.NotFound(w, r)
		}
	})
	// A concurrent change by another administrator: POST a merge patch to
	// /__e2e/change/<collection>/<id> (or /__e2e/change/settings). The
	// resource gets a new ETag, so the UI's next write answers 412.
	mux.HandleFunc("/__e2e/change/", func(w http.ResponseWriter, r *http.Request) {
		var patch item
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/__e2e/change/"), "/")
		s.mu.Lock()
		defer s.mu.Unlock()
		wd := s.world(cookie(r, worldCookie))
		if parts[0] == "settings" {
			wd.settings = s.patched(wd, "settings", wd.settings, patch)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		c := wd.colls[parts[0]]
		if c == nil || len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		i := find(c, parts[1])
		if i < 0 {
			http.NotFound(w, r)
			return
		}
		c.items[i] = s.patched(wd, c.name, c.items[i], patch)
		w.WriteHeader(http.StatusNoContent)
	})
	// The next call of an operation in this world answers with a problem:
	// POST /__e2e/fail/<operationId> {"status":403,"type":"forbidden","code":"person_key_missing","detail":"..."}.
	mux.HandleFunc("/__e2e/fail/", func(w http.ResponseWriter, r *http.Request) {
		var p item
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		opID := strings.TrimPrefix(r.URL.Path, "/__e2e/fail/")
		if _, ok := doc.Operation(opID); !ok {
			http.NotFound(w, r)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.world(cookie(r, worldCookie)).failNext[opID] = p
		w.WriteHeader(http.StatusNoContent)
	})
	// New enrollment tokens in this world record these CA fingerprints, or
	// none for an empty list (a control plane older than ADR-0094):
	// POST /__e2e/ca-fingerprints {"fingerprints":["<hex SHA-256>"]}.
	mux.HandleFunc("/__e2e/ca-fingerprints", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Fingerprints []string `json:"fingerprints"`
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil || len(b.Fingerprints) > 2 {
			http.Error(w, "fingerprints must be a list of at most two values", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.world(cookie(r, worldCookie)).caFingerprints = b.Fingerprints
		w.WriteHeader(http.StatusNoContent)
	})
	// Lists in this world answer at most this many rows per page:
	// POST /__e2e/page-size {"limit":1}.
	mux.HandleFunc("/__e2e/page-size", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Limit int `json:"limit"`
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.Limit < 0 {
			http.Error(w, "limit must be a non-negative number", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.world(cookie(r, worldCookie)).pageSize = b.Limit
		w.WriteHeader(http.StatusNoContent)
	})
	// More pending access requests in this world, created before the seeded
	// ones with later deadlines: POST /__e2e/seed/pending-requests {"count":25}.
	mux.HandleFunc("/__e2e/seed/pending-requests", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Count int `json:"count"`
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.Count < 1 || b.Count > 2000 {
			http.Error(w, "count must be from 1 to 2000", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		seedPendingRequests(s.world(cookie(r, worldCookie)), b.Count, time.Now().UTC())
		w.WriteHeader(http.StatusNoContent)
	})
	// Another identity provider in this world (approver identity provider
	// rule, ADR-0069 decision 5, amendment #147):
	// POST /__e2e/seed/identity-provider {"id":"...","display_name":"...","enabled":true,"admin_client":true}.
	mux.HandleFunc("/__e2e/seed/identity-provider", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			ID          string `json:"id"`
			DisplayName string `json:"display_name"`
			Enabled     bool   `json:"enabled"`
			AdminClient bool   `json:"admin_client"`
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.ID == "" || b.DisplayName == "" {
			http.Error(w, "id and display_name are required", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		wd := s.world(cookie(r, worldCookie))
		if find(wd.colls["identity-providers"], b.ID) >= 0 {
			http.Error(w, "identity provider exists", http.StatusConflict)
			return
		}
		s.seedIdentityProvider(wd, b.ID, b.DisplayName, b.Enabled, b.AdminClient)
		w.WriteHeader(http.StatusNoContent)
	})
	// Marks an application, policy or ray group of this world as managed by
	// an external tool (ADR-0085 decision 8), the first of the collection
	// when id is empty; answers {"id":"...","name":"..."}:
	// POST /__e2e/seed/managed-by {"collection":"applications","id":"","managed_by":{"tool":"...","id":"..."}}.
	mux.HandleFunc("/__e2e/seed/managed-by", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Collection string `json:"collection"`
			ID         string `json:"id"`
			ManagedBy  item   `json:"managed_by"`
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil || !slices.Contains([]string{"applications", "policies", "ray-groups"}, b.Collection) || str(b.ManagedBy["tool"]) == "" {
			http.Error(w, "collection (applications, policies or ray-groups) and managed_by.tool are required", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		c := s.world(cookie(r, worldCookie)).colls[b.Collection]
		i := 0
		if b.ID != "" {
			i = find(c, b.ID)
		}
		if i < 0 || i >= len(c.items) {
			http.Error(w, "no such item", http.StatusNotFound)
			return
		}
		c.items[i]["managed_by"] = b.ManagedBy
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(item{"id": c.items[i]["id"], "name": c.items[i]["name"]})
	})
	// The principals of this world sign in without a person identifier
	// (ADR-0069 decision 5): POST /__e2e/person-key-missing.
	mux.HandleFunc("/__e2e/person-key-missing", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.world(cookie(r, worldCookie)).personKeyMissing = true
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/__e2e/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.Handle("/", admin.Handler())

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	t.Logf("admin e2e server on http://%s, fake Admin API on %s", addr, fake.URL)
	if err := srv.ListenAndServe(); err != nil {
		t.Fatal(err)
	}
}

var (
	collPath = regexp.MustCompile(`^/([a-z-]+)$`)
	itemPath = regexp.MustCompile(`^/([a-z-]+)/\{id\}$`)
)

// discover finds the CRUD collections of the contract, their resource
// schemas and examples.
func (s *server) discover(t *testing.T) {
	for _, op := range s.doc.Operations {
		var name string
		if m := collPath.FindStringSubmatch(op.Path); m != nil {
			name = m[1]
		} else if m := itemPath.FindStringSubmatch(op.Path); m != nil {
			name = m[1]
		} else {
			continue
		}
		if name == "me" || name == "dashboard" || name == "settings" {
			continue
		}
		c := s.byColl[name]
		if c == nil {
			c = &collection{name: name}
			s.byColl[name] = c
		}
		single := strings.HasSuffix(op.Path, "{id}")
		switch {
		case op.Method == http.MethodGet && !single:
			c.list = op.ID
			if ex := example(op); ex != nil {
				for _, it := range ex["items"].([]any) {
					c.items = append(c.items, it.(item))
				}
			}
		case op.Method == http.MethodPost && !single:
			c.create = op.ID
		case op.Method == http.MethodGet:
			c.get = op.ID
			s.schemas[name] = responseSchema(op)
			s.templates[name] = example(op)
			if ex := example(op); ex != nil && find(c, str(ex["id"])) < 0 {
				c.items = append(c.items, ex)
			}
		case op.Method == http.MethodPatch:
			c.update = op.ID
		case op.Method == http.MethodDelete:
			c.del = op.ID
		}
	}
	for name, c := range s.byColl {
		if c.get == "" || c.list == "" {
			t.Fatalf("collection %s lacks list or get", name)
		}
	}
	settings, _ := s.doc.Operation("getSettings")
	s.schemas["settings"] = responseSchema(settings)
	s.templates["settings"] = example(settings)
}

// world returns the store of a test, seeded on first use. Callers hold mu.
func (s *server) world(id string) *world {
	if w := s.worlds[id]; w != nil {
		return w
	}
	w := &world{colls: map[string]*collection{}, versions: map[string][]item{}, tokens: map[string]string{}, failNext: map[string]item{}, caFingerprints: defaultCAFingerprints}
	for name, c := range s.byColl {
		cc := *c
		cc.items = clone(c.items).([]item)
		for _, it := range cc.items {
			if s.hasProperty(name, "etag") {
				it["etag"] = `"seed"`
			}
		}
		w.colls[name] = &cc
	}
	w.settings = clone(s.templates["settings"]).(item)
	w.settings["etag"] = `"seed"`
	for _, p := range w.colls["policies"].items {
		w.versions[str(p["id"])] = []item{{"version": p["version"], "document": clone(p["document"]), "created_at": p["updated_at"], "created_by": "Seed"}}
	}
	seedTimeLimitedAccess(w, time.Now().UTC())
	s.worlds[id] = w
	return w
}

func (s *server) guard(op *oas.Operation, h fakes.RESTHandler) fakes.RESTHandler {
	var allowed []string
	if node, ok := op.Op.Extensions.Get("x-zeroray-roles"); ok && node != nil {
		_ = node.Decode(&allowed)
	}
	return func(r *fakes.RESTRequest) fakes.RESTResponse {
		if len(allowed) > 0 && !slices.Contains(allowed, r.Header.Get(roleHeader)) {
			return problem(http.StatusForbidden, "forbidden", "Your role does not allow this operation.")
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if wd := s.w(r); wd.failNext[op.ID] != nil {
			p := wd.failNext[op.ID]
			delete(wd.failNext, op.ID)
			status := int(num(p["status"]))
			return problemCode(status, str(p["type"]), str(p["code"]), str(p["detail"]))
		}
		return h(r)
	}
}

// handler returns the store-backed handler of an operation.
func (s *server) handler(op *oas.Operation) fakes.RESTHandler {
	for name, c := range s.byColl {
		switch op.ID {
		case c.list:
			return func(r *fakes.RESTRequest) fakes.RESTResponse { return s.list(s.w(r), name, r) }
		case c.get:
			return func(r *fakes.RESTRequest) fakes.RESTResponse {
				wd := s.w(r)
				it, resp := s.lookup(wd, name, r)
				if it == nil {
					return resp
				}
				return s.ok(http.StatusOK, s.view(wd, name, it, r.Header.Get(roleHeader)))
			}
		case c.create:
			return func(r *fakes.RESTRequest) fakes.RESTResponse { return s.createItem(s.w(r), name, op, r) }
		case c.update:
			return func(r *fakes.RESTRequest) fakes.RESTResponse { return s.updateItem(s.w(r), name, r) }
		case c.del:
			return func(r *fakes.RESTRequest) fakes.RESTResponse { return s.deleteItem(s.w(r), name, r) }
		}
	}
	switch op.ID {
	case "getCurrentPrincipal":
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			role := r.Header.Get(roleHeader)
			short := strings.ToLower(strings.Fields(role)[0])
			return s.ok(http.StatusOK, item{
				"type": "admin_user", "id": principalID(role),
				"display_name": "E2E " + role, "email": short + "@example.com", "idp_id": "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a71",
				"roles": []string{role}, "csrf_token": "e2e-csrf-" + base64.RawURLEncoding.EncodeToString([]byte(r.Header.Get(worldHeader))),
				"session_expires_at": time.Now().Add(8 * time.Hour).UTC().Format(time.RFC3339),
			})
		}
	case "startAdminLogin":
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			state := url.QueryEscape(r.Query.Get("return_to"))
			return redirect("/__idp/authorize?idp=" + url.QueryEscape(r.Query.Get("idp")) + "&state=" + state)
		}
	case "completeAdminLogin":
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			back := r.Query.Get("state")
			if !strings.HasPrefix(back, "/") || strings.HasPrefix(back, "//") {
				back = "/"
			}
			code := strings.TrimPrefix(r.Query.Get("code"), "role-")
			i, err := strconv.Atoi(code)
			if r.Query.Get("error") != "" || err != nil || i < 0 || i >= len(roleNames) {
				// The query of the control plane for a browser navigation (#395).
				return redirect("/login?login_error=login_failed&request_id=fake-request-1")
			}
			resp := redirect(back)
			resp.Header.Set(loginHeader, roleNames[i])
			return resp
		}
	case "breakGlassLogin":
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			var b struct {
				Username string `json:"username"`
				Password string `json:"password"`
				TOTP     string `json:"totp_code"`
			}
			_ = r.Decode(&b)
			if b.Username != breakGlassUser || b.Password != breakGlassPassword || b.TOTP != breakGlassTOTP {
				return problem(http.StatusUnauthorized, "unauthenticated", "Sign-in failed.")
			}
			return fakes.RESTResponse{Status: http.StatusNoContent, Header: http.Header{loginHeader: {roleNames[0]}}}
		}
	case "adminLogout":
		return func(*fakes.RESTRequest) fakes.RESTResponse {
			return fakes.RESTResponse{Status: http.StatusNoContent, Header: http.Header{logoutHeader: {"1"}}}
		}
	case "getSettings":
		return func(r *fakes.RESTRequest) fakes.RESTResponse { return s.ok(http.StatusOK, s.w(r).settings) }
	case "updateSettings":
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			wd := s.w(r)
			if resp, bad := precondition(r, wd.settings); bad {
				return resp
			}
			var patch item
			if err := r.Decode(&patch); err != nil {
				return problem(http.StatusBadRequest, "invalid-argument", err.Error())
			}
			// The approver identity provider must exist; null clears it (ADR-0069 decision 5).
			if id, ok := obj(patch["policy"])["access_approver_idp_id"].(string); ok && find(wd.colls["identity-providers"], id) < 0 {
				out := problemCode(http.StatusUnprocessableEntity, "validation-failed", "validation_failed", "The approver identity provider does not exist.")
				out.Body.(item)["errors"] = []any{item{"pointer": "/policy/access_approver_idp_id", "detail": "names no identity provider"}}
				return out
			}
			wd.settings = s.patched(wd, "settings", wd.settings, patch)
			return s.ok(http.StatusOK, wd.settings)
		}
	case "assignApplicationPolicy":
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			wd := s.w(r)
			it, resp := s.lookup(wd, "applications", r)
			if it == nil {
				return resp
			}
			if resp, bad := precondition(r, it); bad {
				return resp
			}
			var b struct {
				PolicyID *string `json:"policy_id"`
			}
			_ = r.Decode(&b)
			if b.PolicyID != nil {
				p := find(wd.colls["policies"], *b.PolicyID)
				if p < 0 || wd.colls["policies"].items[p]["kind"] != "policy" {
					return problem(http.StatusUnprocessableEntity, "validation-failed", "Only an existing policy of kind policy can be assigned.")
				}
			}
			next := s.replace(wd, "applications", it, item{})
			if b.PolicyID == nil {
				next["policy_id"] = nil
			} else {
				next["policy_id"] = *b.PolicyID
			}
			return s.ok(http.StatusOK, next)
		}
	case "listPolicyVersions":
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			wd := s.w(r)
			it, resp := s.lookup(wd, "policies", r)
			if it == nil {
				return resp
			}
			v := slices.Clone(wd.versions[str(it["id"])])
			slices.Reverse(v)
			return s.ok(http.StatusOK, item{"items": v, "next_cursor": nil})
		}
	case "getPolicyVersion":
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			wd := s.w(r)
			it, resp := s.lookup(wd, "policies", r)
			if it == nil {
				return resp
			}
			for _, v := range wd.versions[str(it["id"])] {
				if fmt.Sprint(v["version"]) == r.PathParams["version"] {
					return s.ok(http.StatusOK, v)
				}
			}
			return problem(http.StatusNotFound, "not-found", "No such version.")
		}
	case "revokeRay":
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			return s.action(s.w(r), "rays", r, http.StatusOK, item{"state": "revoked"})
		}
	case "renewCertificate":
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			return s.action(s.w(r), "certificates", r, http.StatusAccepted, item{"status": "pending"})
		}
	case "terminateSession":
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			now := time.Now().UTC().Format(time.RFC3339)
			return s.action(s.w(r), "sessions", r, http.StatusOK, item{"ended_at": now, "ended_reason": "terminated"})
		}
	case "approveAccessRequest":
		return func(r *fakes.RESTRequest) fakes.RESTResponse { return s.decideAccessRequest(s.w(r), r, true) }
	case "rejectAccessRequest":
		return func(r *fakes.RESTRequest) fakes.RESTResponse { return s.decideAccessRequest(s.w(r), r, false) }
	case "revokeTemporaryGrant":
		return func(r *fakes.RESTRequest) fakes.RESTResponse { return s.revokeTemporaryGrant(s.w(r), r) }
	case "evaluatePolicy":
		return func(r *fakes.RESTRequest) fakes.RESTResponse { return evaluate(op, r) }
	case "startRecordingReplay":
		// The audited start of a playback (FR-REC-04): counts the replay and
		// issues a token bound to the recording.
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			wd := s.w(r)
			it, resp := s.lookup(wd, "recordings", r)
			if it == nil {
				return resp
			}
			wd.replays++
			wd.seq++
			token := fmt.Sprintf("e2e_replay_token_%026d", wd.seq)
			wd.tokens[token] = str(it["id"])
			return fakes.RESTResponse{Status: http.StatusCreated, Body: item{
				"replay_id":  fmt.Sprintf("0193b000-0000-7000-8000-%012d", wd.seq),
				"token":      token,
				"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			}}
		}
	case "replayRecording":
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			wd := s.w(r)
			it, resp := s.lookup(wd, "recordings", r)
			if it == nil {
				return resp
			}
			if wd.tokens[r.Header.Get("Zeroray-Replay-Token")] != str(it["id"]) {
				return problem(http.StatusForbidden, "replay-token-invalid", "The replay token is missing, unknown or for another recording.")
			}
			return fakes.RESTResponse{Status: http.StatusOK, ContentType: "application/octet-stream", Header: http.Header{"Accept-Ranges": {"bytes"}}, Body: s.recording}
		}
	case "exportRecording":
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			wd := s.w(r)
			it, resp := s.lookup(wd, "recordings", r)
			if it == nil {
				return resp
			}
			wd.exports++
			h := http.Header{"Content-Disposition": {fmt.Sprintf(`attachment; filename="%s.guac"`, str(it["id"]))}}
			return fakes.RESTResponse{Status: http.StatusOK, ContentType: "application/octet-stream", Header: h, Body: s.recording}
		}
	}
	return func(*fakes.RESTRequest) fakes.RESTResponse { return exampleResponse(op) }
}

func (s *server) w(r *fakes.RESTRequest) *world { return s.world(r.Header.Get(worldHeader)) }

// list filters by the query parameters that name a field of the resource,
// by q (name or display name), from and to (time), and paginates.
func (s *server) list(wd *world, name string, r *fakes.RESTRequest) fakes.RESTResponse {
	out := []item{}
	role := r.Header.Get(roleHeader)
	for _, it := range wd.colls[name].items {
		v := s.view(wd, name, it, role)
		if matches(v, r.Query) {
			out = append(out, v)
		}
	}
	if name == "access-requests" {
		sortNewestFirst(out)
	}
	limit, _ := strconv.Atoi(r.Query.Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	if wd.pageSize > 0 {
		limit = min(limit, wd.pageSize)
	}
	start := 0
	if c := r.Query.Get("cursor"); c != "" {
		b, _ := base64.RawURLEncoding.DecodeString(c)
		start, _ = strconv.Atoi(string(b))
	}
	start = min(start, len(out))
	end := min(start+limit, len(out))
	var next any
	if end < len(out) {
		next = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
	}
	body := item{"items": out[start:end], "next_cursor": next}
	if name == "access-requests" {
		// The badge count: pending requests in the installation, whatever the filters (ADR-0069).
		pending := 0
		for _, it := range wd.colls[name].items {
			if s.view(wd, name, it, role)["status"] == "pending" {
				pending++
			}
		}
		body["pending_count"] = pending
		// Why the caller can decide nothing (ADR-0069 decision 5, amendment #147).
		if reason := decisionsBlocked(wd, role); reason != "" {
			body["decisions_blocked_reason"] = reason
		} else {
			body["decisions_blocked_reason"] = nil
		}
	}
	return s.ok(http.StatusOK, body)
}

func matches(it item, q url.Values) bool {
	for key, vals := range q {
		v := vals[0]
		switch key {
		case "cursor", "limit":
		case "q":
			text := strings.ToLower(str(it["name"]) + " " + str(it["display_name"]))
			if !strings.Contains(text, strings.ToLower(v)) {
				return false
			}
		case "from", "to":
			at := firstTime(it)
			ref, err := time.Parse(time.RFC3339, v)
			if at.IsZero() || err != nil {
				continue
			}
			if (key == "from" && at.Before(ref)) || (key == "to" && at.After(ref)) {
				return false
			}
		default:
			field, ok := lookupField(it, key)
			if ok && fmt.Sprint(field) != v {
				return false
			}
		}
	}
	return true
}

// lookupField finds a filter field directly or in a nested object (for
// example user_id in recording.user.id).
func lookupField(it item, key string) (any, bool) {
	if v, ok := it[key]; ok {
		return v, true
	}
	if base, found := strings.CutSuffix(key, "_id"); found {
		if m, ok := it[base].(map[string]any); ok {
			v, ok := m["id"]
			return v, ok
		}
	}
	return nil, false
}

func firstTime(it item) time.Time {
	for _, k := range []string{"time", "occurred_at", "started_at", "created_at"} {
		if t, err := time.Parse(time.RFC3339, str(it[k])); err == nil {
			return t
		}
	}
	return time.Time{}
}

func (s *server) lookup(wd *world, name string, r *fakes.RESTRequest) (item, fakes.RESTResponse) {
	c := wd.colls[name]
	i := find(c, r.PathParams["id"])
	if i < 0 {
		return nil, problem(http.StatusNotFound, "not-found", "No such resource.")
	}
	return c.items[i], fakes.RESTResponse{}
}

// view adds computed fields: a policy's used_by lists the applications
// assigned to it and the policies whose document references it; access
// requests and temporary grants get their derived status and the caller's
// allowed_actions (ADR-0069).
func (s *server) view(wd *world, name string, it item, role string) item {
	switch name {
	case "access-requests", "temporary-grants":
		return accessView(name, it, role, decisionsBlocked(wd, role), time.Now())
	case "policies":
	default:
		return it
	}
	out := clone(it).(item)
	id := str(it["id"])
	apps, pols := []any{}, []any{}
	for _, a := range wd.colls["applications"].items {
		if str(a["policy_id"]) == id {
			apps = append(apps, a["id"])
		}
	}
	for _, p := range wd.colls["policies"].items {
		if str(p["id"]) != id && slices.Contains(refs(p["document"]), id) {
			pols = append(pols, p["id"])
		}
	}
	out["used_by"] = item{"applications": apps, "policies": pols}
	return out
}

// refs lists the sub-policy IDs referenced anywhere in a policy document.
func refs(v any) []string {
	var out []string
	switch x := v.(type) {
	case map[string]any:
		if r, ok := x["ref"].(string); ok {
			out = append(out, r)
		}
		for _, e := range x {
			out = append(out, refs(e)...)
		}
	case []any:
		for _, e := range x {
			out = append(out, refs(e)...)
		}
	}
	return out
}

func (s *server) createItem(wd *world, name string, op *oas.Operation, r *fakes.RESTRequest) fakes.RESTResponse {
	var body item
	if err := r.Decode(&body); err != nil {
		return problem(http.StatusBadRequest, "invalid-argument", err.Error())
	}
	wd.seq++
	now := time.Now().UTC().Format(time.RFC3339)
	stored := s.conform(name, body)
	stored["id"] = fmt.Sprintf("0193b000-0000-7000-8000-%012d", wd.seq)
	for _, k := range []string{"created_at", "updated_at"} {
		if s.hasProperty(name, k) {
			stored[k] = now
		}
	}
	if s.hasProperty(name, "version") {
		stored["version"] = 1
	}
	if s.hasProperty(name, "etag") {
		stored["etag"] = fmt.Sprintf(`"c%d"`, wd.seq)
	}
	if name == "enrollment-tokens" && len(wd.caFingerprints) > 0 {
		fps := make([]any, len(wd.caFingerprints))
		for i, fp := range wd.caFingerprints {
			fps[i] = fp
		}
		stored["ca_fingerprints"] = fps
	}
	c := wd.colls[name]
	c.items = append(c.items, stored)
	if name == "policies" {
		wd.versions[str(stored["id"])] = []item{{"version": 1, "document": clone(stored["document"]), "created_at": now, "created_by": "E2E " + r.Header.Get(roleHeader)}}
	}
	// The create response may carry more (a token shown once).
	resp := stored
	if sch := responseSchemaFor(op, http.StatusCreated); sch != nil {
		resp = fill(clone(stored).(item), sch, exampleFor(op, http.StatusCreated))
	}
	out := s.ok(http.StatusCreated, s.view(wd, name, resp, r.Header.Get(roleHeader)))
	out.Header.Set("Location", apiBase+"/"+name+"/"+str(stored["id"]))
	return out
}

func (s *server) updateItem(wd *world, name string, r *fakes.RESTRequest) fakes.RESTResponse {
	it, resp := s.lookup(wd, name, r)
	if it == nil {
		return resp
	}
	if resp, bad := precondition(r, it); bad {
		return resp
	}
	var patch item
	if err := r.Decode(&patch); err != nil {
		return problem(http.StatusBadRequest, "invalid-argument", err.Error())
	}
	return s.ok(http.StatusOK, s.view(wd, name, s.replace(wd, name, it, patch), r.Header.Get(roleHeader)))
}

// replace applies a merge patch to a stored item and returns the new item.
func (s *server) replace(wd *world, name string, it item, patch item) item {
	c := wd.colls[name]
	i := find(c, str(it["id"]))
	c.items[i] = s.patched(wd, name, it, patch)
	if name == "policies" && !jsonEqual(it["document"], c.items[i]["document"]) {
		c.items[i]["version"] = len(wd.versions[str(it["id"])]) + 1
		wd.versions[str(it["id"])] = append(wd.versions[str(it["id"])], item{
			"version": c.items[i]["version"], "document": clone(c.items[i]["document"]),
			"created_at": c.items[i]["updated_at"], "created_by": "E2E",
		})
	}
	return c.items[i]
}

// patched is it with a merge patch applied (RFC 7396), read-only fields
// kept, a new ETag and updated_at.
func (s *server) patched(wd *world, name string, it item, patch item) item {
	next := mergePatch(clone(it), patch).(map[string]any)
	if doc, ok := patch["document"]; ok && name == "policies" {
		// A policy document is replaced as a whole, as the control plane does.
		next["document"] = clone(doc)
	}
	if m, ok := patch["managed_by"]; ok && m != nil {
		// The ownership marker is replaced as a whole too (ADR-0085 decision 8).
		next["managed_by"] = clone(m)
	}
	next = s.conform(name, next)
	for _, k := range []string{"id", "created_at", "version", "etag"} {
		if v, ok := it[k]; ok {
			next[k] = v
		}
	}
	wd.seq++
	if s.hasProperty(name, "updated_at") {
		next["updated_at"] = time.Now().UTC().Format(time.RFC3339)
	}
	if s.hasProperty(name, "etag") {
		next["etag"] = fmt.Sprintf(`"u%d"`, wd.seq)
	}
	return next
}

func (s *server) deleteItem(wd *world, name string, r *fakes.RESTRequest) fakes.RESTResponse {
	it, resp := s.lookup(wd, name, r)
	if it == nil {
		return resp
	}
	if resp, bad := precondition(r, it); bad {
		return resp
	}
	if name == "identity-providers" && str(obj(wd.settings["policy"])["access_approver_idp_id"]) == str(it["id"]) {
		return problemCode(http.StatusConflict, "conflict", "in_use", "The identity provider is the approver identity provider in the settings.")
	}
	if name == "policies" {
		for _, a := range wd.colls["applications"].items {
			if str(a["policy_id"]) == str(it["id"]) {
				return problem(http.StatusConflict, "conflict", "The policy is assigned to an application.")
			}
		}
	}
	c := wd.colls[name]
	c.items = slices.Delete(c.items, find(c, str(it["id"])), find(c, str(it["id"]))+1)
	return fakes.RESTResponse{Status: http.StatusNoContent}
}

func (s *server) action(wd *world, name string, r *fakes.RESTRequest, status int, change item) fakes.RESTResponse {
	it, resp := s.lookup(wd, name, r)
	if it == nil {
		return resp
	}
	if r.Header.Get("If-Match") != "" {
		if resp, bad := precondition(r, it); bad {
			return resp
		}
	}
	for k := range change {
		if !s.hasProperty(name, k) {
			delete(change, k)
		}
	}
	return s.ok(status, s.replace(wd, name, it, change))
}

// precondition answers 412 when If-Match does not match the item's ETag.
func precondition(r *fakes.RESTRequest, it item) (fakes.RESTResponse, bool) {
	etag, ok := it["etag"].(string)
	if !ok {
		return fakes.RESTResponse{}, false
	}
	if got := r.Header.Get("If-Match"); got != etag {
		return problem(http.StatusPreconditionFailed, "precondition-failed", "The resource was changed by someone else."), true
	}
	return fakes.RESTResponse{}, false
}

func (s *server) ok(status int, body item) fakes.RESTResponse {
	h := http.Header{}
	if etag, ok := body["etag"].(string); ok {
		h.Set("ETag", etag)
	}
	return fakes.RESTResponse{Status: status, Header: h, Body: body}
}

func (s *server) hasProperty(name, key string) bool {
	sch := s.schemas[name]
	if sch == nil {
		return false
	}
	_, ok := properties(sch)[key]
	return ok
}

// conform shapes a request body (or a patched item) into the resource:
// write-only secrets become their <name>_set flag, fields the resource does
// not have are dropped, and missing required fields come from the example.
func (s *server) conform(name string, v item) item {
	return fill(v, s.schemas[name], s.templates[name])
}

func fill(v item, sch *base.Schema, tmpl item) item {
	props := properties(sch)
	if len(props) == 0 {
		return v
	}
	out := item{}
	for k, val := range v {
		ps, ok := props[k]
		switch {
		case ok:
			if m, isObj := val.(map[string]any); isObj && len(properties(ps)) > 0 {
				t, _ := tmpl[k].(map[string]any)
				val = fill(m, ps, t)
			}
			out[k] = val
		case props[k+"_set"] != nil:
			if val != nil && val != "" {
				out[k+"_set"] = true
			}
		}
	}
	for _, k := range required(sch) {
		if _, ok := out[k]; ok {
			continue
		}
		if t, ok := tmpl[k]; ok {
			out[k] = clone(t)
		} else if ps := props[k]; ps != nil && ps.Default != nil {
			var d any
			if ps.Default.Decode(&d) == nil {
				out[k] = d
			}
		}
	}
	for k, ps := range props {
		if _, ok := out[k]; !ok && ps.Default != nil && (ps.ReadOnly == nil || !*ps.ReadOnly) {
			var d any
			if ps.Default.Decode(&d) == nil {
				out[k] = d
			}
		}
	}
	return out
}

func properties(sch *base.Schema) map[string]*base.Schema {
	out := map[string]*base.Schema{}
	if sch == nil {
		return out
	}
	if sch.Properties != nil {
		for k, p := range sch.Properties.FromOldest() {
			out[k] = p.Schema()
		}
	}
	for _, a := range sch.AllOf {
		for k, p := range properties(a.Schema()) {
			out[k] = p
		}
	}
	return out
}

func required(sch *base.Schema) []string {
	out := slices.Clone(sch.Required)
	for _, a := range sch.AllOf {
		out = append(out, required(a.Schema())...)
	}
	return out
}

func responseSchema(op *oas.Operation) *base.Schema { return responseSchemaFor(op, http.StatusOK) }

func responseSchemaFor(op *oas.Operation, status int) *base.Schema {
	if op.Op.Responses == nil || op.Op.Responses.Codes == nil {
		return nil
	}
	resp := op.Op.Responses.Codes.GetOrZero(strconv.Itoa(status))
	if resp == nil || resp.Content == nil {
		return nil
	}
	mt := resp.Content.GetOrZero("application/json")
	if mt == nil || mt.Schema == nil {
		return nil
	}
	return mt.Schema.Schema()
}

func example(op *oas.Operation) item { return exampleFor(op, http.StatusOK) }

func exampleFor(op *oas.Operation, status int) item {
	for _, r := range op.Responses() {
		if r.Status == status && r.Example != nil {
			var m item
			if json.Unmarshal(r.Example.Body, &m) == nil {
				return m
			}
		}
	}
	return nil
}

func exampleResponse(op *oas.Operation) fakes.RESTResponse {
	r, ok := op.SuccessResponse()
	if !ok {
		return fakes.RESTResponse{Status: http.StatusNotImplemented}
	}
	out := fakes.RESTResponse{Status: r.Status, Header: http.Header{}}
	if r.Example != nil {
		out.Body = r.Example.Body
		out.ContentType = r.Example.Media
	}
	return out
}

func problem(status int, code, title string) fakes.RESTResponse {
	return fakes.RESTResponse{Status: status, Body: item{
		"type": "urn:zeroray:problem:" + code, "title": title, "status": status,
		"code": strings.ReplaceAll(code, "-", "_"), "request_id": "req-e2e-" + code,
	}}
}

func redirect(location string) fakes.RESTResponse {
	return fakes.RESTResponse{Status: http.StatusFound, Header: http.Header{"Location": {location}}}
}

func find(c *collection, id string) int {
	return slices.IndexFunc(c.items, func(it item) bool { return str(it["id"]) == id })
}

func str(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func clone(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = clone(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = clone(e)
		}
		return out
	case []item:
		out := make([]item, len(x))
		for i, e := range x {
			out[i] = clone(e).(item)
		}
		return out
	default:
		return v
	}
}

func mergePatch(target, patch any) any {
	p, ok := patch.(map[string]any)
	if !ok {
		return clone(patch)
	}
	t, ok := target.(map[string]any)
	if !ok {
		t = map[string]any{}
	}
	for k, v := range p {
		if v == nil {
			delete(t, k)
		} else {
			t[k] = mergePatch(t[k], v)
		}
	}
	return t
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func cookie(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	v, err := url.QueryUnescape(c.Value)
	if err != nil {
		return ""
	}
	return v
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func readRecording(t *testing.T, name string) []byte {
	_, file, _, _ := runtime.Caller(0)
	data, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "api", "spec", "testdata", "recording", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func onlyMissingCookie(invalid []string) bool {
	for _, msg := range invalid {
		if !strings.Contains(msg, adminCookie) && !strings.Contains(msg, "Authorization") && !strings.Contains(msg, "security") {
			return false
		}
	}
	return true
}
