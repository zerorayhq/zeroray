package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestManagementHandlerRoutes proves the routing of the management
// listener (FR-ADM-01, ADR-0031 item 5): everything under /api/ reaches the
// Admin API, the webhook verdict path reaches WS3's handler once there is
// one, and every other path is the admin UI with its strict CSP and
// X-Frame-Options (200 with a UI build, 503 without one), which refuses
// other methods than GET and HEAD, never the Admin API. Every response
// carries HSTS (section 8.3).
func TestManagementHandlerRoutes(t *testing.T) {
	stub := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Served-By", name)
			w.WriteHeader(http.StatusTeapot)
		})
	}
	call := func(h http.Handler, method, path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec
	}
	h := managementHandler(stub("api"), nil)
	for _, path := range []string{"/api/admin/v1/applications", "/api/admin/v1/auth/callback", "/api/unknown", verdictPath} {
		if rec := call(h, http.MethodGet, path); rec.Header().Get("X-Served-By") != "api" {
			t.Errorf("%s served by %q, want the Admin API", path, rec.Header().Get("X-Served-By"))
		}
	}
	for _, path := range []string{"/", "/policies/0190a5c4-1234-7abc-8def-0123456789ab", "/ui/assets/missing.js"} {
		rec := call(h, http.MethodGet, path)
		if rec.Header().Get("X-Served-By") != "" {
			t.Errorf("%s reached the Admin API", path)
		}
		if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Errorf("%s without the admin UI CSP: %d %v", path, rec.Code, rec.Header())
		}
		if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("%s X-Frame-Options %q, want DENY", path, got)
		}
		if rec := call(h, http.MethodPost, path); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" ||
			rec.Header().Get("X-Served-By") != "" {
			t.Errorf("POST %s: %d Allow %q served by %q, want 405 from the admin UI", path, rec.Code, rec.Header().Get("Allow"), rec.Header().Get("X-Served-By"))
		}
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/"}, {http.MethodPost, "/policies"}, {http.MethodGet, "/api/admin/v1/applications"}, {http.MethodGet, "/api/unknown"},
	} {
		if got := call(h, c.method, c.path).Header().Get("Strict-Transport-Security"); got != "max-age=63072000; includeSubDomains; preload" {
			t.Errorf("%s %s HSTS %q", c.method, c.path, got)
		}
	}
	h = managementHandler(stub("api"), stub("verdicts"))
	if rec := call(h, http.MethodPost, verdictPath); rec.Header().Get("X-Served-By") != "verdicts" || rec.Header().Get("Strict-Transport-Security") == "" {
		t.Errorf("verdict path served by %q, HSTS %q", rec.Header().Get("X-Served-By"), rec.Header().Get("Strict-Transport-Security"))
	}
}
