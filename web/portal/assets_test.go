package portal

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

var build = fstest.MapFS{
	"index.html":           {Data: []byte("<!doctype html><title>portal</title>")},
	"favicon.svg":          {Data: []byte("<svg/>")},
	"assets/index-1a2b.js": {Data: []byte("console.log(1)")},
}

func get(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

// TestHandlerRoutes covers the SPA fallback, asset serving and the reserved
// application host pages of IF-6 (FR-ACC-04 launcher and FR-UI-01 pages are
// all served from this one build).
func TestHandlerRoutes(t *testing.T) {
	h := NewHandler(build)
	cases := []struct {
		path, wantType, wantCache string
		want                      int
	}{
		{"/", "text/html; charset=utf-8", "no-cache", 200},
		{"/launch/0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a72", "text/html; charset=utf-8", "no-cache", 200},
		// The identity provider returns here after logout (FR-IDN-06, #192).
		{"/logged-out", "text/html; charset=utf-8", "no-cache", 200},
		{"/error?code=login_failed", "text/html; charset=utf-8", "no-cache", 200},
		{"/.zeroray/denied?reason=policy_denied", "text/html; charset=utf-8", "no-cache", 403},
		{"/.zeroray/error", "text/html; charset=utf-8", "no-cache", 200},
		{"/.zeroray/assets/index-1a2b.js", "text/javascript; charset=utf-8", "public, max-age=31536000, immutable", 200},
		{"/.zeroray/favicon.svg", "image/svg+xml", "no-cache", 200},
		{"/.zeroray/assets/missing.js", "", "", 404},
		{"/.zeroray/index.html", "", "", 404},
		{"/.zeroray/", "", "", 404},
		{"/.zeroray/../.zeroray/assets/index-1a2b.js", "text/javascript; charset=utf-8", "public, max-age=31536000, immutable", 200},
	}
	for _, c := range cases {
		t.Run(c.path, func(t *testing.T) {
			rec := get(t, h, http.MethodGet, c.path)
			if rec.Code != c.want {
				t.Fatalf("status %d, want %d", rec.Code, c.want)
			}
			if c.wantType != "" && rec.Header().Get("Content-Type") != c.wantType {
				t.Errorf("Content-Type %q, want %q", rec.Header().Get("Content-Type"), c.wantType)
			}
			if c.wantCache != "" && rec.Header().Get("Cache-Control") != c.wantCache {
				t.Errorf("Cache-Control %q, want %q", rec.Header().Get("Cache-Control"), c.wantCache)
			}
		})
	}
}

// TestHandlerSecurityHeaders checks the strict CSP and framing headers of
// section 8.3 on every kind of response.
func TestHandlerSecurityHeaders(t *testing.T) {
	for _, h := range []http.Handler{NewHandler(build), NewHandler(nil)} {
		for _, p := range []string{"/", "/.zeroray/assets/index-1a2b.js", "/.zeroray/missing", "/.zeroray/denied"} {
			rec := get(t, h, http.MethodGet, p)
			csp := rec.Header().Get("Content-Security-Policy")
			// img-src data: and blob: carry the remote session display, which
			// draws the images of the Guacamole stream (FR-ACC-03).
			for _, want := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "base-uri 'none'", "img-src 'self' data: blob:", "connect-src 'self'"} {
				if !strings.Contains(csp, want) {
					t.Errorf("%s: CSP %q lacks %q", p, csp, want)
				}
			}
			if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") || strings.Contains(csp, "http") {
				t.Errorf("%s: CSP %q is not strict", p, csp)
			}
			if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("%s: missing framing or sniffing headers: %v", p, rec.Header())
			}
		}
	}
}

func TestHandlerMethodsAndMissingBuild(t *testing.T) {
	h := NewHandler(build)
	if rec := get(t, h, http.MethodPost, "/"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: status %d, want 405", rec.Code)
	}
	if rec := get(t, h, http.MethodHead, "/"); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD: status %d, body %d bytes", rec.Code, rec.Body.Len())
	}
	if rec := get(t, NewHandler(nil), http.MethodGet, "/"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("no build: status %d, want 503", rec.Code)
	}
	if rec := get(t, NewHandler(fstest.MapFS{}), http.MethodGet, "/"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("empty build: status %d, want 503", rec.Code)
	}
}
