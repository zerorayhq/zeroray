package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/zerorayhq/zeroray/internal/contracts/oas"
)

var build = fstest.MapFS{
	"index.html":           {Data: []byte("<!doctype html><title>admin</title>")},
	"favicon.svg":          {Data: []byte("<svg/>")},
	"assets/index-1a2b.js": {Data: []byte("console.log(1)")},
}

func get(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

// TestHandlerRoutes covers the SPA fallback for every admin area (FR-ADM-01),
// asset serving under /ui/ and the API prefix the handler never answers.
func TestHandlerRoutes(t *testing.T) {
	h := NewHandler(build)
	cases := []struct {
		path, wantType, wantCache string
		want                      int
	}{
		{"/", "text/html; charset=utf-8", "no-cache", 200},
		{"/policies/0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a72", "text/html; charset=utf-8", "no-cache", 200},
		{"/login?error=login_failed", "text/html; charset=utf-8", "no-cache", 200},
		{"/ui/assets/index-1a2b.js", "text/javascript; charset=utf-8", "public, max-age=31536000, immutable", 200},
		{"/ui/favicon.svg", "image/svg+xml", "no-cache", 200},
		{"/ui/assets/missing.js", "", "", 404},
		{"/ui/index.html", "", "", 404},
		{"/ui/", "", "", 404},
		{"/ui/../ui/assets/index-1a2b.js", "text/javascript; charset=utf-8", "public, max-age=31536000, immutable", 200},
		{"/api/admin/v1/me", "", "", 404},
		{"/api", "", "", 404},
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

// TestSecurityHeaders checks the strict CSP and framing headers on pages,
// assets and errors (section 8.3).
func TestSecurityHeaders(t *testing.T) {
	h := NewHandler(build)
	for _, p := range []string{"/", "/ui/favicon.svg", "/ui/missing", "/api/admin/v1/me"} {
		rec := get(t, h, http.MethodGet, p)
		if got := rec.Header().Get("Content-Security-Policy"); got != ContentSecurityPolicy {
			t.Errorf("%s: CSP %q", p, got)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: framing or sniffing headers missing", p)
		}
	}
	if !strings.Contains(ContentSecurityPolicy, "require-trusted-types-for 'script'") || strings.Contains(ContentSecurityPolicy, "unsafe") {
		t.Error("CSP must require Trusted Types and allow nothing unsafe")
	}
}

func TestMethodsAndMissingBuild(t *testing.T) {
	if rec := get(t, NewHandler(build), http.MethodPost, "/"); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("POST: %d %q", rec.Code, rec.Header().Get("Allow"))
	}
	if rec := get(t, NewHandler(build), http.MethodHead, "/"); rec.Code != 200 || rec.Body.Len() != 0 {
		t.Errorf("HEAD: %d with %d bytes", rec.Code, rec.Body.Len())
	}
	if rec := get(t, NewHandler(nil), http.MethodGet, "/"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("no build: %d", rec.Code)
	}
}

const generatedPath = "src/generated/operations.ts"

// generateOperations renders the role table that drives role-aware
// navigation and controls from x-zeroray-roles (FR-ADM-02, section 5.9).
func generateOperations(t *testing.T) string {
	t.Helper()
	doc, err := oas.Load(oas.Admin)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("// Code generated from api/openapi/admin.yaml (x-zeroray-roles); DO NOT EDIT.\n")
	b.WriteString("// Regenerate with: UPDATE_GENERATED=1 go test ./web/admin -run TestOperationsMatchContract\n")
	b.WriteString("// The role lists drive role-aware navigation and controls (section 5.9).\n\n")
	b.WriteString("export const operations = {\n")
	for _, op := range doc.Operations {
		if op.IsWebhook() {
			continue
		}
		var roles []string
		if node, ok := op.Op.Extensions.Get("x-zeroray-roles"); ok && node != nil {
			if err := node.Decode(&roles); err != nil {
				t.Fatalf("%s: x-zeroray-roles: %v", op.ID, err)
			}
		}
		quoted := make([]string, len(roles))
		for i, r := range roles {
			quoted[i] = fmt.Sprintf("%q", r)
		}
		fmt.Fprintf(&b, "  %s: { method: %q, path: %q, roles: [%s] },\n", op.ID, op.Method, op.Path, strings.Join(quoted, ", "))
	}
	b.WriteString("} as const;\n\nexport type OperationId = keyof typeof operations;\n")
	return b.String()
}

// TestOperationsMatchContract fails when the UI's role table drifts from the
// Admin API contract, so forbidden controls stay hidden (FR-ADM-02).
func TestOperationsMatchContract(t *testing.T) {
	want := generateOperations(t)
	if os.Getenv("UPDATE_GENERATED") == "1" {
		if err := os.WriteFile(generatedPath, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(generatedPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("%s is stale; run: UPDATE_GENERATED=1 go test ./web/admin -run TestOperationsMatchContract", generatedPath)
	}
}
