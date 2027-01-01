package edge

import (
	"strings"
	"testing"
)

// TestLocalPath covers FR-IDN-05 and section 8.3: the return path after the
// handoff never leaves the application host.
func TestLocalPath(t *testing.T) {
	for in, want := range map[string]string{
		"/reports?q=1":       "/reports?q=1",
		"/a%20b":             "/a%20b",
		"":                   "/",
		"https://evil.test/": "/",
		"//evil.test/":       "/",
		"/\\evil.test":       "/",
		"/\t/evil.test":      "/",
		"/\n/evil.test":      "/",
		"/%09/evil.test":     "/%09/evil.test",
		"relative":           "/",
		"/x\x7f":             "/",
		"/ok#frag":           "/ok",
	} {
		if got := localPath(in); got != want {
			t.Errorf("localPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestDeniedReturnTo_FR_POL_05 covers IF-6 appHostDenied (ADR-0094 item 4)
// with FR-IDN-05 and section 8.3: return_to of the denied page is a local
// path like the handoff's, never a reserved /.zeroray/ path, and at most
// 2048 bytes; anything else becomes "/".
func TestDeniedReturnTo_FR_POL_05(t *testing.T) {
	for in, want := range map[string]string{
		"/reports/2026?view=month":             "/reports/2026?view=month",
		"/a%20b":                               "/a%20b",
		"/.zeroray-not/x":                      "/.zeroray-not/x",
		"/.zeroray":                            "/.zeroray",
		"":                                     "/",
		"//evil.test/":                         "/",
		"/\\evil.test":                         "/",
		"https://evil.test/":                   "/",
		"javascript:alert(1)":                  "/",
		"/\t/evil.test":                        "/",
		"/.zeroray/":                           "/",
		"/.zeroray/logout":                     "/",
		"/%2Ezeroray/logout":                   "/",
		"/%2e%7aeroray/logout":                 "/",
		"/x/../.zeroray/denied":                "/",
		"/x/%2E%2E/.zeroray/login":             "/",
		"/./%2Ezeroray%2F%2e%2e":               "/",
		"/./%2ezeroray%2flogout":               "/",
		"/a/../%2Ezeroray%2Fdenied":            "/",
		"/%2e/%2Ezeroray%2F":                   "/",
		"/a/%2e%2e/%2Ezeroray%2Fauth?ticket=x": "/",
		"/./%2Ezeroray-not%2Fx":                "/./%2Ezeroray-not%2Fx",
		"/.//evil.example":                     "/",
		"/a/..//evil.example":                  "/",
		"/%2e//evil.example":                   "/",
		"/a/b/../..//evil.example":             "/",
		"/a//b":                                "/a//b",
		"/a/./b/../c/":                         "/a/./b/../c/",
		"/%2F%2Fevil.example":                  "/%2F%2Fevil.example",
		"/" + strings.Repeat("a", 2047):        "/" + strings.Repeat("a", 2047),
		"/" + strings.Repeat("a", 2048):        "/",
	} {
		if got := deniedReturnTo(in); got != want {
			t.Errorf("deniedReturnTo(%.40q) = %.40q, want %.40q", in, got, want)
		}
	}
}

// TestDeniedLocation_FR_POL_05: the redirect to the denied page carries
// the denied request's path as return_to, except "/", reserved paths and
// when the Location would exceed 2048 bytes (IF-6 appHostDenied).
func TestDeniedLocation_FR_POL_05(t *testing.T) {
	for _, tc := range []struct{ base, original, want string }{
		{"", "/tickets/42?tab=notes", "/.zeroray/denied?reason=pending&return_to=%2Ftickets%2F42%3Ftab%3Dnotes"},
		{"https://crm.example.test", "/a b", "https://crm.example.test/.zeroray/denied?reason=pending&return_to=%2Fa%2520b"},
		{"", "/", "/.zeroray/denied?reason=pending"},
		{"", "", "/.zeroray/denied?reason=pending"},
		{"", "//evil.test/x", "/.zeroray/denied?reason=pending"},
		{"", "/.zeroray/login?return_to=/x", "/.zeroray/denied?reason=pending"},
	} {
		if got := deniedLocation(tc.base, "pending", tc.original); got != tc.want {
			t.Errorf("deniedLocation(%q, %q) = %q, want %q", tc.base, tc.original, got, tc.want)
		}
	}
	// The longest path that still fits, and one byte more.
	prefix := len("/.zeroray/denied?reason=pending&return_to=%2F")
	fits := "/" + strings.Repeat("a", maxDeniedLocation-prefix)
	if got := deniedLocation("", "pending", fits); len(got) != maxDeniedLocation || !strings.Contains(got, "return_to=") {
		t.Errorf("Location of %d bytes lost return_to: %d bytes", maxDeniedLocation, len(got))
	}
	if got := deniedLocation("", "pending", fits+"a"); strings.Contains(got, "return_to=") {
		t.Errorf("Location over %d bytes kept return_to", maxDeniedLocation)
	}
}
