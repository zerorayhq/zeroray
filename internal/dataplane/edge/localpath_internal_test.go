package edge

import "testing"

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
