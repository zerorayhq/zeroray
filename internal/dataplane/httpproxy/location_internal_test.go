package httpproxy

import (
	"net/http"
	"testing"
)

// TestRewriteURL_FR_ACC_02 covers FR-ACC-02 (section 5.4, ADR-0087,
// issue #48): absolute URLs naming the target's own origin go to the
// application's public origin; everything else is left alone.
func TestRewriteURL_FR_ACC_02(t *testing.T) {
	o := newOriginRewriter("https://wiki.example.test", "wiki.internal", "wiki.example.test")
	cases := []struct{ in, want string }{
		// The target host as sent in Host, with the scheme upgraded.
		{"http://wiki.internal/a/b?x=1#f", "https://wiki.example.test/a/b?x=1#f"},
		{"https://wiki.internal/a", "https://wiki.example.test/a"},
		{"HTTP://WIKI.Internal./a", "https://wiki.example.test/a"},
		{"http://wiki.internal", "https://wiki.example.test"},
		{"http://wiki.internal?q", "https://wiki.example.test?q"},
		{"http://wiki.internal:80/a", "https://wiki.example.test/a"},
		{"https://wiki.internal:443/a", "https://wiki.example.test/a"},
		{"//wiki.internal/a", "https://wiki.example.test/a"},
		// Path bytes are kept, including encodings and a double slash.
		{"http://wiki.internal/%2Fx//y", "https://wiki.example.test/%2Fx//y"},
		// The public host over plain HTTP (a target that ignores X-Forwarded-Proto).
		{"http://wiki.example.test/a", "https://wiki.example.test/a"},
		{"https://wiki.example.test/a", "https://wiki.example.test/a"},
		// Left alone: other ports, other hosts, relative URLs, other schemes,
		// user information, malformed authorities.
		{"http://wiki.internal:8080/a", "http://wiki.internal:8080/a"},
		{"https://wiki.internal:80/a", "https://wiki.internal:80/a"},
		{"http://wiki.internal.evil.test/a", "http://wiki.internal.evil.test/a"},
		{"http://other.example.test/a", "http://other.example.test/a"},
		{"https://idp.example.test/auth?redirect_uri=http://wiki.internal/", "https://idp.example.test/auth?redirect_uri=http://wiki.internal/"},
		{"/relative", "/relative"},
		{"relative/path", "relative/path"},
		{"//other.example.test/a", "//other.example.test/a"},
		{"ftp://wiki.internal/a", "ftp://wiki.internal/a"},
		{"http://user@wiki.internal/a", "http://user@wiki.internal/a"},
		{"http://evil.test\\@wiki.internal/a", "http://evil.test\\@wiki.internal/a"},
		{"http://wiki.internal:x/a", "http://wiki.internal:x/a"},
		{"", ""},
	}
	for _, c := range cases {
		if got, _ := o.rewriteURL(c.in); got != c.want {
			t.Errorf("rewriteURL(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestRewriteURLPorts_FR_ACC_02 covers FR-ACC-02 (ADR-0087): a Host value
// with a port matches that port only, or no port when it is the default;
// IPv6 literals are compared without brackets; the public origin keeps a
// non-default public port.
func TestRewriteURLPorts_FR_ACC_02(t *testing.T) {
	o := newOriginRewriter("https://app.example.test:8443", "app.internal:8080", "[fd00::1]", "intranet:443")
	cases := []struct{ in, want string }{
		{"http://app.internal:8080/a", "https://app.example.test:8443/a"},
		{"http://app.internal/a", "http://app.internal/a"},
		{"http://[fd00::1]/a", "https://app.example.test:8443/a"},
		{"http://[FD00::1]:80/a", "https://app.example.test:8443/a"},
		{"http://[fd00::1]:8080/a", "http://[fd00::1]:8080/a"},
		{"https://intranet/a", "https://app.example.test:8443/a"},
		{"http://intranet/a", "http://intranet/a"},
		{"//intranet/a", "https://app.example.test:8443/a"},
	}
	for _, c := range cases {
		if got, _ := o.rewriteURL(c.in); got != c.want {
			t.Errorf("rewriteURL(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestRewriteHeaders_FR_ACC_02 covers FR-ACC-02 (ADR-0087): Location,
// Content-Location and the URL of Refresh are rewritten; other headers
// are not.
func TestRewriteHeaders_FR_ACC_02(t *testing.T) {
	o := newOriginRewriter("https://wiki.example.test", "wiki.internal", "wiki.example.test")
	h := http.Header{}
	h.Set("Location", "http://wiki.internal/login?next=%2F")
	h.Set("Content-Location", "http://wiki.internal/doc.json")
	h.Add("Refresh", "5; url=http://wiki.internal/next")
	h.Add("Refresh", "0;URL='http://wiki.internal/q?a=b' ")
	h.Add("Refresh", `3, "//wiki.internal/x"`)
	h.Add("Refresh", "1;url=http://other.test/")
	h.Add("Refresh", "10")
	h.Set("Link", "<http://wiki.internal/style.css>; rel=preload")
	o.rewriteHeaders(h)

	if got := h.Get("Location"); got != "https://wiki.example.test/login?next=%2F" {
		t.Errorf("Location = %q", got)
	}
	if got := h.Get("Content-Location"); got != "https://wiki.example.test/doc.json" {
		t.Errorf("Content-Location = %q", got)
	}
	want := []string{
		"5; url=https://wiki.example.test/next",
		"0;URL='https://wiki.example.test/q?a=b' ",
		`3, "https://wiki.example.test/x"`,
		"1;url=http://other.test/",
		"10",
	}
	got := h.Values("Refresh")
	if len(got) != len(want) {
		t.Fatalf("Refresh = %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Refresh[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	if got := h.Get("Link"); got != "<http://wiki.internal/style.css>; rel=preload" {
		t.Errorf("Link = %q", got)
	}

	var none *originRewriter
	none.rewriteHeaders(h) // a nil rewriter changes nothing
}
