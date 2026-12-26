package httpproxy_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/zerorayhq/zeroray/internal/dataplane/httpproxy"
)

// TestStripReservedCookies covers FR-ACC-02 and section 8.3: ZeroRay
// cookies never reach a target, other cookies are kept.
func TestStripReservedCookies(t *testing.T) {
	h := http.Header{}
	h.Add("Cookie", "a=1; __Host-zeroray-app=secret; b=2")
	h.Add("Cookie", "__Host-zeroray-portal=x;c=3")
	httpproxy.StripReservedCookies(h)
	if got := h.Values("Cookie"); len(got) != 1 || got[0] != "a=1; b=2; c=3" {
		t.Fatalf("Cookie = %q", got)
	}

	h = http.Header{"Cookie": {"__Host-zeroray-app=secret"}}
	httpproxy.StripReservedCookies(h)
	if _, ok := h["Cookie"]; ok {
		t.Fatalf("Cookie header kept: %q", h["Cookie"])
	}
}

// TestRewriteSetCookies covers FR-ACC-02 and section 8.3: target cookies
// become host-only and cannot overwrite ZeroRay cookies.
func TestRewriteSetCookies(t *testing.T) {
	h := http.Header{}
	h.Add("Set-Cookie", "sid=1; Path=/; Secure; HttpOnly")
	h.Add("Set-Cookie", "wide=2; Domain=example.test; Path=/")
	h.Add("Set-Cookie", "__Host-zeroray-app=forged; Path=/; Secure")
	h.Add("Set-Cookie", "zeroray-x=forged")
	httpproxy.RewriteSetCookies(h)
	got := h.Values("Set-Cookie")
	if len(got) != 2 || got[0] != "sid=1; Path=/; Secure; HttpOnly" {
		t.Fatalf("Set-Cookie = %q", got)
	}
	if strings.Contains(strings.ToLower(got[1]), "domain") || !strings.HasPrefix(got[1], "wide=2") {
		t.Fatalf("Domain attribute kept: %q", got[1])
	}
}

// TestServeHeaders covers FR-ACC-02: client-supplied identity and forwarding
// headers are replaced, identity headers are injected, the Host header is the
// target's, and ZeroRay cookies are stripped end to end.
func TestServeHeaders(t *testing.T) {
	var seen *http.Request
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Clone(r.Context())
		http.SetCookie(w, &http.Cookie{Name: "t", Value: "v", Domain: "example.test"})
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()

	req := httptest.NewRequest(http.MethodGet, "https://crm.example.test/path?q=1", nil)
	req.RemoteAddr = "192.0.2.10:5555"
	req.Header.Set("X-Zeroray-User", "mallory")
	req.Header.Set("X-Forwarded-For", "203.0.113.1")
	req.Header.Set("Cookie", "__Host-zeroray-app=secret; keep=1")
	rec := httptest.NewRecorder()
	httpproxy.Serve(rec, req, httpproxy.Target{
		Transport: hostTransport{addr: backend.Listener.Addr().String()},
		Host:      "crm.internal.test",
		Identity:  &httpproxy.Identity{User: "alice@example.test", Groups: []string{"sales", "staff"}},
	})

	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
	}
	if seen.Host != "crm.internal.test" || seen.URL.RequestURI() != "/path?q=1" {
		t.Errorf("target got host %q uri %q", seen.Host, seen.URL.RequestURI())
	}
	if seen.Header.Get("X-Zeroray-User") != "alice@example.test" || seen.Header.Get("X-Zeroray-Groups") != "sales,staff" {
		t.Errorf("identity headers = %q, %q", seen.Header.Get("X-Zeroray-User"), seen.Header.Get("X-Zeroray-Groups"))
	}
	if seen.Header.Get("X-Forwarded-For") != "192.0.2.10" || seen.Header.Get("X-Forwarded-Host") != "crm.example.test" {
		t.Errorf("forwarding headers = %v", seen.Header)
	}
	if seen.Header.Get("Cookie") != "keep=1" {
		t.Errorf("Cookie = %q", seen.Header.Get("Cookie"))
	}
	if sc := rec.Header().Get("Set-Cookie"); strings.Contains(strings.ToLower(sc), "domain") {
		t.Errorf("Set-Cookie = %q", sc)
	}
}

// TestServeWithoutIdentity covers FR-ACC-02: with identity headers disabled,
// client-supplied X-ZeroRay-* headers are still removed.
func TestServeWithoutIdentity(t *testing.T) {
	var user string
	var present bool
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user = r.Header.Get("X-Zeroray-User")
		_, present = r.Header["X-Zeroray-Groups"]
		for k := range r.Header {
			if strings.Contains(strings.ToLower(k), "zeroray") || strings.EqualFold(k, "X-Real-Ip") {
				present = true
			}
		}
	}))
	defer backend.Close()
	req := httptest.NewRequest(http.MethodGet, "https://crm.example.test/", nil)
	req.Header.Set("X-Zeroray-User", "mallory")
	req.Header.Set("X-Zeroray-Groups", "admins")
	req.Header["X_ZeroRay_User"] = []string{"mallory"}
	req.Header.Set("X-Real-IP", "203.0.113.9")
	httpproxy.Serve(httptest.NewRecorder(), req, httpproxy.Target{
		Transport: hostTransport{addr: backend.Listener.Addr().String()}, Host: "crm.internal.test",
	})
	if user != "" || present {
		t.Fatalf("spoofed identity headers reached the target: %q, %v", user, present)
	}
}

// TestServeStripsForwardingHeaders covers FR-ACC-02 and section 8.3 (#148):
// client-supplied forwarding and URL-override headers never reach the
// target; only the X-Forwarded-For, -Host and -Proto the edge sets from
// the real client do.
func TestServeStripsForwardingHeaders(t *testing.T) {
	var seen http.Header
	backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
	}))
	defer backend.Close()
	req := httptest.NewRequest(http.MethodGet, "https://crm.example.test/a", nil)
	req.RemoteAddr = "192.0.2.10:5555"
	spoofed := []string{"X-Forwarded-Server", "X-Forwarded-Port", "X-Forwarded-Prefix", "X-Forwarded-Uri",
		"X-Forwarded-Ssl", "X-Original-URL", "X-Rewrite-URL", "X-Original-Host", "X-Real-IP", "X-Client-IP", "True-Client-IP"}
	for _, k := range spoofed {
		req.Header.Set(k, "evil")
	}
	req.Header["X_Forwarded_Server"] = []string{"evil"}
	req.Header["X_Original_Url"] = []string{"/admin"}
	req.Header.Set("X-Forwarded-For", "203.0.113.1")
	req.Header.Set("X-Forwarded-Proto", "http")
	req.Header.Set("Accept", "text/html")
	httpproxy.Serve(httptest.NewRecorder(), req, httpproxy.Target{
		Transport: hostTransport{addr: backend.Listener.Addr().String()}, Host: "crm.internal.test",
	})
	for k, v := range seen {
		n := http.CanonicalHeaderKey(strings.ReplaceAll(k, "_", "-"))
		switch n {
		case "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto":
			continue
		}
		if slices.Contains(v, "evil") || slices.Contains(v, "/admin") {
			t.Errorf("client-supplied %s reached the target", k)
		}
	}
	if seen.Get("X-Forwarded-For") != "192.0.2.10" || seen.Get("X-Forwarded-Proto") != "https" || seen.Get("X-Forwarded-Host") != "crm.example.test" {
		t.Errorf("edge forwarding headers = %q %q %q", seen.Get("X-Forwarded-For"), seen.Get("X-Forwarded-Proto"), seen.Get("X-Forwarded-Host"))
	}
	if seen.Get("Accept") != "text/html" {
		t.Error("ordinary header dropped")
	}
}

// TestServeLimits covers FR-ACC-02: oversized bodies get 413 and an
// unreachable target gets 502, both through the error page.
func TestServeLimits(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer backend.Close()
	var codes []string
	target := httpproxy.Target{
		Transport:       hostTransport{addr: backend.Listener.Addr().String()},
		Host:            "crm.internal.test",
		MaxRequestBytes: 8,
		ErrorPage: func(w http.ResponseWriter, _ *http.Request, status int, code string) {
			codes = append(codes, code)
			w.WriteHeader(status)
		},
	}

	rec := httptest.NewRecorder()
	httpproxy.Serve(rec, httptest.NewRequest(http.MethodPost, "https://crm.example.test/", strings.NewReader("0123456789")), target)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("declared length: status %d", rec.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "https://crm.example.test/", io.NopCloser(strings.NewReader("0123456789")))
	req.ContentLength = -1
	rec = httptest.NewRecorder()
	httpproxy.Serve(rec, req, target)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("chunked body: status %d", rec.Code)
	}

	backend.Close()
	rec = httptest.NewRecorder()
	httpproxy.Serve(rec, httptest.NewRequest(http.MethodGet, "https://crm.example.test/", nil), target)
	if rec.Code != http.StatusBadGateway {
		t.Errorf("unreachable: status %d", rec.Code)
	}
	if strings.Join(codes, ",") != "request_too_large,request_too_large,target_unreachable" {
		t.Errorf("error codes = %v", codes)
	}
}

// TestServeRewritesRedirects_FR_ACC_02 covers FR-ACC-02 (ADR-0087, #48):
// a redirect from the target to its own host reaches the browser on the
// public origin; redirects elsewhere and the body are unchanged.
func TestServeRewritesRedirects_FR_ACC_02(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/own":
			// A target that builds its redirect from the Host header.
			w.Header().Set("Location", "http://"+r.Host+"/login?next=%2Fown")
			w.WriteHeader(http.StatusFound)
			_, _ = io.WriteString(w, "see http://"+r.Host+"/login")
		default:
			http.Redirect(w, r, "https://idp.example.test/auth", http.StatusFound)
		}
	}))
	defer backend.Close()
	target := httpproxy.Target{
		Transport:    hostTransport{addr: backend.Listener.Addr().String()},
		Host:         "crm.internal.test",
		PublicOrigin: "https://crm.example.test",
	}

	rec := httptest.NewRecorder()
	httpproxy.Serve(rec, httptest.NewRequest(http.MethodGet, "https://crm.example.test/own", nil), target)
	if got := rec.Header().Get("Location"); got != "https://crm.example.test/login?next=%2Fown" {
		t.Errorf("own redirect Location = %q", got)
	}
	if got := rec.Body.String(); got != "see http://crm.internal.test/login" {
		t.Errorf("body changed: %q", got)
	}

	rec = httptest.NewRecorder()
	httpproxy.Serve(rec, httptest.NewRequest(http.MethodGet, "https://crm.example.test/idp", nil), target)
	if got := rec.Header().Get("Location"); got != "https://idp.example.test/auth" {
		t.Errorf("foreign redirect Location = %q", got)
	}

	// Without a public origin nothing is rewritten.
	target.PublicOrigin = ""
	rec = httptest.NewRecorder()
	httpproxy.Serve(rec, httptest.NewRequest(http.MethodGet, "https://crm.example.test/own", nil), target)
	if got := rec.Header().Get("Location"); got != "http://crm.internal.test/login?next=%2Fown" {
		t.Errorf("Location without public origin = %q", got)
	}
}

// TestServeRewritesRedirectsToTargetPort_FR_ACC_02 covers FR-ACC-02
// (ADR-0087 amendment, #368): a target configured with its own base URL on a
// non-default port redirects to that port; with the target port known the
// redirect reaches the browser on the public origin. Other ports of the same
// host stay unchanged, and without a target port nothing changes.
func TestServeRewritesRedirectsToTargetPort_FR_ACC_02(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/own-port":
			http.Redirect(w, r, "http://wiki.internal.test:8080/start?x=1", http.StatusFound)
		case "/other-port":
			http.Redirect(w, r, "http://wiki.internal.test:9090/start", http.StatusFound)
		default:
			http.Redirect(w, r, "http://"+r.Host+"/plain", http.StatusFound)
		}
	}))
	defer backend.Close()
	target := httpproxy.Target{
		Transport:    hostTransport{addr: backend.Listener.Addr().String()},
		Host:         "wiki.internal.test",
		PublicOrigin: "https://wiki.example.test",
		TargetPort:   8080,
	}
	for path, want := range map[string]string{
		"/own-port":   "https://wiki.example.test/start?x=1",
		"/other-port": "http://wiki.internal.test:9090/start",
		"/plain":      "https://wiki.example.test/plain",
	} {
		rec := httptest.NewRecorder()
		httpproxy.Serve(rec, httptest.NewRequest(http.MethodGet, "https://wiki.example.test"+path, nil), target)
		if got := rec.Header().Get("Location"); got != want {
			t.Errorf("%s: Location = %q, want %q", path, got, want)
		}
	}

	target.TargetPort = 0
	rec := httptest.NewRecorder()
	httpproxy.Serve(rec, httptest.NewRequest(http.MethodGet, "https://wiki.example.test/own-port", nil), target)
	if got := rec.Header().Get("Location"); got != "http://wiki.internal.test:8080/start?x=1" {
		t.Errorf("without target port: Location = %q", got)
	}
}

// hostTransport sends every request to addr, like a tunnel stream transport.
type hostTransport struct{ addr string }

func (t hostTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Host = t.addr
	return http.DefaultTransport.RoundTrip(r)
}
