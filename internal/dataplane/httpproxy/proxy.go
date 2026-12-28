// Package httpproxy is the HTTP reverse proxy of the data plane
// (specification section 5.4, FR-ACC-02, WS4). It forwards one request of an
// authorized session to its application through a transport whose
// connections are tunnel streams, and enforces the web security rules of
// section 8.3: ZeroRay cookies never reach the target, target cookies stay
// host-only on the application hostname, client-supplied identity and
// forwarding headers are replaced, and hop-by-hop headers are dropped.
// Redirects to the target's own origin are rewritten to the application's
// public origin (ADR-0087). WebSocket upgrades and server-sent events pass through.
package httpproxy

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
)

// Cookie name prefixes reserved for ZeroRay (IF-6). Cookies with these
// names are removed from requests to targets and from target responses.
var reservedCookiePrefixes = []string{"__Host-zeroray-", "__Secure-zeroray-", "zeroray-"}

// IdentityHeaders are injected when an application enables them (section 5.4).
const (
	HeaderUser   = "X-Zeroray-User"
	HeaderGroups = "X-Zeroray-Groups"
)

// Identity is the session user for identity header injection.
type Identity struct {
	User   string
	Groups []string
}

// Target describes where and how one request is proxied.
type Target struct {
	// Transport opens connections to the target; for applications these are
	// tunnel streams that carry the access grant.
	Transport http.RoundTripper
	// Host is the Host header sent to the target.
	Host string
	// PublicOrigin is the application's public origin,
	// `https://<application host>[:port]`. When set, absolute URLs in
	// Location, Content-Location and Refresh that name Host or the
	// application host are rewritten to it (ADR-0087).
	PublicOrigin string
	// TargetPort is the target's port, or 0 when unknown. With PublicOrigin
	// set, absolute URLs that name Host with this port are rewritten too
	// (ADR-0087 amendment, #368). It is never dialled.
	TargetPort uint32
	// MaxRequestBytes limits the request body; 0 means unlimited.
	MaxRequestBytes int64
	// Identity, when set, is injected as identity headers.
	Identity *Identity
	// ErrorPage writes the response when the target cannot be reached.
	ErrorPage func(w http.ResponseWriter, r *http.Request, status int, code string)
	Logger    *slog.Logger
}

// Serve proxies r to the target.
func Serve(w http.ResponseWriter, r *http.Request, t Target) {
	if t.MaxRequestBytes > 0 {
		if r.ContentLength > t.MaxRequestBytes {
			t.errorPage(w, r, http.StatusRequestEntityTooLarge, "request_too_large")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, t.MaxRequestBytes)
	}
	var origins *originRewriter
	if t.PublicOrigin != "" {
		pub := strings.TrimPrefix(t.PublicOrigin, "https://")
		pubHost := pub
		if a, ok := parseAuthority(pub); ok {
			pubHost = a.host
		}
		hosts := []string{t.Host, pubHost}
		if a, ok := parseAuthority(t.Host); ok && a.port == "" && t.TargetPort > 0 && t.TargetPort <= 65535 {
			hosts = append(hosts, net.JoinHostPort(a.host, strconv.FormatUint(uint64(t.TargetPort), 10)))
		}
		origins = newOriginRewriter(t.PublicOrigin, hosts...)
	}
	rp := &httputil.ReverseProxy{
		Transport: t.Transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = t.Host
			pr.Out.Host = t.Host
			// Rewrite has already removed client-supplied Forwarded,
			// X-Forwarded-For, -Host and -Proto. Drop every other
			// client-supplied forwarding or URL-override header, which a
			// target may trust as if a proxy had set it (#148), then set
			// ours from the real client.
			stripForwarding(pr.Out.Header)
			pr.SetXForwarded()
			StripReservedCookies(pr.Out.Header)
			// Drop client-supplied identity headers, also in the underscore
			// spelling that CGI-style targets fold into the same variable.
			for k := range pr.Out.Header {
				if strings.HasPrefix(strings.ReplaceAll(http.CanonicalHeaderKey(k), "_", "-"), "X-Zeroray-") ||
					strings.HasPrefix(strings.ToUpper(k), "X_ZERORAY_") {
					delete(pr.Out.Header, k)
				}
			}
			if t.Identity != nil {
				pr.Out.Header.Set(HeaderUser, t.Identity.User)
				pr.Out.Header.Set(HeaderGroups, strings.Join(t.Identity.Groups, ","))
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			RewriteSetCookies(resp.Header)
			origins.rewriteHeaders(resp.Header)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				t.errorPage(w, r, http.StatusRequestEntityTooLarge, "request_too_large")
				return
			}
			if r.Context().Err() == nil && t.Logger != nil {
				t.Logger.WarnContext(r.Context(), "proxy request failed", "error", err)
			}
			t.errorPage(w, r, http.StatusBadGateway, "target_unreachable")
		},
	}
	rp.ServeHTTP(w, r)
}

func (t Target) errorPage(w http.ResponseWriter, r *http.Request, status int, code string) {
	if t.ErrorPage != nil {
		t.ErrorPage(w, r, status, code)
		return
	}
	http.Error(w, http.StatusText(status), status)
}

func reserved(name string) bool {
	for _, p := range reservedCookiePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// StripReservedCookies removes ZeroRay cookies from the Cookie headers of
// a request to a target (section 8.3). Other cookies are kept byte for byte.
func StripReservedCookies(h http.Header) {
	lines := h.Values("Cookie")
	if len(lines) == 0 {
		return
	}
	var kept []string
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			name, _, _ := strings.Cut(p, "=")
			if !reserved(strings.TrimSpace(name)) {
				kept = append(kept, p)
			}
		}
	}
	h.Del("Cookie")
	if len(kept) > 0 {
		h.Set("Cookie", strings.Join(kept, "; "))
	}
}

// spoofableHeaders are request headers that proxies set and targets trust:
// client addresses and URL overrides. Clients must not set them (#148).
var spoofableHeaders = map[string]bool{
	"X-Real-Ip":           true,
	"X-Client-Ip":         true,
	"X-Cluster-Client-Ip": true,
	"True-Client-Ip":      true,
	"X-Original-Url":      true,
	"X-Original-Uri":      true,
	"X-Rewrite-Url":       true,
	"X-Original-Host":     true,
	"X-Host":              true,
}

// stripForwarding removes client-supplied X-Forwarded-* headers and the
// spoofableHeaders, also in the underscore spelling that CGI-style targets
// fold into the same variable.
func stripForwarding(h http.Header) {
	for k := range h {
		n := http.CanonicalHeaderKey(strings.ReplaceAll(k, "_", "-"))
		if strings.HasPrefix(n, "X-Forwarded-") || spoofableHeaders[n] {
			delete(h, k)
		}
	}
}

// RewriteSetCookies makes target cookies host-only on the application
// hostname: the Domain attribute is removed, so a target cannot set cookies
// for the base domain that other applications would receive. Cookies with
// reserved names are dropped, so a target cannot overwrite ZeroRay
// cookies. Unparseable Set-Cookie lines are dropped.
func RewriteSetCookies(h http.Header) {
	lines := h.Values("Set-Cookie")
	if len(lines) == 0 {
		return
	}
	h.Del("Set-Cookie")
	for _, line := range lines {
		c, err := http.ParseSetCookie(line)
		if err != nil || reserved(c.Name) {
			continue
		}
		if c.Domain == "" {
			h.Add("Set-Cookie", line)
			continue
		}
		c.Domain = ""
		if s := c.String(); s != "" {
			h.Add("Set-Cookie", s)
		}
	}
}

// ReturnURL builds the absolute URL of r on host for authentication
// redirects.
func ReturnURL(r *http.Request, host string) string {
	u := url.URL{Scheme: "https", Host: host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
	return u.String()
}
