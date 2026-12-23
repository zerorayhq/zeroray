package httpproxy

import (
	"net/http"
	"strings"
)

// Response headers whose URL is rewritten to the public origin (ADR-0087).
var rewrittenURLHeaders = []string{"Location", "Content-Location"}

// authority is a host the target may believe it is, with an optional port.
type authority struct {
	host string // lowercase, without brackets or trailing dot
	port string // empty when the Host value names no port
}

// originRewriter rewrites absolute URLs that name the target's own origin
// to the application's public origin (ADR-0087, FR-ACC-02, issue #48).
type originRewriter struct {
	public string // "https://<application host>[:port]"
	match  []authority
}

// newOriginRewriter returns a rewriter to public for URLs naming one of
// hosts (Host header values, with or without a port). It returns nil when
// public is empty.
func newOriginRewriter(public string, hosts ...string) *originRewriter {
	if public == "" {
		return nil
	}
	o := &originRewriter{public: strings.TrimSuffix(public, "/")}
	for _, h := range hosts {
		if a, ok := parseAuthority(h); ok && a.host != "" {
			o.match = append(o.match, a)
		}
	}
	return o
}

// rewriteHeaders rewrites Location, Content-Location and the URL of
// Refresh in h. Bodies are never rewritten.
func (o *originRewriter) rewriteHeaders(h http.Header) {
	if o == nil {
		return
	}
	for _, name := range rewrittenURLHeaders {
		vs := h[http.CanonicalHeaderKey(name)]
		for i, v := range vs {
			if nv, ok := o.rewriteURL(v); ok {
				vs[i] = nv
			}
		}
	}
	vs := h["Refresh"]
	for i, v := range vs {
		if nv, ok := o.rewriteRefresh(v); ok {
			vs[i] = nv
		}
	}
}

// rewriteURL replaces the scheme and authority of raw with the public
// origin when raw is an absolute (or protocol-relative) http or https URL
// whose host and port name the target. Path, query and fragment are kept
// byte for byte. Anything else is left alone.
func (o *originRewriter) rewriteURL(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	var scheme, rest string
	switch {
	case strings.HasPrefix(s, "//"):
		rest = s[2:]
	default:
		i := strings.Index(s, "://")
		if i <= 0 {
			return raw, false
		}
		scheme = strings.ToLower(s[:i])
		if scheme != "http" && scheme != "https" {
			return raw, false
		}
		rest = s[i+3:]
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	a, ok := parseAuthority(rest[:end])
	if !ok || !o.matches(scheme, a) {
		return raw, false
	}
	return o.public + rest[end:], true
}

// matches reports whether a URL with scheme (empty for a protocol-relative
// URL) and authority a names one of the target's authorities.
func (o *originRewriter) matches(scheme string, a authority) bool {
	for _, m := range o.match {
		if m.host != a.host {
			continue
		}
		switch {
		case a.port == m.port:
			return true
		case m.port == "":
			// The Host value names no port: accept the default port of the URL's scheme.
			if isDefaultPort(scheme, a.port) {
				return true
			}
		case a.port == "":
			// The URL names no port: it means the scheme's default port.
			if isDefaultPort(scheme, m.port) {
				return true
			}
		}
	}
	return false
}

// isDefaultPort reports whether port is the default port of scheme; for a
// protocol-relative URL (empty scheme) either default port counts.
func isDefaultPort(scheme, port string) bool {
	switch scheme {
	case "http":
		return port == "80"
	case "https":
		return port == "443"
	default:
		return port == "80" || port == "443"
	}
}

// parseAuthority splits host[:port] as it appears in a URL or a Host
// header. It refuses user information, backslashes and non-numeric ports,
// so that such URLs are never rewritten.
func parseAuthority(s string) (authority, bool) {
	if s == "" || strings.ContainsAny(s, "@\\ \t%") {
		return authority{}, false
	}
	host, port := s, ""
	if strings.HasPrefix(s, "[") {
		i := strings.IndexByte(s, ']')
		if i < 0 {
			return authority{}, false
		}
		host, port = s[1:i], s[i+1:]
		if port != "" {
			if port[0] != ':' {
				return authority{}, false
			}
			port = port[1:]
		}
	} else if i := strings.LastIndexByte(s, ':'); i >= 0 {
		host, port = s[:i], s[i+1:]
		if strings.Contains(host, ":") {
			return authority{}, false
		}
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return authority{}, false
		}
	}
	return authority{host: strings.TrimSuffix(strings.ToLower(host), "."), port: port}, true
}

// rewriteRefresh rewrites the URL of a Refresh header value
// (`<delay>; url=<url>`, `<delay>, <url>`, optionally quoted).
func (o *originRewriter) rewriteRefresh(v string) (string, bool) {
	i := strings.IndexAny(v, ";,")
	if i < 0 {
		return v, false
	}
	j := i + 1
	for j < len(v) && (v[j] == ' ' || v[j] == '\t') {
		j++
	}
	if len(v)-j >= 3 && strings.EqualFold(v[j:j+3], "url") {
		k := j + 3
		for k < len(v) && (v[k] == ' ' || v[k] == '\t') {
			k++
		}
		if k < len(v) && v[k] == '=' {
			j = k + 1
			for j < len(v) && (v[j] == ' ' || v[j] == '\t') {
				j++
			}
		}
	}
	end := len(v)
	if j < len(v) && (v[j] == '\'' || v[j] == '"') {
		q := v[j]
		j++
		if k := strings.IndexByte(v[j:], q); k >= 0 {
			end = j + k
		}
	}
	nv, ok := o.rewriteURL(v[j:end])
	if !ok {
		return v, false
	}
	return v[:j] + nv + v[end:], true
}
