package edge

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// X-Forwarded-For from trusted HTTP proxies on the public listener
// (section 5.4, section 8.3, FR-POL-02, #173): a reverse proxy that
// terminates TLS in front of the data plane (the single-node front,
// ADR-0058) cannot send a PROXY protocol header before the data plane's
// own TLS, so it reports the client address in X-Forwarded-For instead.
// The header is read only from peers in the configured prefixes and is
// required from them; from any other peer it is ignored, so a client
// cannot choose its own address (ADR-0059).

// ParseForwardedProxies parses the CIDR prefixes (or single addresses) of
// reverse proxies whose X-Forwarded-For header the data plane trusts.
func ParseForwardedProxies(list []string) ([]netip.Prefix, error) {
	return parsePrefixes(list, "list only the proxies that set X-Forwarded-For")
}

// forwardedClient returns the client address a trusted proxy reported in
// X-Forwarded-For: the rightmost hop that is not itself a trusted proxy.
// ok is false when the header is missing or a hop to its right is not an
// address; the request is then refused, never served with the proxy's
// own address.
func forwardedClient(h http.Header, trusted []netip.Prefix) (netip.Addr, bool) {
	var hops []string
	for _, v := range h.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, ok := parseHop(hops[i])
		if !ok {
			return netip.Addr{}, false
		}
		if !inPrefixes(a, trusted) {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// parseHop parses one X-Forwarded-For element: an address, optionally
// with a port or in brackets.
func parseHop(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Addr().Zone() != "" {
			return netip.Addr{}, false
		}
		return ap.Addr().Unmap(), true
	}
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func inPrefixes(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// forwarded wraps a browser request handler: a request from a trusted
// proxy is served with the forwarded client address as its RemoteAddr,
// so rate limits, the request context (grant ctx claim) and the
// X-Forwarded-For sent to targets all see the client, not the proxy.
func (e *Edge) forwarded(serve func(http.ResponseWriter, *http.Request)) func(http.ResponseWriter, *http.Request) {
	if len(e.forwardedProxies) == 0 {
		return serve
	}
	return func(w http.ResponseWriter, r *http.Request) {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !inPrefixes(peer.Addr().Unmap(), e.forwardedProxies) {
			serve(w, r)
			return
		}
		// The front routes by host and sets the TLS server name to the
		// routed host. A connection it passes through untouched (the
		// tunnel host, TCP passthrough) also comes from its address but
		// carries the client's own TLS: there SNI and Host can differ, and
		// X-Forwarded-For is the client's. Such requests are refused.
		if r.TLS == nil || hostOnly(r.TLS.ServerName) != hostOnly(r.Host) {
			p := problemBody{Type: "misdirected", Title: "Misdirected request", Status: http.StatusMisdirectedRequest, Code: "bad_request"}
			p.cause = "request from a trusted proxy whose TLS server name does not match the Host header"
			writeProblem(w, r, p)
			return
		}
		client, ok := forwardedClient(r.Header, e.forwardedProxies)
		if !ok {
			p := probBadRequest("bad_request", "")
			p.cause = "request from a trusted proxy without a usable X-Forwarded-For client address"
			writeProblem(w, r, p)
			return
		}
		r2 := new(http.Request)
		*r2 = *r
		r2.RemoteAddr = net.JoinHostPort(client.String(), "0")
		serve(w, r2)
	}
}
