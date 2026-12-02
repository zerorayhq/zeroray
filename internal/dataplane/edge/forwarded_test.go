package edge_test

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// xffTransport adds an X-Forwarded-For header to every request, as a
// TLS-terminating reverse proxy in front of the data plane does.
type xffTransport struct {
	next http.RoundTripper
	xff  string
}

func (t xffTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if t.xff != "" {
		r.Header.Set("X-Forwarded-For", t.xff)
	}
	return t.next.RoundTrip(r)
}

// xffClient is a browser-like client whose requests carry xff (empty
// sends none).
func (h *harness) xffClient(xff string) *http.Client {
	c := h.client(false)
	c.Transport = xffTransport{next: c.Transport, xff: xff}
	return c
}

func withForwarded(prefixes ...string) harnessOption {
	return withOptions(func(o *edge.Options) {
		for _, p := range prefixes {
			o.ForwardedProxies = append(o.ForwardedProxies, netip.MustParsePrefix(p))
		}
	})
}

// clientAddressSeen fetches the application through c and returns the
// X-Forwarded-For the target received and the client IP of the request
// context sent to the control plane.
func clientAddressSeen(t *testing.T, h *harness, c *http.Client) (xff, ctxIP string) {
	t.Helper()
	h.tunnels.backends[crmID] = echoBackend("crm")
	login(c, aliceToken)
	resp, body := get(t, c, "https://"+crmHost+"/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	var e echoed
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatal(err)
	}
	calls := h.api.CallsTo(edgev1.AccessService_Authorize_FullMethodName)
	if len(calls) == 0 {
		t.Fatal("no Authorize call")
	}
	return e.XFF, calls[len(calls)-1].Requests[0].(*edgev1.AuthorizeRequest).GetContext().GetClientIp()
}

// TestForwardedClientAddress covers #173, FR-POL-02 and section 8.3:
// behind a trusted TLS-terminating proxy the rightmost untrusted
// X-Forwarded-For hop is the client address for the target's
// X-Forwarded-For and the request context (grant ctx claim, policy).
func TestForwardedClientAddress(t *testing.T) {
	for _, tc := range []struct{ name, xff, want string }{
		{"single hop", "203.0.113.7", "203.0.113.7"},
		{"client-supplied hops on the left are skipped", "198.51.100.1, 203.0.113.7", "203.0.113.7"},
		{"trusted hops on the right are skipped", "203.0.113.7, 127.0.0.9", "203.0.113.7"},
		{"port and IPv6", "[2001:db8::7]:4711", "2001:db8::7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, withForwarded("127.0.0.0/8"))
			xff, ip := clientAddressSeen(t, h, h.xffClient(tc.xff))
			if xff != tc.want || ip != tc.want {
				t.Fatalf("target X-Forwarded-For %q, request context %q; want %q", xff, ip, tc.want)
			}
		})
	}
}

// TestForwardedUntrustedPeer covers #173, FR-POL-02 and section 8.3: a
// peer outside the trusted prefixes cannot choose its address with
// X-Forwarded-For.
func TestForwardedUntrustedPeer(t *testing.T) {
	for name, opt := range map[string]harnessOption{
		"no trusted proxies":  withOptions(func(*edge.Options) {}),
		"other trusted range": withForwarded("192.0.2.0/24"),
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, opt)
			xff, ip := clientAddressSeen(t, h, h.xffClient("203.0.113.7"))
			if xff != "127.0.0.1" || ip != "127.0.0.1" {
				t.Fatalf("target X-Forwarded-For %q, request context %q; want the peer address", xff, ip)
			}
		})
	}
}

// TestForwardedFailClosed covers #173 and FR-POL-02: a request from a
// trusted proxy without a usable client address is refused, never served
// with the proxy's own address.
func TestForwardedFailClosed(t *testing.T) {
	for name, xff := range map[string]string{
		"no header":         "",
		"only trusted hops": "127.0.0.5, 127.0.0.6",
		"malformed hop":     "203.0.113.7, unknown",
		"zone":              "fe80::1%eth0",
		"zone with port":    "[fe80::1%eth0]:80",
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, withForwarded("127.0.0.0/8"))
			h.tunnels.backends[crmID] = echoBackend("crm")
			c := h.xffClient(xff)
			login(c, aliceToken)
			for _, u := range []string{"https://" + crmHost + "/", "https://" + portalHost + "/api/portal/v1/session"} {
				if resp, body := get(t, c, u); resp.StatusCode != http.StatusBadRequest {
					t.Fatalf("%s: status %d, want 400: %s", u, resp.StatusCode, body)
				}
			}
			if calls := h.api.CallsTo(edgev1.AccessService_Authorize_FullMethodName); len(calls) != 0 {
				t.Fatal("Authorize called for a refused request")
			}
		})
	}
}

// TestForwardedSNIMismatch covers #173, FR-POL-02 and section 8.3: a
// connection that reaches the data plane through the trusted proxy's
// TCP passthrough (the tunnel host) carries the client's own TLS; when
// its server name differs from the Host header, X-Forwarded-For could be
// the client's, so the request is refused (421) for the portal and for
// application hosts.
func TestForwardedSNIMismatch(t *testing.T) {
	for _, tc := range []struct{ sni, url string }{
		{"tunnel." + baseDomain, "https://" + crmHost + "/"},
		{"tunnel." + baseDomain, "https://" + portalHost + "/api/portal/v1/session"},
		{portalHost, "https://" + crmHost + "/"},
		{crmHost, "https://" + portalHost + "/"},
	} {
		t.Run(tc.sni+" "+tc.url, func(t *testing.T) {
			h := newHarness(t, withForwarded("127.0.0.0/8"))
			h.tunnels.backends[crmID] = echoBackend("crm")
			c := h.client(false)
			tr := c.Transport.(*http.Transport)
			tr.TLSClientConfig = tr.TLSClientConfig.Clone()
			tr.TLSClientConfig.ServerName = tc.sni
			// The edge serves certificates for the tunnel host from the
			// control plane; the test only needs the request to arrive.
			tr.TLSClientConfig.InsecureSkipVerify = true // #nosec G402 -- test client, SNI mismatch on purpose
			c.Transport = xffTransport{next: tr, xff: "203.0.113.7"}
			login(c, aliceToken)
			if resp, body := get(t, c, tc.url); resp.StatusCode != http.StatusMisdirectedRequest {
				t.Fatalf("status %d, want 421: %s", resp.StatusCode, body)
			}
			if calls := h.api.CallsTo(edgev1.AccessService_Authorize_FullMethodName); len(calls) != 0 {
				t.Fatal("Authorize called for a refused request")
			}
		})
	}
}

// TestForwardedRateLimitPerClient covers section 8.3 with #173: clients
// behind one trusted proxy do not share a rate limit bucket.
func TestForwardedRateLimitPerClient(t *testing.T) {
	h := newHarness(t, withForwarded("127.0.0.0/8"))
	frozen := time.Now()
	h.edge.SetClock(func() time.Time { return frozen })
	a, b := h.xffClient("203.0.113.7"), h.xffClient("203.0.113.8")
	a.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	b.CheckRedirect = a.CheckRedirect
	limited := false
	for range 40 {
		if resp, _ := get(t, a, "https://"+portalHost+"/api/portal/v1/auth/start"); resp.StatusCode == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("client A never rate limited")
	}
	if resp, _ := get(t, b, "https://"+portalHost+"/api/portal/v1/auth/start"); resp.StatusCode == http.StatusTooManyRequests {
		t.Fatal("client B shares client A's bucket")
	}
}
