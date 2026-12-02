package edge_test

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// proxyHeaderV2 returns a PROXY protocol v2 header for a TCP4 client.
func proxyHeaderV2(src string) []byte {
	b := []byte("\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c")
	a := netip.MustParseAddr(src).As4()
	b = append(b, a[:]...)
	b = append(b, 127, 0, 0, 1)
	b = binary.BigEndian.AppendUint16(b, 40000)
	return binary.BigEndian.AppendUint16(b, 443)
}

// proxyClient is a browser-like client behind a load balancer that sends
// a PROXY protocol header for client address src (empty sends none).
func (h *harness) proxyClient(src string) *http.Client {
	c := h.client(false)
	tr := c.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", h.addr)
		if err != nil || src == "" {
			return conn, err
		}
		if _, err := conn.Write(proxyHeaderV2(src)); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
	tr.DisableKeepAlives = true
	return c
}

func withTrustedLoopback() harnessOption {
	return withOptions(func(o *edge.Options) {
		o.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	})
}

// TestProxyProtocolClientAddress covers #55, FR-POL-02 and section 8.3: behind a
// trusted load balancer the client address of the PROXY header reaches
// X-Forwarded-For and the request context sent to the control plane.
func TestProxyProtocolClientAddress(t *testing.T) {
	h := newHarness(t, withTrustedLoopback())
	h.tunnels.backends[crmID] = echoBackend("crm")
	c := h.proxyClient("203.0.113.7")
	login(c, aliceToken)
	resp, body := get(t, c, "https://"+crmHost+"/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	var e echoed
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatal(err)
	}
	if e.XFF != "203.0.113.7" {
		t.Fatalf("X-Forwarded-For %q, want the PROXY header address", e.XFF)
	}
	calls := h.api.CallsTo(edgev1.AccessService_Authorize_FullMethodName)
	if len(calls) == 0 {
		t.Fatal("no Authorize call")
	}
	if ip := calls[0].Requests[0].(*edgev1.AuthorizeRequest).GetContext().GetClientIp(); ip != "203.0.113.7" {
		t.Fatalf("request context client IP %q, want the PROXY header address", ip)
	}
}

// TestProxyProtocolRateLimitPerClient covers section 8.3 with #55: the
// per-IP rate limit counts the address of the PROXY header, so clients
// behind one load balancer do not share a bucket.
func TestProxyProtocolRateLimitPerClient(t *testing.T) {
	h := newHarness(t, withTrustedLoopback())
	// A frozen clock: no tokens refill while the test runs, however slow
	// the runner is.
	frozen := time.Now()
	h.edge.SetClock(func() time.Time { return frozen })
	a, b := h.proxyClient("203.0.113.7"), h.proxyClient("203.0.113.8")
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

// TestProxyProtocolTrustOnly covers #55 and FR-POL-02: a trusted peer without a header
// is refused, and a header from an untrusted peer is never parsed (the
// connection fails instead of adopting the forged address).
func TestProxyProtocolTrustOnly(t *testing.T) {
	t.Run("trusted peer without header", func(t *testing.T) {
		h := newHarness(t, withTrustedLoopback())
		resp, err := h.proxyClient("").Get("https://" + portalHost + "/")
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("request without PROXY header from a trusted peer succeeded")
		}
	})
	t.Run("untrusted peer with header", func(t *testing.T) {
		h := newHarness(t)
		conn, err := net.DialTimeout("tcp", h.addr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write(proxyHeaderV2("203.0.113.7"))
		tc := tls.Client(conn, &tls.Config{RootCAs: h.ca.Pool, ServerName: portalHost, MinVersion: tls.VersionTLS13})
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.Handshake(); err == nil {
			t.Fatal("TLS handshake succeeded after a PROXY header from an untrusted peer")
		}
	})
}

// TestProxyProtocolV1ClientAddress covers #55, FR-POL-02 and section 5.4
// for the text format: a version 1 header from a trusted load balancer sets
// the client address of the request context, through the real listener.
func TestProxyProtocolV1ClientAddress(t *testing.T) {
	h := newHarness(t, withTrustedLoopback())
	h.tunnels.backends[crmID] = echoBackend("crm")
	c := h.client(false)
	tr := c.Transport.(*http.Transport)
	tr.DisableKeepAlives = true
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", h.addr)
		if err != nil {
			return nil, err
		}
		if _, err := conn.Write([]byte("PROXY TCP6 2001:db8::7 ::1 40000 443\r\n")); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
	login(c, aliceToken)
	resp, body := get(t, c, "https://"+crmHost+"/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	var e echoed
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatal(err)
	}
	if e.XFF != "2001:db8::7" {
		t.Fatalf("X-Forwarded-For %q, want the v1 header address", e.XFF)
	}
	calls := h.api.CallsTo(edgev1.AccessService_Authorize_FullMethodName)
	if len(calls) == 0 || calls[0].Requests[0].(*edgev1.AuthorizeRequest).GetContext().GetClientIp() != "2001:db8::7" {
		t.Fatalf("Authorize calls %v, want the v1 header address in the request context", calls)
	}
}

// TestProxyProtocolSlowHeader covers #55, FR-POL-02 and section 5.4: the
// PROXY header deadline covers the whole header, so a trusted peer that sends it byte
// by byte, each byte well inside the deadline, is still cut off once the
// deadline has passed; a header sent at once with the same deadline works.
func TestProxyProtocolSlowHeader(t *testing.T) {
	h := newHarness(t, withTrustedLoopback())
	const deadline = time.Second
	h.edge.SetProxyHeaderTimeout(deadline)

	conn, err := net.DialTimeout("tcp", h.addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	hdr := proxyHeaderV2("203.0.113.7")
	start := time.Now()
	sent := 0
	for _, b := range hdr {
		if _, err := conn.Write([]byte{b}); err != nil {
			break // the edge closed the connection
		}
		sent++
		time.Sleep(deadline / 10)
	}
	if sent == len(hdr) {
		// Every byte was accepted by the socket; the edge must still have
		// closed the connection instead of starting the TLS handshake.
		tc := tls.Client(conn, &tls.Config{RootCAs: h.ca.Pool, ServerName: portalHost, MinVersion: tls.VersionTLS13})
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.Handshake(); err == nil {
			t.Fatalf("TLS handshake succeeded after a header trickled over %v", time.Since(start))
		}
	}
	if elapsed := time.Since(start); elapsed < deadline {
		t.Fatalf("header trickle ended after %v, before the deadline", elapsed)
	}

	// The same short deadline does not hurt a header sent at once.
	c := h.proxyClient("203.0.113.8")
	resp, err := c.Get("https://" + portalHost + "/api/portal/v1/login-options")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}
