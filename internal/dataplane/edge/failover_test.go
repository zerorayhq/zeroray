package edge_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// groupTunnels is a TunnelServer for one ray group of two rays, A and
// B, whose streams end in a backend that names the ray. It balances new
// streams to the ray with fewer open streams, as the tunnel server does
// (section 5.5). kill makes a ray die as a crashed container does: its
// open streams end and it takes no new ones.
type groupTunnels struct {
	mu    sync.Mutex
	dead  map[string]bool
	conns map[string]map[net.Conn]struct{}
}

func newGroupTunnels() *groupTunnels {
	return &groupTunnels{dead: map[string]bool{}, conns: map[string]map[net.Conn]struct{}{"A": {}, "B": {}}}
}

func (g *groupTunnels) ServeTunnel(_ context.Context, conn *tls.Conn) error { return conn.Close() }
func (g *groupTunnels) ApplyConfig(*edgev1.ConfigSnapshot)                  {}
func (g *groupTunnels) ApplyRevocations([]*edgev1.Revocation, bool)         {}

func (g *groupTunnels) OpenStream(_ context.Context, group string, open *tunnelv1.StreamOpen) (net.Conn, *tunnelv1.StreamOpenResult, error) {
	if group != groupID || open.GetAccessGrant() == "" {
		return nil, nil, edge.ErrNoTunnel
	}
	g.mu.Lock()
	ray := ""
	for _, r := range []string{"A", "B"} {
		if !g.dead[r] && (ray == "" || len(g.conns[r]) < len(g.conns[ray])) {
			ray = r
		}
	}
	if ray == "" {
		g.mu.Unlock()
		return nil, nil, edge.ErrNoTunnel
	}
	client, server := net.Pipe()
	g.conns[ray][server] = struct{}{}
	g.mu.Unlock()
	go func() {
		serveOne(server, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, ray) }))
		g.mu.Lock()
		delete(g.conns[ray], server)
		g.mu.Unlock()
	}()
	return client, &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Accept{Accept: &tunnelv1.StreamAccept{RayId: rayID}}}, nil
}

func (g *groupTunnels) kill(ray string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dead[ray] = true
	for c := range g.conns[ray] {
		_ = c.Close()
	}
}

// alternatingAddresses gives every request the next client address of a
// list in X-Forwarded-For, as a load balancer that replaces the client's
// address with one of its own per connection makes the data plane see it
// (k3d's ServiceLB with externalTrafficPolicy Cluster).
type alternatingAddresses struct {
	next  http.RoundTripper
	addrs []string
	n     atomic.Uint64
}

func (t *alternatingAddresses) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", t.addrs[t.n.Add(1)%uint64(len(t.addrs))])
	return t.next.RoundTrip(r)
}

// TestRayFailoverUnderConcurrentClientContexts covers FR-CON-03 and
// section 7.5 (#197): one client's concurrent requests reach the data plane
// with alternating client addresses while two rays of the group serve the
// application. Both rays answer; after one is killed, every request
// succeeds through the other at once, and no request fails because another
// client context of the same session was re-authorized in between (the
// data plane used to tear the session's grant down on every change, which
// failed concurrent dials with "edge: grant revoked" and then ran the
// session into its decision limit).
func TestRayFailoverUnderConcurrentClientContexts_FR_CON_03(t *testing.T) {
	rays := newGroupTunnels()
	h := newHarness(t, withForwarded("127.0.0.0/8"), withOptions(func(o *edge.Options) { o.Tunnels = rays }))
	c := h.client(false)
	c.Transport = &alternatingAddresses{next: c.Transport, addrs: []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}}
	login(c, aliceToken)
	if resp, body := get(t, c, "https://"+crmHost+"/"); resp.StatusCode != http.StatusOK {
		t.Fatalf("first request: status %d: %s", resp.StatusCode, body)
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	ask := func() string {
		resp, err := c.Get("https://" + crmHost + "/")
		if err != nil {
			return "error: " + err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			return fmt.Sprintf("status %d", resp.StatusCode)
		}
		return string(b)
	}
	burst := func() []string {
		out := make([]string, 6)
		var wg sync.WaitGroup
		for i := range out {
			wg.Add(1)
			go func() { defer wg.Done(); out[i] = ask() }()
		}
		wg.Wait()
		return out
	}
	tally := func(answers []string) map[string]int {
		n := map[string]int{}
		for _, a := range answers {
			n[a]++
		}
		return n
	}

	var before []string
	for range 10 {
		before = append(before, burst()...)
	}
	if n := tally(before); n["A"] == 0 || n["B"] == 0 || n["A"]+n["B"] != len(before) {
		t.Fatalf("answers before the kill: %v, want both rays and no failure", n)
	}

	// Ray A dies while the bursts go on. Requests in flight on it at that
	// moment may fail; every burst sent after it must be answered by ray B
	// alone (FR-CON-03 allows 5 seconds; the data plane must add nothing).
	var killed atomic.Bool
	go func() {
		time.Sleep(50 * time.Millisecond)
		rays.kill("A")
		killed.Store(true)
	}()
	var after []string
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); {
		dead := killed.Load()
		answers := burst()
		if dead {
			after = append(after, answers...)
		}
	}
	if n := tally(after); len(after) == 0 || n["B"] != len(after) {
		t.Fatalf("answers to requests sent after ray A was killed: %v, want ray B only and no failure", n)
	}
}
