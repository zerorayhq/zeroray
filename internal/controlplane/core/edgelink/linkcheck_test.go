package edgelink_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	testpb "google.golang.org/grpc/interop/grpc_testing"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// liveReplica is a data plane replica with a trusted certificate that
// keeps every edge link open until the control plane closes it.
type liveReplica struct {
	addr string
	mu   sync.Mutex
	open int // links currently open
	all  int // links accepted
}

func (r *liveReplica) counts() (open, all int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.open, r.all
}

// startLiveReplica presents a newly issued certificate on every
// handshake, the way a replica does after each renewal.
func startLiveReplica(t *testing.T, ca *mtlstest.CA, name string) *liveReplica {
	t.Helper()
	return startReplica(t, ca, name, false)
}

// startReplica is startLiveReplica; fixed presents one certificate on
// every handshake (a replica that has not stored its renewal).
func startReplica(t *testing.T, ca *mtlstest.CA, name string, fixed bool) *liveReplica {
	t.Helper()
	var f atomic.Bool
	f.Store(fixed)
	return startSwitchingReplica(t, ca, name, &f)
}

// startSwitchingReplica is startReplica whose fixed certificate can be
// switched off, as when the replica stores its renewal.
func startSwitchingReplica(t *testing.T, ca *mtlstest.CA, name string, fixed *atomic.Bool) *liveReplica {
	t.Helper()
	opts := mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleDataPlane, Name: name}.URL()}, Server: true}
	cert := ca.Issue(t, opts)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{edgelink.ALPN}, ClientAuth: tls.RequireAnyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if fixed.Load() {
				return &cert, nil
			}
			c := ca.Issue(t, opts)
			return &c, nil
		}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	r := &liveReplica{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				tc := tls.Server(c, cfg)
				if tc.Handshake() != nil {
					_ = tc.Close()
					return
				}
				r.mu.Lock()
				r.open++
				r.all++
				r.mu.Unlock()
				_, _ = tc.Read(make([]byte, 1)) // until the control plane closes it
				_ = tc.Close()
				r.mu.Lock()
				r.open--
				r.mu.Unlock()
			}()
		}
	}()
	return r
}

// checkDialer starts a Dialer to target whose Check answers what check
// holds and counts its calls.
func checkDialer(t *testing.T, ca *mtlstest.CA, target string, check *atomic.Int32, checkErr *atomic.Bool, calls *atomic.Int32, opts ...func(*edgelink.Dialer)) *edgelink.Dialer {
	t.Helper()
	cp := ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}.URL()}, Client: true, Server: true})
	cfg, err := mtls.MutualClientConfig(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cp, nil }, ca.Pool, mtls.AllowRoles(mtls.RoleDataPlane))
	if err != nil {
		t.Fatal(err)
	}
	lis := edgelink.NewListener()
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = c.Read(make([]byte, 1)); _ = c.Close() }()
		}
	}()
	d := &edgelink.Dialer{Targets: []string{target}, TLS: cfg, Listener: lis,
		Check: func(_ context.Context, chain [][]byte) (edgelink.LinkAction, error) {
			calls.Add(1)
			if len(chain) == 0 {
				return edgelink.LinkClose, nil
			}
			if checkErr.Load() {
				return edgelink.LinkKeep, errors.New("database unavailable")
			}
			return edgelink.LinkAction(check.Load()), nil
		}}
	for _, o := range opts {
		o(d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = d.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = lis.Close() })
	return d
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestDialerChecksLinks covers the edge link side of per-replica
// revocation and certificate renewal (section 8.4, #128, #130):
//   - a link whose certificate Check judges revoked is refused right after
//     the handshake and closed at once when it is judged revoked later;
//   - a superseded link is replaced make before break, so the replica
//     always has a link;
//   - when the state is unknown (database down) the link is kept.
func TestDialerChecksLinks(t *testing.T) {
	ca := mtlstest.NewCA(t, "internal CA")
	dp := startLiveReplica(t, ca, "dataplane-0")
	var action atomic.Int32
	var unknown atomic.Bool
	var calls atomic.Int32
	action.Store(int32(edgelink.LinkKeep))
	d := checkDialer(t, ca, dp.addr, &action, &unknown, &calls)
	ctx := context.Background()

	eventually(t, "the first link", func() bool { return len(d.Up()) == 1 })
	if calls.Load() < 1 {
		t.Fatal("the link was offered without a check")
	}

	// Superseded: a second link comes up before the first closes.
	action.Store(int32(edgelink.LinkReplace))
	if n := d.CheckLinks(ctx); n != 0 {
		t.Fatalf("CheckLinks closed %d links for a superseded certificate", n)
	}
	action.Store(int32(edgelink.LinkKeep)) // the new link presents the newest certificate
	eventually(t, "the replacement link", func() bool { _, all := dp.counts(); return all == 2 })
	eventually(t, "the old link to close", func() bool { open, _ := dp.counts(); return open == 1 })
	if len(d.Up()) != 1 {
		t.Fatalf("links up after the replacement: %v", d.Up())
	}

	// Unknown state: the link stays.
	unknown.Store(true)
	if n := d.CheckLinks(ctx); n != 0 {
		t.Fatalf("CheckLinks closed %d links while the state was unknown", n)
	}
	unknown.Store(false)
	if open, _ := dp.counts(); open != 1 {
		t.Fatalf("%d links open after an unknown state", open)
	}

	// Revoked: closed at once and refused on every redial.
	action.Store(int32(edgelink.LinkClose))
	if n := d.CheckLinks(ctx); n != 1 {
		t.Fatalf("CheckLinks closed %d links for a revoked certificate, want 1", n)
	}
	eventually(t, "the revoked link to close", func() bool { open, _ := dp.counts(); return open == 0 })
	before := calls.Load()
	eventually(t, "a refused redial", func() bool { return calls.Load() > before })
	time.Sleep(300 * time.Millisecond)
	if up := d.Up(); len(up) != 0 {
		t.Fatalf("revoked replica has a link: %v", up)
	}
	// A redial in flight is open on the replica's side until the dialer
	// refuses it right after the handshake; none stays open.
	eventually(t, "no open link on the revoked replica", func() bool { open, _ := dp.counts(); return open == 0 })

	// Revoked, then the state becomes unknown (database blip): the last
	// verdict stands, so every redial is still refused (ADR-0049 decision 3).
	unknown.Store(true)
	before = calls.Load()
	eventually(t, "redials during the unknown state", func() bool { return calls.Load() > before+1 })
	if up := d.Up(); len(up) != 0 {
		t.Fatalf("revoked replica got a link while the state was unknown: %v", up)
	}
	eventually(t, "no open link on the revoked replica while the state is unknown", func() bool { open, _ := dp.counts(); return open == 0 })

	// Once the replica is judged current again (re-joined), it is admitted.
	unknown.Store(false)
	action.Store(int32(edgelink.LinkKeep))
	eventually(t, "the link after the replica is current again", func() bool { return len(d.Up()) == 1 })
}

// TestDialerUnknownStateAdmitsUnjudgedPeer proves that an unknown state
// does not turn into an edge link outage: a peer never judged revoked is
// admitted and kept while Check fails (ADR-0049 decision 3, NFR-HA-02).
func TestDialerUnknownStateAdmitsUnjudgedPeer(t *testing.T) {
	ca := mtlstest.NewCA(t, "internal CA")
	dp := startLiveReplica(t, ca, "dataplane-0")
	var action atomic.Int32
	var unknown atomic.Bool
	var calls atomic.Int32
	unknown.Store(true)
	d := checkDialer(t, ca, dp.addr, &action, &unknown, &calls)
	eventually(t, "the link despite the unknown state", func() bool { return len(d.Up()) == 1 })
	if n := d.CheckLinks(context.Background()); n != 0 {
		t.Fatalf("CheckLinks closed %d links of an unjudged peer", n)
	}
}

// TestDialerReplaceBackoff proves that a link which stays superseded after
// its replacement (the replica has not switched to its new certificate)
// is not replaced again on the next check (#130).
func TestDialerReplaceBackoff(t *testing.T) {
	ca := mtlstest.NewCA(t, "internal CA")
	dp := startLiveReplica(t, ca, "dataplane-0")
	var action atomic.Int32
	var unknown atomic.Bool
	var calls atomic.Int32
	d := checkDialer(t, ca, dp.addr, &action, &unknown, &calls)
	ctx := context.Background()
	eventually(t, "the first link", func() bool { return len(d.Up()) == 1 })
	action.Store(int32(edgelink.LinkReplace))
	d.CheckLinks(ctx)
	eventually(t, "the replacement link", func() bool { _, all := dp.counts(); return all == 2 })
	eventually(t, "the old link to close", func() bool { open, _ := dp.counts(); return open == 1 })
	for range 3 {
		d.CheckLinks(ctx)
	}
	time.Sleep(300 * time.Millisecond)
	if _, all := dp.counts(); all != 2 {
		t.Fatalf("a still superseded link was replaced again at once: %d links accepted", all)
	}
}

// TestDialerCheckTimeout proves that a Check that hangs (an unreachable
// database) neither blocks the check of other links nor holds the round
// forever: each call has edgelink.CheckTimeout (#128).
func TestDialerCheckTimeout(t *testing.T) {
	ca := mtlstest.NewCA(t, "internal CA")
	dp0, dp1 := startLiveReplica(t, ca, "dataplane-0"), startLiveReplica(t, ca, "dataplane-1")
	cp := ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}.URL()}, Client: true, Server: true})
	cfg, err := mtls.MutualClientConfig(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cp, nil }, ca.Pool, mtls.AllowRoles(mtls.RoleDataPlane))
	if err != nil {
		t.Fatal(err)
	}
	lis := edgelink.NewListener()
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = c.Read(make([]byte, 1)); _ = c.Close() }()
		}
	}()
	var hang, revoke atomic.Bool
	d := &edgelink.Dialer{Targets: []string{dp0.addr, dp1.addr}, TLS: cfg, Listener: lis,
		Check: func(ctx context.Context, chain [][]byte) (edgelink.LinkAction, error) {
			leaf, err := x509.ParseCertificate(chain[0])
			if err != nil {
				return edgelink.LinkClose, nil
			}
			id, err := mtls.IDFromCert(leaf)
			if err != nil {
				return edgelink.LinkClose, nil
			}
			switch {
			case id.Name == "dataplane-0" && hang.Load():
				<-ctx.Done()
				return edgelink.LinkKeep, ctx.Err()
			case id.Name == "dataplane-1" && revoke.Load():
				return edgelink.LinkClose, nil
			}
			return edgelink.LinkKeep, nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = d.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = lis.Close() })
	eventually(t, "both links", func() bool { return len(d.Up()) == 2 })

	hang.Store(true)
	revoke.Store(true)
	start := time.Now()
	round := make(chan int, 1)
	go func() { round <- d.CheckLinks(context.Background()) }()
	eventually(t, "the revoked replica's link to close", func() bool { open, _ := dp1.counts(); return open == 0 })
	if time.Since(start) > 2*time.Second {
		t.Fatalf("a hanging check delayed another link's check by %v", time.Since(start))
	}
	select {
	case n := <-round:
		if n != 1 {
			t.Fatalf("CheckLinks closed %d links, want 1", n)
		}
	case <-time.After(edgelink.CheckTimeout + 5*time.Second):
		t.Fatal("the round did not end after the check timeout")
	}
	if open, _ := dp0.counts(); open != 1 {
		t.Fatalf("the replica with the unknown state lost its link (%d open)", open)
	}
}

// TestDialerCloseLinks proves that CloseLinks closes exactly the links of
// the named replica (section 8.4, #128).
func TestDialerCloseLinks(t *testing.T) {
	ca := mtlstest.NewCA(t, "internal CA")
	dp0, dp1 := startLiveReplica(t, ca, "dataplane-0"), startLiveReplica(t, ca, "dataplane-1")
	cp := ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}.URL()}, Client: true, Server: true})
	cfg, err := mtls.MutualClientConfig(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cp, nil }, ca.Pool, mtls.AllowRoles(mtls.RoleDataPlane))
	if err != nil {
		t.Fatal(err)
	}
	lis := edgelink.NewListener()
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = c.Read(make([]byte, 1)); _ = c.Close() }()
		}
	}()
	d := &edgelink.Dialer{Targets: []string{dp0.addr, dp1.addr}, TLS: cfg, Listener: lis}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = d.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = lis.Close() })

	eventually(t, "both links", func() bool { return len(d.Up()) == 2 })
	// With TLS 1.3 the dialer's handshake completes before the replica's,
	// so wait until both replicas count their link as well.
	eventually(t, "both replicas to count their link", func() bool {
		open0, _ := dp0.counts()
		open1, _ := dp1.counts()
		return open0 == 1 && open1 == 1
	})
	n := d.CloseLinks(func(id mtls.ID) bool { return id.Role == mtls.RoleDataPlane && id.Name == "dataplane-1" })
	if n != 1 {
		t.Fatalf("closed %d links, want 1", n)
	}
	eventually(t, "dataplane-1's link to close", func() bool { open, _ := dp1.counts(); return open == 0 })
	if open, _ := dp0.counts(); open != 1 {
		t.Fatalf("dataplane-0 lost its link (%d open)", open)
	}
}

// slowHealth answers Check after release when slow is set; Watch sends
// SERVING, then NOT_SERVING after watchRelease.
type slowHealth struct {
	healthpb.UnimplementedHealthServer
	slow         atomic.Bool
	entered      chan struct{}
	release      chan struct{}
	watchRelease chan struct{}
}

func (h *slowHealth) Check(context.Context, *healthpb.HealthCheckRequest) (*healthpb.HealthCheckResponse, error) {
	if h.slow.Load() {
		h.entered <- struct{}{}
		<-h.release
	}
	return &healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_SERVING}, nil
}

func (h *slowHealth) Watch(_ *healthpb.HealthCheckRequest, ss healthpb.Health_WatchServer) error {
	if err := ss.Send(&healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_SERVING}); err != nil {
		return err
	}
	select {
	case <-h.watchRelease:
	case <-ss.Context().Done():
		return ss.Context().Err()
	}
	return ss.Send(&healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_NOT_SERVING})
}

// bigUnary answers UnaryCall with a payload of the requested size, after
// release when slow is set; a large answer takes a while to write, which
// is where an early close loses it.
type bigUnary struct {
	testpb.UnimplementedTestServiceServer
	h *slowHealth
}

func (b bigUnary) UnaryCall(_ context.Context, req *testpb.SimpleRequest) (*testpb.SimpleResponse, error) {
	if b.h.slow.Load() {
		b.h.entered <- struct{}{}
		<-b.h.release
	}
	return &testpb.SimpleResponse{Payload: &testpb.Payload{Body: make([]byte, req.GetResponseSize())}}, nil
}

// dpClient is the data plane side of one edge link in these tests.
type dpClient struct {
	healthpb.HealthClient
	test testpb.TestServiceClient
	cc   *grpc.ClientConn
	// link is the data plane end of the edge link. Closing cc does not
	// close it while the client channel has not dialed yet: cc.Connect
	// only starts the dial, and a channel closed before its dialer runs
	// never takes the connection, which then stays open on both sides.
	link net.Conn
}

func (c dpClient) down() bool {
	st := c.cc.GetState()
	return st == connectivity.TransientFailure || st == connectivity.Shutdown || st == connectivity.Idle
}

// drainHarness is a data plane replica with a real gRPC client on every
// edge link and a control plane Dialer serving slowHealth on its links.
type drainHarness struct {
	d       *edgelink.Dialer
	h       *slowHealth
	action  atomic.Int32
	clients chan dpClient
}

func newDrainHarness(t *testing.T, poll, grace time.Duration) *drainHarness {
	t.Helper()
	ca := mtlstest.NewCA(t, "internal CA")
	opts := mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}.URL()}, Server: true}
	// A new certificate per link, as after each renewal.
	srvCfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{edgelink.ALPN}, ClientAuth: tls.RequireAnyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { c := ca.Issue(t, opts); return &c, nil }}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	x := &drainHarness{clients: make(chan dpClient, 16),
		h: &slowHealth{entered: make(chan struct{}, 1), release: make(chan struct{}, 1), watchRelease: make(chan struct{})}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tc := tls.Server(c, srvCfg)
			if tc.Handshake() != nil {
				_ = tc.Close()
				continue
			}
			cc, err := grpc.NewClient("passthrough:///edge", grpc.WithTransportCredentials(insecure.NewCredentials()),
				grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return tc, nil }))
			if err != nil {
				_ = tc.Close()
				continue
			}
			cc.Connect()
			t.Cleanup(func() { _ = cc.Close() })
			x.clients <- dpClient{healthpb.NewHealthClient(cc), testpb.NewTestServiceClient(cc), cc, tc}
		}
	}()
	cp := ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}.URL()}, Client: true, Server: true})
	cfg, err := mtls.MutualClientConfig(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cp, nil }, ca.Pool, mtls.AllowRoles(mtls.RoleDataPlane))
	if err != nil {
		t.Fatal(err)
	}
	lis := edgelink.NewListener()
	gs := grpc.NewServer(edgelink.ServerOptions()...)
	healthpb.RegisterHealthServer(gs, x.h)
	testpb.RegisterTestServiceServer(gs, bigUnary{h: x.h})
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	x.d = &edgelink.Dialer{Targets: []string{ln.Addr().String()}, TLS: cfg, Listener: lis, DrainPoll: poll, DrainGrace: grace,
		Check: func(context.Context, [][]byte) (edgelink.LinkAction, error) {
			return edgelink.LinkAction(x.action.Load()), nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = x.d.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = lis.Close() })
	return x
}

// replace runs one replacement round and returns the new link's client.
func (x *drainHarness) replace(t *testing.T) dpClient {
	t.Helper()
	// The data plane sees a link at its handshake, before the dialer has
	// admitted it; a check round before that would find nothing to replace.
	eventually(t, "the link to be up", func() bool { return len(x.d.Up()) == 1 })
	x.action.Store(int32(edgelink.LinkReplace))
	x.d.CheckLinks(context.Background())
	x.action.Store(int32(edgelink.LinkKeep))
	select {
	case c := <-x.clients:
		return c
	case <-time.After(10 * time.Second):
		t.Fatal("no replacement link")
	}
	return dpClient{}
}

// TestDialerReplaceDrainsCalls proves that a replaced link stays open for
// the unary call in flight on it, such as the renewal whose revision
// superseded the link, flushes its response before closing even when the
// drain looks every millisecond, and then closes (NFR-HA-01; section 8.2
// certificate rotation, ADR-0052, #130). Each
// round's LinkKeep verdict lifts the replacement backoff.
func TestDialerReplaceDrainsCalls(t *testing.T) {
	x := newDrainHarness(t, time.Millisecond, 500*time.Millisecond)
	cur := <-x.clients
	for i := range 10 {
		x.d.CheckLinks(context.Background()) // LinkKeep: the link is current
		x.h.slow.Store(true)
		answer := make(chan error, 1)
		go func() {
			r, err := cur.test.UnaryCall(context.Background(), &testpb.SimpleRequest{ResponseSize: 3 << 20})
			if err == nil && len(r.GetPayload().GetBody()) != 3<<20 {
				err = errors.New("short answer")
			}
			answer <- err
		}()
		<-x.h.entered // the call is in flight on the current link
		x.h.slow.Store(false)
		next := x.replace(t)
		x.h.release <- struct{}{}
		if err := <-answer; err != nil {
			t.Fatalf("round %d: the call in flight on the replaced link failed: %v", i, err)
		}
		old := cur
		eventually(t, "the replaced link to close", old.down)
		cur = next
	}
	if _, err := cur.Check(context.Background(), &healthpb.HealthCheckRequest{}); err != nil {
		t.Fatalf("the replacement link: %v", err)
	}
}

// TestDialerReplaceKeepsStreams proves that a stream on a replaced link,
// such as a recording upload, runs to its end instead of being cut at the
// replacement, and that the link closes after it (FR-REC-01: a required
// recording would end; NFR-HA-01; section 8.2, ADR-0052, #130).
func TestDialerReplaceKeepsStreams(t *testing.T) {
	x := newDrainHarness(t, 10*time.Millisecond, 100*time.Millisecond)
	first := <-x.clients
	ws, err := first.Watch(context.Background(), &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ws.Recv(); err != nil {
		t.Fatal(err)
	}
	second := x.replace(t)
	time.Sleep(500 * time.Millisecond) // well past the idle grace
	if first.down() {
		t.Fatal("the replaced link closed while it carried a stream")
	}
	close(x.h.watchRelease)
	if m, err := ws.Recv(); err != nil || m.GetStatus() != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("the stream on the replaced link: %v, %v", m, err)
	}
	eventually(t, "the replaced link to close after its stream", first.down)
	if _, err := second.Check(context.Background(), &healthpb.HealthCheckRequest{}); err != nil {
		t.Fatalf("the replacement link: %v", err)
	}
}

// TestDialerRevokedPeerLosesDrainingLink proves that a revoked replica
// loses its replaced links that are still draining, through the periodic
// check and when a redial is refused, also when its established link is
// gone (ADR-0049 decision 3, section 8.4).
func TestDialerRevokedPeerLosesDrainingLink(t *testing.T) {
	stream := func(t *testing.T, c dpClient) {
		t.Helper()
		ws, err := c.Watch(context.Background(), &healthpb.HealthCheckRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ws.Recv(); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("check", func(t *testing.T) {
		x := newDrainHarness(t, 10*time.Millisecond, 100*time.Millisecond)
		first := <-x.clients
		stream(t, first) // keeps the first link draining
		second := x.replace(t)
		// The dialer has switched: the first link drains (its stream).
		eventually(t, "the first link to drain", func() bool { return x.d.DrainingCount() == 1 })
		x.action.Store(int32(edgelink.LinkClose))
		x.d.CheckLinks(context.Background())
		eventually(t, "the draining link to close", first.down)
		eventually(t, "the established link to close", second.down)
	})
	t.Run("refused redial", func(t *testing.T) {
		x := newDrainHarness(t, 10*time.Millisecond, 100*time.Millisecond)
		first := <-x.clients
		stream(t, first)
		second := x.replace(t)
		// The dialer has switched: the first link drains (its stream).
		eventually(t, "the first link to drain", func() bool { return x.d.DrainingCount() == 1 })
		x.action.Store(int32(edgelink.LinkClose))
		// The established link drops; the redial is refused. The
		// connection itself is closed: closing only the client channel
		// left it open when the channel had not dialed yet, and the
		// control plane then kept the link and never redialed (#142).
		_ = second.link.Close()
		start := time.Now()
		eventually(t, "the draining link to close", first.down)
		if time.Since(start) > 10*time.Second {
			t.Fatalf("the draining link closed after %v", time.Since(start))
		}
	})
}

// TestDialerReplaceSameCertificate proves that a replacement presenting
// the superseded certificate is not offered, so a replica stuck on it does
// not pile up links (#130).
func TestDialerReplaceSameCertificate(t *testing.T) {
	ca := mtlstest.NewCA(t, "internal CA")
	dp := startReplica(t, ca, "dataplane-0", true)
	var action atomic.Int32
	var unknown atomic.Bool
	var calls atomic.Int32
	d := checkDialer(t, ca, dp.addr, &action, &unknown, &calls)
	eventually(t, "the first link", func() bool { return len(d.Up()) == 1 })
	action.Store(int32(edgelink.LinkReplace))
	d.CheckLinks(context.Background())
	// The replacement is dialed and closed right after the handshake; an
	// offered one would hold a second link while the first drains.
	eventually(t, "the replacement dial", func() bool { _, all := dp.counts(); return all == 2 })
	time.Sleep(300 * time.Millisecond)
	if open, _ := dp.counts(); open != 1 {
		t.Fatalf("replacement with the same certificate offered: %d links open", open)
	}
}

// TestDialerCloseLinksRemembered proves that a replica closed by
// CloseLinks stays refused while the link state is unknown, like one
// judged LinkClose (section 8.4, ADR-0049 decision 3).
func TestDialerCloseLinksRemembered(t *testing.T) {
	ca := mtlstest.NewCA(t, "internal CA")
	dp := startLiveReplica(t, ca, "dataplane-0")
	var action atomic.Int32
	var unknown atomic.Bool
	var calls atomic.Int32
	d := checkDialer(t, ca, dp.addr, &action, &unknown, &calls)
	eventually(t, "the first link", func() bool { return len(d.Up()) == 1 })
	unknown.Store(true)
	if n := d.CloseLinks(func(id mtls.ID) bool { return id.Name == "dataplane-0" }); n != 1 {
		t.Fatalf("closed %d links, want 1", n)
	}
	before := calls.Load()
	eventually(t, "a redial during the unknown state", func() bool { return calls.Load() > before })
	time.Sleep(200 * time.Millisecond)
	if up := d.Up(); len(up) != 0 {
		t.Fatalf("a closed replica got a link while the state was unknown: %v", up)
	}
}

// TestDialerReplaceRetriesSameCertificate covers make-before-break renewal
// (section 8.2, ADR-0052, #130): a replacement dialed while the replica
// still presents its old certificate (its renewal response is in flight)
// is retried when the replacement interval is due, without waiting for
// another check round.
func TestDialerReplaceRetriesSameCertificate(t *testing.T) {
	ca := mtlstest.NewCA(t, "internal CA")
	var fixed atomic.Bool
	fixed.Store(true)
	dp := startSwitchingReplica(t, ca, "dataplane-0", &fixed)
	var action atomic.Int32
	var unknown atomic.Bool
	var calls atomic.Int32
	d := checkDialer(t, ca, dp.addr, &action, &unknown, &calls, func(d *edgelink.Dialer) {
		d.MinReplace, d.DrainGrace = 200*time.Millisecond, -1
	})
	eventually(t, "the first link", func() bool { return len(d.Up()) == 1 })
	action.Store(int32(edgelink.LinkReplace))
	d.CheckLinks(context.Background())
	eventually(t, "the replacement dial with the old certificate", func() bool { _, all := dp.counts(); return all == 2 })
	fixed.Store(false) // the replica stored its renewal
	eventually(t, "the retried replacement", func() bool { _, all := dp.counts(); return all == 3 })
	eventually(t, "the old link to close", func() bool { open, _ := dp.counts(); return open == 1 })
}

// TestDialerReplaceKeepsPaceWithRenewals covers renewals that come faster
// than check rounds (section 8.2, ADR-0052, #130): a replacement admitted
// as current restarts the backoff, so each later renewal is replaced
// after the minimum interval instead of an ever doubling one; the minimum
// interval still separates replacements.
func TestDialerReplaceKeepsPaceWithRenewals(t *testing.T) {
	ca := mtlstest.NewCA(t, "internal CA")
	dp := startLiveReplica(t, ca, "dataplane-0")
	// Leaves seen before the last renewal are superseded; newer ones are
	// current.
	var mu sync.Mutex
	seen, old := map[string]bool{}, map[string]bool{}
	cp := ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}.URL()}, Client: true, Server: true})
	cfg, err := mtls.MutualClientConfig(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cp, nil }, ca.Pool, mtls.AllowRoles(mtls.RoleDataPlane))
	if err != nil {
		t.Fatal(err)
	}
	lis := edgelink.NewListener()
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = c.Read(make([]byte, 1)); _ = c.Close() }()
		}
	}()
	const minimum = 150 * time.Millisecond
	d := &edgelink.Dialer{Targets: []string{dp.addr}, TLS: cfg, Listener: lis, MinReplace: minimum, DrainGrace: -1,
		Check: func(_ context.Context, chain [][]byte) (edgelink.LinkAction, error) {
			leaf, err := x509.ParseCertificate(chain[0])
			if err != nil {
				return edgelink.LinkClose, nil
			}
			mu.Lock()
			defer mu.Unlock()
			s := leaf.SerialNumber.String()
			seen[s] = true
			if old[s] {
				return edgelink.LinkReplace, nil
			}
			return edgelink.LinkKeep, nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = d.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = lis.Close() })
	eventually(t, "the first link", func() bool { return len(d.Up()) == 1 })

	const renewals = 6
	start := time.Now()
	var gaps []time.Duration
	last := start
	for i := 1; i <= renewals; i++ {
		mu.Lock()
		for s := range seen {
			old[s] = true
		}
		mu.Unlock()
		d.CheckLinks(ctx) // the round of the renewal's revision
		eventually(t, "the replacement", func() bool { _, all := dp.counts(); return all == i+1 })
		gaps = append(gaps, time.Since(last))
		last = time.Now()
		// The next renewal must find the replacement checked and in use:
		// it was judged at admission, and the replaced link has closed
		// (DrainGrace -1), which happens after the dialer switched to it.
		eventually(t, "the replacement in use", func() bool {
			mu.Lock()
			checked := len(seen) == i+1
			mu.Unlock()
			open, _ := dp.counts()
			return checked && open == 1
		})
	}
	// With a doubling interval the six replacements would take at least
	// 0.15+0.3+0.6+1.2+2.4 s; at the minimum interval about 0.75 s.
	if total := time.Since(start); total > 2*time.Second {
		t.Fatalf("%d renewals replaced in %s (gaps %v): the backoff grew", renewals, total, gaps)
	}
	for i, g := range gaps[1:] {
		if g < minimum-20*time.Millisecond {
			t.Fatalf("replacement %d only %s after the previous one, want at least %s", i+2, g, minimum)
		}
	}
}
