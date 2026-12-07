package edgelink_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// switchResolver answers the current address list for every host.
type switchResolver struct {
	mu    sync.Mutex
	addrs []string
	err   error
}

func (r *switchResolver) set(a ...string) { r.mu.Lock(); r.addrs = a; r.mu.Unlock() }

func (r *switchResolver) LookupHost(context.Context, string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	return append([]string(nil), r.addrs...), nil
}

func (r *switchResolver) fail(err error) { r.mu.Lock(); r.err = err; r.mu.Unlock() }

// podReplica listens on ip:port like a data plane pod, counts the
// connections it accepts and serves the edge link with its own trusted
// certificate.
type podReplica struct {
	accepted atomic.Int64
	ln       net.Listener
	mu       sync.Mutex
	conns    []net.Conn
}

// kill stops the pod: its listener and every connection close.
func (p *podReplica) kill() {
	_ = p.ln.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		_ = c.Close()
	}
}

func startPod(t *testing.T, ca *mtlstest.CA, ip string, port int, name string) *podReplica {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		t.Skipf("listen on %s: %v", ip, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	cert := ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleDataPlane, Name: name}.URL()}, Server: true})
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{edgelink.ALPN}, ClientAuth: tls.RequireAnyClientCert, Certificates: []tls.Certificate{cert}}
	p := &podReplica{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.accepted.Add(1)
			p.mu.Lock()
			p.conns = append(p.conns, c)
			p.mu.Unlock()
			go func() {
				tc := tls.Server(c, cfg)
				if tc.Handshake() == nil {
					_, _ = tc.Read(make([]byte, 1))
				}
				_ = tc.Close()
			}()
		}
	}()
	return p
}

// TestDialerDropsReplacedPodAddresses (NFR-HA-01) reproduces #144: the data plane pods
// behind the headless service are replaced (new pod IPs). Section 5.13
// discovers replicas from a DNS name that resolves to all of them, so the
// name stops resolving to the old pods; the failed dials to the old
// addresses ask for an early resolution (well before the 30-second
// interval, here set to a minute), each old address is logged as removed
// once and never dialed again, and the links go to the new pods. Repeated
// dial failures are logged as a warning only once.
func TestDialerDropsReplacedPodAddresses(t *testing.T) {
	ca := mtlstest.NewCA(t, "internal CA")
	probe, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("no 127.0.0.2: %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	old0 := startPod(t, ca, "127.0.0.2", port, "dataplane-0")
	old1 := startPod(t, ca, "127.0.0.3", port, "dataplane-1")
	new0 := startPod(t, ca, "127.0.0.4", port, "dataplane-0")
	new1 := startPod(t, ca, "127.0.0.5", port, "dataplane-1")

	logs := &syncBuffer{}
	r := &switchResolver{}
	r.set("127.0.0.2", "127.0.0.3")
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
	d := &edgelink.Dialer{Targets: []string{"dataplane-edge.zeroray.svc.cluster.local:" + strconv.Itoa(port)},
		TLS: cfg, Listener: lis, Resolver: r, ResolveInterval: time.Minute, Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = d.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = lis.Close() })
	waitFor(t, "links to the old pods", func() bool { return len(d.Up()) == 2 })

	// The pods are replaced: the old ones are gone (connections refused)
	// and the name resolves to the new pod IPs.
	old0.kill()
	old1.kill()
	r.set("127.0.0.4", "127.0.0.5")
	waitFor(t, "links to the new pods", func() bool {
		up := d.Up()
		return len(up) == 2 && new0.accepted.Load() > 0 && new1.accepted.Load() > 0
	})
	for _, a := range d.Up() {
		if h, _, _ := net.SplitHostPort(a); h != "127.0.0.4" && h != "127.0.0.5" {
			t.Fatalf("link up to a replaced pod address %s", a)
		}
	}
	waitFor(t, "both old addresses removed", func() bool { return strings.Count(logs.String(), "edge link target removed") >= 2 })
	// Restart listeners on the old addresses to count any further dial.
	again0 := startPod(t, ca, "127.0.0.2", port, "stale")
	again1 := startPod(t, ca, "127.0.0.3", port, "stale")
	time.Sleep(2 * time.Second) // several resolve intervals and redial backoffs
	if n := again0.accepted.Load() + again1.accepted.Load(); n != 0 {
		t.Fatalf("the dialer dialed replaced pod addresses %d times after they left DNS", n)
	}
	out := logs.String()
	for _, a := range []string{"127.0.0.2", "127.0.0.3"} {
		if n := strings.Count(out, `msg="edge link target removed" address=`+a); n != 1 {
			t.Fatalf("%s logged as removed %d times, want once:\n%s", a, n, out)
		}
		if n := strings.Count(out, `level=WARN msg="edge link dial failed" address=`+a); n > 1 {
			t.Fatalf("%s: %d dial failure warnings, want at most one:\n%s", a, n, out)
		}
	}
	for _, a := range []string{"127.0.0.4", "127.0.0.5"} {
		if !strings.Contains(out, `msg="edge link target added" address=`+a) {
			t.Fatalf("new pod %s not logged as added:\n%s", a, out)
		}
	}
}

// syncBuffer is a bytes.Buffer safe for the dialer's goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestDialerResolutionFailureWarnsOnce (NFR-HA-01, #144): while the name
// does not resolve, the early resolutions that failed dials ask for repeat
// every ResolveMinInterval; the failure is a warning once, then debug
// messages, and the recovery is logged once. The links stay as they are.
func TestDialerResolutionFailureWarnsOnce(t *testing.T) {
	ca := mtlstest.NewCA(t, "internal CA")
	probe, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("no 127.0.0.2: %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	pod := startPod(t, ca, "127.0.0.2", port, "dataplane-0")
	logs := &syncBuffer{}
	r := &switchResolver{}
	r.set("127.0.0.2")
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
	d := &edgelink.Dialer{Targets: []string{"dataplane-edge.zeroray.svc.cluster.local:" + strconv.Itoa(port)},
		TLS: cfg, Listener: lis, Resolver: r, ResolveInterval: time.Minute,
		Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = d.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = lis.Close() })
	waitFor(t, "the link", func() bool { return len(d.Up()) == 1 })

	// DNS breaks and the pod goes away: dials fail and ask for early
	// resolutions, which fail too.
	r.fail(errors.New("lookup dataplane-edge: no such host"))
	pod.kill()
	waitFor(t, "repeated resolution failures", func() bool {
		return strings.Count(logs.String(), "edge link target resolution failed again") >= 2
	})
	if n := strings.Count(logs.String(), `level=WARN msg="edge link target resolution failed"`); n != 1 {
		t.Fatalf("%d resolution failure warnings, want one:\n%s", n, logs.String())
	}
	r.fail(nil)
	waitFor(t, "the recovery", func() bool { return strings.Contains(logs.String(), "edge link target resolution recovered") })
}

// TestDialerFindsAddedPodWithinResolveInterval covers FR-ADM-04 and #198:
// during a rolling restart the new data plane pod becomes ready while the
// old one still runs and every link is up, so only the periodic resolution
// finds it. With the default ResolveInterval the new pod is dialed within
// a few seconds, before the replica it replaces counts as stale.
func TestDialerFindsAddedPodWithinResolveInterval(t *testing.T) {
	if edgelink.ResolveInterval > 10*time.Second {
		t.Fatalf("ResolveInterval %s: a new data plane replica could wait that long for its first link (#198)", edgelink.ResolveInterval)
	}
	ca := mtlstest.NewCA(t, "internal CA")
	probe, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("no 127.0.0.2: %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	startPod(t, ca, "127.0.0.2", port, "dataplane-old")
	added := startPod(t, ca, "127.0.0.3", port, "dataplane-new")

	r := &switchResolver{}
	r.set("127.0.0.2")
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
	// ResolveInterval left at its default.
	d := &edgelink.Dialer{Targets: []string{"dataplane-edge.zeroray.svc.cluster.local:" + strconv.Itoa(port)},
		TLS: cfg, Listener: lis, Resolver: r}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = d.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = lis.Close() })
	waitFor(t, "the link to the old pod", func() bool { return len(d.Up()) == 1 })

	r.set("127.0.0.2", "127.0.0.3")
	start := time.Now()
	waitFor(t, "a link to the added pod", func() bool { return len(d.Up()) == 2 && added.accepted.Load() > 0 })
	if took := time.Since(start); took > edgelink.ResolveInterval+2*time.Second {
		t.Fatalf("the added pod was dialed after %s, want within ResolveInterval %s", took, edgelink.ResolveInterval)
	}
}

// countingResolver counts the lookups of a switchResolver.
type countingResolver struct {
	*switchResolver
	lookups atomic.Int64
}

func (r *countingResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	r.lookups.Add(1)
	return r.switchResolver.LookupHost(ctx, host)
}

// hangingPod accepts TCP connections on ip:port and never answers the TLS
// handshake, like the address of a terminated pod that the network
// silently drops: a dial to it fails only after HandshakeTimeout.
func hangingPod(t *testing.T, ip string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		t.Skipf("listen on %s: %v", ip, err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
}

// edgeTestDialer returns a Dialer for the targets of r on port, with a
// listener that holds every link open, and runs it until the test ends.
func edgeTestDialer(t *testing.T, ca *mtlstest.CA, port int, r interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}, interval time.Duration) *edgelink.Dialer {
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
	d := &edgelink.Dialer{Targets: []string{"dataplane-edge.zeroray.svc.cluster.local:" + strconv.Itoa(port)},
		TLS: cfg, Listener: lis, Resolver: r, ResolveInterval: interval}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = d.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = lis.Close() })
	return d
}

func freePort(t *testing.T) int {
	t.Helper()
	probe, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("no 127.0.0.2: %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	return port
}

// TestDialerResolvesAgainUntilEveryTargetIsLinked covers NFR-HA-01 and
// FR-ADM-04 (#203): a control plane starts while the edge Service name
// still resolves to the address of a terminated pod whose dial hangs until
// HandshakeTimeout, so no failed dial asks for an early resolution. The
// new data plane replica appears in DNS a moment later and must be linked
// within a few seconds, not at the next resolve interval (here a minute)
// or after the hanging dial times out. Once every resolved address is
// linked, the extra resolutions stop.
func TestDialerResolvesAgainUntilEveryTargetIsLinked(t *testing.T) {
	ca := mtlstest.NewCA(t, "internal CA")
	port := freePort(t)
	hangingPod(t, "127.0.0.2", port)
	fresh := startPod(t, ca, "127.0.0.3", port, "dataplane-new")
	r := &countingResolver{switchResolver: &switchResolver{}}
	r.set("127.0.0.2")
	d := edgeTestDialer(t, ca, port, r, time.Minute)
	waitFor(t, "the first resolution", func() bool { return r.lookups.Load() > 0 })

	r.set("127.0.0.3")
	start := time.Now()
	waitFor(t, "a link to the new pod", func() bool { return len(d.Up()) == 1 && fresh.accepted.Load() > 0 })
	if took := time.Since(start); took > 4*time.Second {
		t.Fatalf("the new pod was linked after %s, want within a few seconds (#203)", took)
	}
	if up := d.Up(); len(up) != 1 || up[0] != net.JoinHostPort("127.0.0.3", strconv.Itoa(port)) {
		t.Fatalf("links up: %v", up)
	}
	// Settled: one resolution that was already scheduled confirms that
	// every resolved address is linked, and then the early resolutions stop
	// (with a settling interval still doubling, the next would come within
	// 4 s).
	n := r.lookups.Load()
	time.Sleep(2500 * time.Millisecond)
	if extra := r.lookups.Load() - n; extra > 1 {
		t.Fatalf("%d resolutions in 2.5 s after the link, want at most one", extra)
	}
	n = r.lookups.Load()
	time.Sleep(4500 * time.Millisecond)
	if extra := r.lookups.Load() - n; extra > 0 {
		t.Fatalf("%d resolutions in 4.5 s with every target linked and a one-minute interval", extra)
	}
}

// TestDialerLinksStartingReplicaPromptly covers NFR-HA-01 and FR-ADM-04
// (#203): the headless edge Service publishes a starting data plane
// replica before it listens, so the first dials are refused. Once the
// replica listens it is linked within about NewTargetMaxBackoff, not after
// a redial backoff that grew towards MaxBackoff while it started.
func TestDialerLinksStartingReplicaPromptly(t *testing.T) {
	if edgelink.NewTargetMaxBackoff > 3*time.Second {
		t.Fatalf("NewTargetMaxBackoff %s: a starting replica could wait that long after it listens (#203)", edgelink.NewTargetMaxBackoff)
	}
	ca := mtlstest.NewCA(t, "internal CA")
	port := freePort(t)
	r := &switchResolver{}
	r.set("127.0.0.2")
	d := edgeTestDialer(t, ca, port, r, time.Minute)

	// The replica starts listening after enough refused dials that the
	// regular backoff would have reached several seconds.
	time.Sleep(6 * time.Second)
	if len(d.Up()) != 0 {
		t.Fatal("link up before the replica listens")
	}
	pod := startPod(t, ca, "127.0.0.2", port, "dataplane-0")
	start := time.Now()
	waitFor(t, "a link to the started replica", func() bool { return len(d.Up()) == 1 && pod.accepted.Load() > 0 })
	if took, limit := time.Since(start), edgelink.NewTargetMaxBackoff+time.Second; took > limit {
		t.Fatalf("the replica was linked %s after it listened, want within %s (#203)", took, limit)
	}
}
