package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// rotatingCA is WS11's CA during a component CA rotation: the set of live
// roots changes while the control plane runs, and reading them can fail
// while PostgreSQL is down.
type rotatingCA struct {
	PKI // join and revocation are not used here

	mu    sync.Mutex
	roots []*mtlstest.CA
	down  bool
	hang  bool
	reads int
	leaf  tls.Certificate
}

func (r *rotatingCA) setHang(hang bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hang = hang
}

func (r *rotatingCA) set(roots ...*mtlstest.CA) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roots = roots
}

func (r *rotatingCA) setDown(down bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.down = down
}

func (r *rotatingCA) readCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reads
}

func (r *rotatingCA) ControlPlaneCertificate(context.Context, string) (*tls.Certificate, error) {
	c := r.leaf
	return &c, nil
}

func (r *rotatingCA) TrustBundle(context.Context) (*edgev1.TrustBundle, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.down {
		return nil, errors.New("database unavailable")
	}
	tb := &edgev1.TrustBundle{}
	for _, ca := range r.roots {
		tb.ComponentCaCertificates = append(tb.ComponentCaCertificates, ca.Cert.Raw)
	}
	return tb, nil
}

func (r *rotatingCA) ComponentCAPool(ctx context.Context) (*x509.CertPool, error) {
	r.mu.Lock()
	hang := r.hang
	r.mu.Unlock()
	if hang {
		// A database that does not answer until the caller gives up.
		<-ctx.Done()
		return nil, ctx.Err()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.down {
		return nil, errors.New("database unavailable")
	}
	r.reads++
	pool := x509.NewCertPool()
	for _, ca := range r.roots {
		pool.AddCert(ca.Cert)
	}
	return pool, nil
}

// edgeHandshake runs one edge link handshake from the control plane to a
// data plane presenting dpCert and returns the number of certificates the
// control plane presented.
func edgeHandshake(t *testing.T, cfg *tls.Config, dpCert tls.Certificate) (int, error) {
	t.Helper()
	// Loopback TCP, not net.Pipe: on a refused handshake both sides may
	// write an alert at once, which deadlocks an unbuffered pipe. The
	// deadline bounds the handshake regardless.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			close(accepted)
			return
		}
		accepted <- conn
	}()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := <-accepted
	if !ok {
		_ = c.Close()
		t.Fatal("loopback accept failed")
	}
	deadline := time.Now().Add(10 * time.Second)
	_ = c.SetDeadline(deadline)
	_ = s.SetDeadline(deadline)
	defer func() { _ = c.Close(); _ = s.Close() }()
	var presented int
	srv := tls.Server(s, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{dpCert}, ClientAuth: tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error { presented = len(raw); return nil }})
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Handshake()
		// Read until the client closes, so the client's handshake can finish.
		buf := make([]byte, 1)
		_, _ = srv.Read(buf)
	}()
	cl := tls.Client(c, cfg)
	err = cl.Handshake()
	_ = cl.Close()
	_ = c.Close()
	<-srvDone
	return presented, err
}

// TestEdgeLinkTrustFollowsRotation_FR_CRT_05 proves that the edge link follows WS11's
// roots without a restart: a data plane that renewed onto a new component
// CA root is refused before the root is live and accepted after the next
// read of the roots, the control plane presents every live root for the
// join pin, a data plane still on a retired root is refused, and while
// the roots cannot be read the last ones keep working (ADR-0047, ADR-0003
// decision 3, FR-CRT-04, NFR-HA-02).
func TestEdgeLinkTrustFollowsRotation_FR_CRT_05(t *testing.T) {
	oldRoot, newRoot := mtlstest.NewCA(t, "component CA 1"), mtlstest.NewCA(t, "component CA 2")
	ca := &rotatingCA{leaf: oldRoot.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}.URL()}, Client: true})}
	ca.set(oldRoot)
	// The test reads the roots itself (reread) instead of waiting for the
	// TTL.
	trust := &edgeTrust{ca: ca, ttl: time.Hour}
	cfg, err := edgeLinkTLSWithTrust(&Config{}, "cp-0", ca, trust)
	if err != nil {
		t.Fatal(err)
	}
	reread := func() error { return trust.refresh(context.Background()) }
	dp := func(root *mtlstest.CA) tls.Certificate {
		return root.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}.URL()}, Server: true})
	}
	onOld, onNew := dp(oldRoot), dp(newRoot)

	if _, err := edgeHandshake(t, cfg, onNew); err == nil {
		t.Fatal("a data plane on a root that is not live was accepted")
	}
	ca.set(newRoot, oldRoot) // the published root becomes current, the old one previous
	if err := reread(); err != nil {
		t.Fatal(err)
	}
	n, err := edgeHandshake(t, cfg, onNew)
	if err != nil {
		t.Fatalf("data plane on the new root refused after the switch: %v", err)
	}
	if n != 3 {
		t.Fatalf("control plane presented %d certificates, want its leaf and both live roots", n)
	}
	if _, err := edgeHandshake(t, cfg, onOld); err != nil {
		t.Fatalf("data plane on the previous root refused before retirement: %v", err)
	}
	ca.set(newRoot) // the old root is retired
	if err := reread(); err != nil {
		t.Fatal(err)
	}
	if _, err := edgeHandshake(t, cfg, onOld); err == nil {
		t.Fatal("a data plane on a retired root was accepted")
	}
	if _, err := edgeHandshake(t, cfg, onNew); err != nil {
		t.Fatalf("after retiring the old root: %v", err)
	}
	ca.setDown(true)
	if err := reread(); err == nil {
		t.Fatal("reading the roots succeeded while they are unreadable")
	}
	if _, err := edgeHandshake(t, cfg, onNew); err != nil {
		t.Fatalf("edge link refused while the roots cannot be read: %v", err)
	}
	if _, err := edgeHandshake(t, cfg, onOld); err == nil {
		t.Fatal("the retired root came back while the roots cannot be read")
	}
}

// TestEdgeLinkTrustCached proves that the roots are read once per TTL, not
// on every handshake (NFR-HA-02).
func TestEdgeLinkTrustCached(t *testing.T) {
	root := mtlstest.NewCA(t, "component CA")
	ca := &rotatingCA{leaf: root.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}.URL()}, Client: true})}
	ca.set(root)
	cfg, err := edgeLinkTLSWithTrust(&Config{}, "cp-0", ca, &edgeTrust{ca: ca, ttl: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	dp := root.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}.URL()}, Server: true})
	for range 3 {
		if _, err := edgeHandshake(t, cfg, dp); err != nil {
			t.Fatal(err)
		}
	}
	if got := ca.readCount(); got != 1 {
		t.Fatalf("roots read %d times for 3 handshakes within the TTL, want 1", got)
	}
}

// TestEdgeLinkTrustNeverWaitsForTheDatabase proves that a handshake uses
// the cached roots at once while the background refresh is stuck on a
// database that does not answer (NFR-HA-02).
func TestEdgeLinkTrustNeverWaitsForTheDatabase(t *testing.T) {
	root := mtlstest.NewCA(t, "component CA")
	ca := &rotatingCA{leaf: root.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}.URL()}, Client: true})}
	ca.set(root)
	trust := &edgeTrust{ca: ca, ttl: 10 * time.Millisecond}
	cfg, err := edgeLinkTLSWithTrust(&Config{}, "cp-0", ca, trust)
	if err != nil {
		t.Fatal(err)
	}
	ca.setHang(true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); trust.run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	time.Sleep(50 * time.Millisecond) // the refresh is now waiting on the database
	dp := root.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}.URL()}, Server: true})
	start := time.Now()
	for range 3 {
		if _, err := edgeHandshake(t, cfg, dp); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("3 handshakes took %v with a hanging database", d)
	}
}

// TestEdgeLinkTrustTickerRefresh proves that the roots follow a rotation
// on their own, within the TTL plus one read, even when no handshake
// happens in between: a retired root is refused and a new root is accepted
// (FR-CRT-04, ADR-0047).
func TestEdgeLinkTrustTickerRefresh(t *testing.T) {
	oldRoot := mtlstest.NewCA(t, "component CA 1")
	newRoot := mtlstest.NewCA(t, "component CA 2")
	ca := &rotatingCA{leaf: newRoot.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}.URL()}, Client: true})}
	ca.set(oldRoot)
	trust := &edgeTrust{ca: ca, ttl: 20 * time.Millisecond}
	cfg, err := edgeLinkTLSWithTrust(&Config{}, "cp-0", ca, trust)
	if err != nil {
		t.Fatal(err)
	}
	dpID := []*url.URL{mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}.URL()}
	oldDP := oldRoot.Issue(t, mtlstest.Options{URIs: dpID, Server: true})
	newDP := newRoot.Issue(t, mtlstest.Options{URIs: dpID, Server: true})
	if _, err := edgeHandshake(t, cfg, newDP); err == nil {
		t.Fatal("data plane on an unpublished root accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); trust.run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	// Switch to the new root and retire the old one in one step.
	ca.set(newRoot)
	reads := ca.readCount()
	deadline := time.Now().Add(5 * time.Second)
	for ca.readCount() < reads+2 { // a full read after the change
		if time.Now().After(deadline) {
			t.Fatal("the roots were not reread on the ticker")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := edgeHandshake(t, cfg, oldDP); err == nil {
		t.Fatal("data plane on a retired root accepted after the refresh")
	}
	if _, err := edgeHandshake(t, cfg, newDP); err != nil {
		t.Fatalf("data plane on the new root refused after the refresh: %v", err)
	}
}
