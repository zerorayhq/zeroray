package edge_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	enrollapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/enroll"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

const replica = "dp-0"

type linkFixture struct {
	t     *testing.T
	ca    *mtlstest.CA
	dir   string
	id    *edge.Identity
	links *edge.Links
	ll    *edge.LinkListener
	addr  string
}

func identityFiles(dir string) (cert, key, ca string) {
	return filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt")
}

// newLinkFixture starts a LinkListener. With joined, the replica already
// holds a certificate from ca; otherwise it waits for the join.
func newLinkFixture(t *testing.T, joined bool) *linkFixture {
	t.Helper()
	f := &linkFixture{t: t, ca: mtlstest.NewCA(t, "internal CA"), dir: t.TempDir()}
	certFile, keyFile, caFile := identityFiles(f.dir)
	if joined {
		c := f.ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleDataPlane, Name: replica}.URL()}, Server: true, Client: true})
		cf, kf := mtlstest.WriteFiles(t, f.dir, c)
		if cf != certFile || kf != keyFile {
			t.Fatal("unexpected file names")
		}
		f.ca.WriteCA(t, f.dir)
	}
	id, err := edge.NewIdentity(replica, certFile, keyFile, caFile)
	if err != nil {
		t.Fatal(err)
	}
	f.id = id
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	f.links = edge.NewLinks(logger)
	sum := sha256.Sum256(f.ca.Cert.Raw)
	f.ll = &edge.LinkListener{Identity: id, Links: f.links, Logger: logger, Version: "1.0.0",
		Join: edge.JoinConfig{Token: strings.Repeat("j", 40), CAFingerprint: sum[:]}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = f.ll.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); f.links.CloseAll(); <-done })
	return f
}

func (f *linkFixture) cert(role mtls.Role, name string) tls.Certificate {
	return f.ca.Issue(f.t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: role, Name: name}.URL()}, Client: true, Server: true})
}

// dialEdge dials the listener like a control plane replica and serves the
// Edge API's AuthService over the link (ADR-0003 decision 2).
func (f *linkFixture) dialEdge(cert tls.Certificate) (net.Conn, error) {
	srv := grpc.NewServer(grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}))
	edgev1.RegisterAuthServiceServer(srv, authStub{})
	return f.dialEdgeWith(cert, srv)
}

// dialEdgeWith dials the listener like a control plane replica and serves
// srv over the link.
func (f *linkFixture) dialEdgeWith(cert tls.Certificate, srv *grpc.Server) (net.Conn, error) {
	cfg, err := mtls.MutualClientConfig(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil },
		f.ca.Pool, mtls.AllowID(mtls.ID{Role: mtls.RoleDataPlane, Name: replica}))
	if err != nil {
		f.t.Fatal(err)
	}
	cfg.NextProtos = []string{edge.ALPNEdge}
	conn, err := tls.Dial("tcp", f.addr, cfg)
	if err != nil {
		return nil, err
	}
	// With TLS 1.3 a refused client certificate surfaces on the first read;
	// peek so the HTTP/2 preface stays for the gRPC server.
	pc := &peekConn{Conn: conn, r: bufio.NewReader(conn)}
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := pc.r.Peek(1); err != nil && !isTimeout(err) {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Time{})
	go func() { _ = srv.Serve(&oneConnListener{c: pc, done: make(chan struct{})}) }()
	f.t.Cleanup(srv.Stop)
	return pc, nil
}

type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

type authStub struct {
	edgev1.UnimplementedAuthServiceServer
}

func (authStub) Logout(context.Context, *edgev1.LogoutRequest) (*edgev1.LogoutResponse, error) {
	return &edgev1.LogoutResponse{EndSessionUrl: "https://sso.example.test/logout"}, nil
}

func (f *linkFixture) call() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := edgev1.NewAuthServiceClient(f.links).Logout(ctx, &edgev1.LogoutRequest{SessionToken: "x"})
	if err == nil && resp.GetEndSessionUrl() == "" {
		f.t.Fatal("empty response over the link")
	}
	return err
}

// TestEdgeLinkPinsControlPlane covers NFR-SEC-05 and ADR-0003: the 8443
// listener accepts an edge link only from a control plane identity, the
// data plane is the gRPC client on the link the control plane dialed, and
// after the link drops the next dial from the control plane is accepted.
func TestEdgeLinkPinsControlPlane(t *testing.T) {
	f := newLinkFixture(t, true)
	if err := f.call(); status.Code(err) != codes.Unavailable {
		t.Fatalf("RPC without a link: %v, want Unavailable (fail closed)", err)
	}
	for _, role := range []mtls.Role{mtls.RoleRay, mtls.RoleDataPlane} {
		if c, err := f.dialEdge(f.cert(role, "intruder")); err == nil {
			_ = c.Close()
			t.Fatalf("link from %s accepted", role)
		}
	}
	other := mtlstest.NewCA(t, "foreign CA")
	foreign := other.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-x"}.URL()}, Client: true})
	if c, err := f.dialEdge(foreign); err == nil {
		_ = c.Close()
		t.Fatal("control plane identity from a foreign CA accepted")
	}
	if f.links.Count() != 0 {
		t.Fatalf("%d links after refused peers", f.links.Count())
	}

	conn, err := f.dialEdge(f.cert(mtls.RoleControlPlane, "cp-0"))
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return f.links.Count() == 1 })
	if err := f.call(); err != nil {
		t.Fatalf("RPC over the link: %v", err)
	}
	_ = conn.Close()
	waitFor(t, 5*time.Second, func() bool { return f.links.Count() == 0 })
	if err := f.call(); status.Code(err) != codes.Unavailable {
		t.Fatalf("RPC after the link dropped: %v", err)
	}
	if _, err := f.dialEdge(f.cert(mtls.RoleControlPlane, "cp-1")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return f.links.Count() == 1 })
	if err := f.call(); err != nil {
		t.Fatalf("RPC over the redialed link: %v", err)
	}
}

// TestEdgeLinkRequiresALPN covers ADR-0003: a mutual TLS connection without
// the edge ALPN is closed.
func TestEdgeLinkRequiresALPN(t *testing.T) {
	f := newLinkFixture(t, true)
	cert := f.cert(mtls.RoleControlPlane, "cp-0")
	cfg, _ := mtls.MutualClientConfig(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil },
		f.ca.Pool, mtls.AllowRoles(mtls.RoleDataPlane))
	conn, err := tls.Dial("tcp", f.addr, cfg)
	if err == nil {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = conn.Read(make([]byte, 1))
		_ = conn.Close()
	}
	if err == nil || isTimeout(err) {
		t.Fatalf("connection without ALPN not closed: %v", err)
	}
	if f.links.Count() != 0 {
		t.Fatal("link added without ALPN")
	}
}

// joinServer plays the control plane side of the join: it sends its chain
// including the pinned CA and answers POST /join/v1/join with a certificate
// issued from the replica's CSR (IF-4 joinDataPlane).
func joinServer(t *testing.T, f *linkFixture, signer *mtlstest.CA) (*enrollapi.JoinRequest, error) {
	t.Helper()
	cp := signer.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}.URL()}, Client: true})
	cp.Certificate = append(cp.Certificate, signer.Cert.Raw)
	conn, err := tls.Dial("tcp", f.addr, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cp},
		NextProtos:         []string{edge.ALPNJoin},
		InsecureSkipVerify: true, // #nosec G402 -- the replica serves a temporary self-signed certificate (ADR-0003).
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, err
	}
	if req.Method != http.MethodPost || req.URL.Path != "/join/v1/join" {
		t.Fatalf("join request %s %s", req.Method, req.URL)
	}
	var jr enrollapi.JoinRequest
	if err := json.NewDecoder(req.Body).Decode(&jr); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(jr.CsrPem))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("CSR: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{mtls.ID{Role: mtls.RoleDataPlane, Name: jr.Replica}.URL()},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer.Cert, csr.PublicKey, signer.Key)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"certificate_pem":        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"ca_bundle_pem":          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signer.Cert.Raw})),
		"not_after":              tmpl.NotAfter.UTC().Format(time.RFC3339),
		"renew_after":            tmpl.NotBefore.Add(tmpl.NotAfter.Sub(tmpl.NotBefore) * 2 / 3).UTC().Format(time.RFC3339),
		"dataplane_id":           "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a90",
		"spiffe_id":              mtls.ID{Role: mtls.RoleDataPlane, Name: jr.Replica}.String(),
		"controlplane_id_prefix": "spiffe://zeroray/controlplane/",
	})
	resp := &http.Response{StatusCode: http.StatusCreated, ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{"Content-Type": {"application/json"}},
		ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body))}
	return &jr, resp.Write(conn)
}

// TestJoin covers ADR-0003 decision 3 and IF-4 joinDataPlane: a replica
// without a certificate accepts the join connection from a control plane
// that chains to the pinned CA, sends its token and CSR, stores the issued
// identity and then accepts edge links.
func TestJoin(t *testing.T) {
	f := newLinkFixture(t, false)
	// A control plane from another CA is refused by the fingerprint pin.
	if _, err := joinServer(t, f, mtlstest.NewCA(t, "foreign CA")); err == nil {
		t.Fatal("join peer without the pinned CA accepted")
	}
	if f.id.Joined() {
		t.Fatal("joined through an unpinned peer")
	}
	jr, err := joinServer(t, f, f.ca)
	if err != nil {
		t.Fatal(err)
	}
	if jr.Replica != replica || jr.Token != strings.Repeat("j", 40) || jr.Version != "1.0.0" {
		t.Fatalf("join request %+v", jr)
	}
	waitFor(t, 5*time.Second, f.id.Joined)
	if got, _ := mtls.IDFromCert(f.id.Certificate().Leaf); got.Name != replica {
		t.Fatalf("identity %v", got)
	}
	if _, err := f.dialEdge(f.cert(mtls.RoleControlPlane, "cp-0")); err != nil {
		t.Fatalf("edge link after join: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool { return f.links.Count() == 1 })
	// The identity survives a restart from the written files.
	certFile, keyFile, caFile := identityFiles(f.dir)
	again, err := edge.NewIdentity(replica, certFile, keyFile, caFile)
	if err != nil || !again.Joined() {
		t.Fatalf("reload identity: %v", err)
	}
}

// TestServerCertificates covers FR-CRT-01 (M part): names covered by a
// certificate from the configuration snapshot get it, and other names get a
// self-signed certificate when that fallback is enabled.
func TestServerCertificates(t *testing.T) {
	h := newHarness(t, withOptions(func(o *edge.Options) { o.SelfSigned = true }))
	conn, _ := h.rawTLS(crmHost)
	if leaf := conn.ConnectionState().PeerCertificates[0]; leaf.VerifyHostname(crmHost) != nil {
		t.Fatalf("configured certificate does not cover %s: %v", crmHost, leaf.DNSNames)
	}
	_ = conn.Close()

	other, err := tls.Dial("tcp", h.addr, &tls.Config{ServerName: "unknown.example.org", InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}) //nolint:gosec // the test inspects the self-signed fallback
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	leaf := other.ConnectionState().PeerCertificates[0]
	if leaf.VerifyHostname("unknown.example.org") != nil || leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
		t.Fatalf("fallback is not a self-signed certificate for the name: %v", leaf.DNSNames)
	}
}

// countingAuth answers Logout like authStub and counts the calls.
type countingAuth struct {
	edgev1.UnimplementedAuthServiceServer
	n *atomic.Int32
}

func (a countingAuth) Logout(context.Context, *edgev1.LogoutRequest) (*edgev1.LogoutResponse, error) {
	a.n.Add(1)
	return &edgev1.LogoutResponse{EndSessionUrl: "https://sso.example.test/logout"}, nil
}

// TestEdgeLinkPickNewestPerPeer covers NFR-HA-01 and ADR-0003 with #128:
// when a control plane replica opens a new link and drains its old one,
// new calls go only over the newest link to that replica (and still to
// the other replicas), so the drained link goes idle; once the newest link
// is gone, the older one carries calls again.
func TestEdgeLinkPickNewestPerPeer(t *testing.T) {
	f := newLinkFixture(t, true)
	dial := func(name string) (*atomic.Int32, net.Conn) {
		t.Helper()
		n := &atomic.Int32{}
		srv := grpc.NewServer(grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}))
		edgev1.RegisterAuthServiceServer(srv, countingAuth{n: n})
		c, err := f.dialEdgeWith(f.cert(mtls.RoleControlPlane, name), srv)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return n, c
	}
	old, _ := dial("cp-0")
	waitLinks(t, f.links, 1)
	other, _ := dial("cp-1")
	waitLinks(t, f.links, 2)
	newer, newerConn := dial("cp-0")
	waitLinks(t, f.links, 3)

	for range 6 {
		if err := f.call(); err != nil {
			t.Fatal(err)
		}
	}
	if old.Load() != 0 || newer.Load() == 0 || other.Load() == 0 {
		t.Fatalf("calls: superseded link %d, newest link %d, other replica %d; want 0, >0, >0", old.Load(), newer.Load(), other.Load())
	}

	_ = newerConn.Close()
	waitLinks(t, f.links, 2)
	for range 4 {
		if err := f.call(); err != nil {
			t.Fatal(err)
		}
	}
	if old.Load() == 0 {
		t.Fatal("older link not used after the newest link to its replica went away")
	}
}

func waitLinks(t *testing.T, l *edge.Links, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for l.Count() != n {
		if time.Now().After(deadline) {
			t.Fatalf("links %d, want %d", l.Count(), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// watchingConfig counts WatchConfig streams and holds each open until its
// context ends, recording how many ended.
type watchingConfig struct {
	edgev1.UnimplementedConfigServiceServer
	opened, ended *atomic.Int32
}

func (w watchingConfig) WatchConfig(_ *edgev1.WatchConfigRequest, s grpc.ServerStreamingServer[edgev1.WatchConfigResponse]) error {
	w.opened.Add(1)
	<-s.Context().Done()
	w.ended.Add(1)
	return nil
}

// TestEdgeLinkStreamsAndNewestLink covers section 8.4 and IF-2 README
// rule 4 with #128: once a newer link to a control plane replica is ready,
// new streams avoid the older link, a finite stream already on it stays
// there, and a watch stream marked to move is told to reopen.
func TestEdgeLinkStreamsAndNewestLink(t *testing.T) {
	f := newLinkFixture(t, true)
	dial := func() (opened, ended *atomic.Int32) {
		t.Helper()
		opened, ended = &atomic.Int32{}, &atomic.Int32{}
		srv := grpc.NewServer(grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}))
		edgev1.RegisterConfigServiceServer(srv, watchingConfig{opened: opened, ended: ended})
		c, err := f.dialEdgeWith(f.cert(mtls.RoleControlPlane, "cp-0"), srv)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return opened, ended
	}
	client := edgev1.NewConfigServiceClient(f.links)
	open := func(ctx context.Context) {
		t.Helper()
		s, err := client.WatchConfig(ctx, &edgev1.WatchConfigRequest{})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = s.Recv() }()
	}
	waitCount := func(n *atomic.Int32, want int32) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for n.Load() != want {
			if time.Now().After(deadline) {
				t.Fatalf("count %d, want %d", n.Load(), want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	oldOpened, oldEnded := dial()
	waitLinks(t, f.links, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	open(ctx) // finite stream: stays on the old link
	moved := make(chan struct{})
	wctx, wcancel := context.WithCancel(ctx)
	open(edge.MovableStream(wctx, func() { close(moved); wcancel() })) // watch stream
	waitCount(oldOpened, 2)

	newOpened, _ := dial()
	waitLinks(t, f.links, 2)
	select {
	case <-moved:
	case <-time.After(5 * time.Second):
		t.Fatal("watch stream on the old link not told to move")
	}
	waitCount(oldEnded, 1) // only the watch stream ended
	open(ctx)
	waitCount(newOpened, 1)
	time.Sleep(100 * time.Millisecond)
	if oldOpened.Load() != 2 || oldEnded.Load() != 1 {
		t.Fatalf("old link: %d streams opened, %d ended; want 2 and 1 (finite stream kept, no new stream)", oldOpened.Load(), oldEnded.Load())
	}
}
