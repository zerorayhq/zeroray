package edgelink_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	enrollapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/enroll"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

type joiner struct {
	mu  sync.Mutex
	ips []string
}

func (j *joiner) Join(_ context.Context, req enrollapi.JoinRequest, clientIP string) (enrollapi.JoinResponse, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.ips = append(j.ips, clientIP)
	return enrollapi.JoinResponse{SpiffeId: "spiffe://zeroray/dataplane/" + req.Replica}, nil
}

func (j *joiner) calls() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]string(nil), j.ips...)
}

// peerResult is what a fake replica observed on one connection.
type peerResult struct {
	handshakeErr error
	alpn         string
	status       int // 0 when no response could be read
}

// fakeReplica serves TLS with a certificate from an untrusted CA, offers
// alpn and, on a join connection, sends request and reads the answer.
func fakeReplica(t *testing.T, alpn, request string) (string, <-chan peerResult) {
	t.Helper()
	untrusted := mtlstest.NewCA(t, "untrusted")
	cert := untrusted.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-0"}.URL()}, Server: true})
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{alpn}, ClientAuth: tls.RequireAnyClientCert}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	out := make(chan peerResult, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tc := tls.Server(c, cfg)
			_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
			r := peerResult{handshakeErr: tc.Handshake()}
			if r.handshakeErr == nil {
				r.alpn = tc.ConnectionState().NegotiatedProtocol
				if _, err := tc.Write([]byte(request)); err == nil {
					if resp, err := http.ReadResponse(bufio.NewReader(tc), nil); err == nil {
						r.status = resp.StatusCode
						_ = resp.Body.Close()
					}
				}
			}
			_ = tc.Close()
			select {
			case out <- r:
			default:
			}
		}
	}()
	return ln.Addr().String(), out
}

func startDialer(t *testing.T, target string, j edgelink.Joiner) *edgelink.Dialer {
	t.Helper()
	ca := mtlstest.NewCA(t, "internal CA")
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
			_ = c.Close()
		}
	}()
	d := &edgelink.Dialer{Targets: []string{target}, TLS: cfg, Listener: lis, Join: j}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = d.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = lis.Close() })
	return d
}

func first(t *testing.T, ch <-chan peerResult) peerResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("the dialer never connected")
		return peerResult{}
	}
}

// TestJoinDoesNotBypassEdgeLinkVerification proves that accepting the
// join connection's self-signed certificate does not weaken the edge link:
// a peer with an untrusted certificate that negotiates the edge protocol
// is refused (NFR-SEC-03, ADR-0003 decisions 2 and 3).
func TestJoinDoesNotBypassEdgeLinkVerification(t *testing.T) {
	addr, results := fakeReplica(t, edgelink.ALPN, "")
	j := &joiner{}
	d := startDialer(t, addr, j)
	r := first(t, results)
	if r.handshakeErr == nil {
		t.Fatalf("untrusted edge peer accepted (ALPN %q)", r.alpn)
	}
	if up := d.Up(); len(up) != 0 {
		t.Fatalf("link up to an untrusted peer: %v", up)
	}
}

const joinBody = `{"token":"t","csr_pem":"x","replica":"dp-0","version":"1.0.0"}`

func joinRequest(method, path, extraHeader string) string {
	return method + " " + path + " HTTP/1.1\r\nHost: controlplane\r\nContent-Type: application/json\r\n" + extraHeader +
		"Content-Length: " + strconv.Itoa(len(joinBody)) + "\r\n\r\n" + joinBody
}

// TestJoinConnection covers the join connection of section 5.13 and IF-4
// joinDataPlane: a valid request reaches the Joiner with the replica's
// address, and a wrong path, a wrong method and an oversized header are
// refused before the Joiner is called (NFR-SEC-03: input from the DMZ is
// untrusted).
func TestJoinConnection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		request string
		status  int
		joined  bool
	}{
		{"valid", joinRequest(http.MethodPost, edgelink.JoinPath, ""), http.StatusCreated, true},
		{"wrong path", joinRequest(http.MethodPost, "/enroll/v1/enroll", ""), http.StatusNotFound, false},
		{"wrong method", joinRequest(http.MethodGet, edgelink.JoinPath, ""), http.StatusBadRequest, false},
		{"oversized header", joinRequest(http.MethodPost, edgelink.JoinPath, "X-Pad: "+strings.Repeat("a", 200<<10)+"\r\n"), 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, results := fakeReplica(t, edgelink.ALPNJoin, tc.request)
			j := &joiner{}
			startDialer(t, addr, j)
			r := first(t, results)
			if r.handshakeErr != nil || r.alpn != edgelink.ALPNJoin {
				t.Fatalf("handshake: %v, ALPN %q", r.handshakeErr, r.alpn)
			}
			if r.status != tc.status {
				t.Fatalf("status %d, want %d", r.status, tc.status)
			}
			calls := j.calls()
			if tc.joined != (len(calls) > 0) {
				t.Fatalf("joiner calls %v", calls)
			}
			if tc.joined && calls[0] != "127.0.0.1" {
				t.Fatalf("client IP %q", calls[0])
			}
		})
	}
}

// pinnedReplica is a replica without a certificate that pins root, as
// WS4's join listener does: it refuses a control plane chain whose leaf
// root did not sign with a TLS alert, and sends a join request otherwise.
// It reports the name of the CA that signed each presented leaf.
func pinnedReplica(t *testing.T, root *mtlstest.CA, cas map[string]*mtlstest.CA) (string, <-chan string, <-chan int) {
	t.Helper()
	self := mtlstest.NewCA(t, "self-signed")
	cert := self.Issue(t, mtlstest.Options{Server: true})
	presented := make(chan string, 64)
	statuses := make(chan int, 16)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{edgelink.ALPNJoin},
		ClientAuth: tls.RequireAnyClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			leaf := cs.PeerCertificates[0]
			for name, ca := range cas {
				if leaf.CheckSignatureFrom(ca.Cert) == nil {
					presented <- name
				}
			}
			return leaf.CheckSignatureFrom(root.Cert)
		}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				tc := tls.Server(c, cfg)
				defer func() { _ = tc.Close() }()
				_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
				if tc.Handshake() != nil {
					return
				}
				if _, err := tc.Write([]byte(joinRequest(http.MethodPost, edgelink.JoinPath, ""))); err != nil {
					return
				}
				if resp, err := http.ReadResponse(bufio.NewReader(tc), nil); err == nil {
					statuses <- resp.StatusCode
					_ = resp.Body.Close()
				}
			}()
		}
	}()
	return ln.Addr().String(), presented, statuses
}

// TestJoinOffersEachRootInTurn_FR_CRT_04 covers the join certificates of
// a component CA rotation (ADR-0047 "Data plane join pin", FR-CRT-04): a
// replica that refuses the regular control plane certificate is redialed
// once with the join certificate of each other live root, in order, so a
// pin of either root joins; a join certificate of the regular
// certificate's root is skipped, and a replica that refuses every root
// costs at most one dial per root per attempt. Outside a rotation nothing
// is redialed.
func TestJoinOffersEachRootInTurn_FR_CRT_04(t *testing.T) {
	cpID := []*url.URL{mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}.URL()}
	oldCA, newCA, otherCA := mtlstest.NewCA(t, "old"), mtlstest.NewCA(t, "new"), mtlstest.NewCA(t, "other")
	cas := map[string]*mtlstest.CA{"old": oldCA, "new": newCA, "other": otherCA}
	withChain := func(ca *mtlstest.CA, roots ...*mtlstest.CA) *tls.Certificate {
		c := ca.Issue(t, mtlstest.Options{URIs: cpID, Client: true, Server: true})
		for _, r := range roots {
			c.Certificate = append(c.Certificate, r.Cert.Raw)
		}
		return &c
	}
	for _, tc := range []struct {
		name   string
		pin    *mtlstest.CA
		live   []*mtlstest.CA // join certificates, in order
		want   []string       // presented roots, in order
		joined bool
	}{
		{"old pin, regular certificate on the old root", oldCA, []*mtlstest.CA{oldCA, newCA}, []string{"old"}, true},
		{"new pin, regular certificate on the old root", newCA, []*mtlstest.CA{oldCA, newCA}, []string{"old", "new"}, true},
		{"new pin, join certificates in another order", newCA, []*mtlstest.CA{newCA, oldCA}, []string{"old", "new"}, true},
		{"pin of no live root", otherCA, []*mtlstest.CA{oldCA, newCA}, []string{"old", "new", "old", "new"}, false},
		{"outside a rotation", otherCA, []*mtlstest.CA{oldCA}, []string{"old", "old"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, presented, statuses := pinnedReplica(t, tc.pin, cas)
			regular := withChain(oldCA, tc.live...)
			pool := x509.NewCertPool()
			pool.AddCert(oldCA.Cert)
			cfg, err := mtls.MutualClientConfig(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return regular, nil }, pool, mtls.AllowRoles(mtls.RoleDataPlane))
			if err != nil {
				t.Fatal(err)
			}
			var joinCerts []*tls.Certificate
			for _, ca := range tc.live {
				joinCerts = append(joinCerts, withChain(ca, tc.live...))
			}
			lis := edgelink.NewListener()
			j := &joiner{}
			d := &edgelink.Dialer{Targets: []string{addr}, TLS: cfg, Listener: lis, Join: j,
				JoinCertificates: func(context.Context) ([]*tls.Certificate, error) { return joinCerts, nil }}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); _ = d.Run(ctx) }()
			defer func() { cancel(); <-done; _ = lis.Close() }()
			var got []string
			for len(got) < len(tc.want) {
				select {
				case name := <-presented:
					got = append(got, name)
				case <-time.After(10 * time.Second):
					t.Fatalf("presented %v, want %v", got, tc.want)
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("presented %v, want %v", got, tc.want)
			}
			if tc.joined {
				select {
				case s := <-statuses:
					if s != http.StatusCreated || len(j.calls()) != 1 {
						t.Fatalf("join status %d, joiner calls %v", s, j.calls())
					}
				case <-time.After(10 * time.Second):
					t.Fatal("no join answer")
				}
			}
		})
	}
}

// warnLog records the messages of warning records.
type warnLog struct {
	mu   sync.Mutex
	msgs []string
}

func (l *warnLog) Enabled(_ context.Context, lvl slog.Level) bool { return lvl >= slog.LevelWarn }
func (l *warnLog) WithAttrs([]slog.Attr) slog.Handler             { return l }
func (l *warnLog) WithGroup(string) slog.Handler                  { return l }

func (l *warnLog) Handle(_ context.Context, r slog.Record) error {
	msg := r.Message
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "error" {
			msg += ": " + a.Value.String()
		}
		return true
	})
	l.mu.Lock()
	defer l.mu.Unlock()
	l.msgs = append(l.msgs, msg)
	return nil
}

func (l *warnLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.msgs...)
}

// scriptedReplica serves each accepted connection n (from 1) with serve,
// which gets the raw connection, and counts the connections.
func scriptedReplica(t *testing.T, serve func(n int64, raw net.Conn)) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var n atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(i int64) {
				defer func() { _ = c.Close() }()
				serve(i, c)
			}(n.Add(1))
		}
	}()
	return ln.Addr().String(), &n
}

// replicaTLS is the TLS configuration of a replica that has not joined:
// it offers protos and accepts any client certificate, or refuses every
// one when refuse is set, as a pin of another root does.
func replicaTLS(t *testing.T, refuse bool, protos ...string) *tls.Config {
	t.Helper()
	cert := mtlstest.NewCA(t, "self-signed").Issue(t, mtlstest.Options{Server: true})
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: protos, ClientAuth: tls.RequireAnyClientCert}
	if refuse {
		cfg.VerifyConnection = func(tls.ConnectionState) error { return errors.New("pinned to another root") }
	}
	return cfg
}

// joinDialer runs a dialer with Join and JoinCertificates against target;
// the regular certificate and the join certificates come from three
// roots. It returns the number of JoinCertificates calls and the
// dialer's warnings.
func joinDialer(t *testing.T, target string, joinCertsErr error) (*atomic.Int64, *warnLog) {
	t.Helper()
	cpID := []*url.URL{mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}.URL()}
	r1, r2, r3 := mtlstest.NewCA(t, "r1"), mtlstest.NewCA(t, "r2"), mtlstest.NewCA(t, "r3")
	issue := func(ca *mtlstest.CA) *tls.Certificate {
		c := ca.Issue(t, mtlstest.Options{URIs: cpID, Client: true, Server: true})
		c.Certificate = append(c.Certificate, r1.Cert.Raw, r2.Cert.Raw, r3.Cert.Raw)
		return &c
	}
	regular := issue(r1)
	joinCerts := []*tls.Certificate{issue(r1), issue(r2), issue(r3)}
	cfg, err := mtls.MutualClientConfig(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return regular, nil }, r1.Pool, mtls.AllowRoles(mtls.RoleDataPlane))
	if err != nil {
		t.Fatal(err)
	}
	calls := new(atomic.Int64)
	log := &warnLog{}
	lis := edgelink.NewListener()
	d := &edgelink.Dialer{Targets: []string{target}, TLS: cfg, Listener: lis, Join: &joiner{}, Logger: slog.New(log),
		JoinCertificates: func(context.Context) ([]*tls.Certificate, error) {
			calls.Add(1)
			return joinCerts, joinCertsErr
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = d.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = lis.Close() })
	return calls, log
}

// firstWarning waits for the dialer's first warning.
func firstWarning(t *testing.T, log *warnLog, within time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if w := log.all(); len(w) > 0 {
			return w[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the dialer logged no warning")
	return ""
}

// TestJoinFailuresThatAreNotPinRefusals_FR_CRT_04 shows that only a TLS
// alert after the handshake counts as a pin refusal (ADR-0047 "Data plane
// join pin", FR-CRT-04): an EOF, a reset or a read timeout on the join
// connection fails the dial without asking for join certificates or
// redialing, and the next attempt comes only after the backoff.
func TestJoinFailuresThatAreNotPinRefusals_FR_CRT_04(t *testing.T) {
	for _, tc := range []struct {
		name  string
		after func(tc *tls.Conn, raw net.Conn)
		wait  time.Duration
	}{
		{"EOF", func(tc *tls.Conn, _ net.Conn) { _ = tc.Close() }, 10 * time.Second},
		{"reset", func(_ *tls.Conn, raw net.Conn) {
			_ = raw.(*net.TCPConn).SetLinger(0)
			_ = raw.Close()
		}, 10 * time.Second},
		{"read timeout", func(*tls.Conn, net.Conn) { time.Sleep(edgelink.JoinRequestTimeout + 2*time.Second) }, edgelink.JoinRequestTimeout + 10*time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := replicaTLS(t, false, edgelink.ALPNJoin)
			addr, conns := scriptedReplica(t, func(_ int64, raw net.Conn) {
				c := tls.Server(raw, cfg)
				if c.Handshake() != nil {
					return
				}
				tc.after(c, raw)
			})
			calls, log := joinDialer(t, addr, nil)
			w := firstWarning(t, log, tc.wait)
			t.Logf("dial failure: %s", w)
			if got := conns.Load(); got != 1 || calls.Load() != 0 {
				t.Fatalf("after %q: %d connections, %d JoinCertificates calls; want 1 and 0", w, got, calls.Load())
			}
		})
	}
}

// TestJoinCertificatesError_FR_CRT_04 covers a refused join when WS11
// cannot provide the join certificates (for example, the database is
// down): the dialer reports both errors and redials nothing, so each
// attempt costs one connection (FR-CRT-04).
func TestJoinCertificatesError_FR_CRT_04(t *testing.T) {
	cfg := replicaTLS(t, true, edgelink.ALPNJoin)
	addr, conns := scriptedReplica(t, func(_ int64, raw net.Conn) {
		c := tls.Server(raw, cfg)
		_ = c.Handshake()
	})
	calls, log := joinDialer(t, addr, errors.New("database unavailable"))
	w := firstWarning(t, log, 10*time.Second)
	if !strings.Contains(w, "join certificates: database unavailable") || !strings.Contains(w, "remote error") {
		t.Fatalf("warning %q", w)
	}
	if got := conns.Load(); got != 1 || calls.Load() != 1 {
		t.Fatalf("%d connections, %d JoinCertificates calls; want 1 and 1", got, calls.Load())
	}
}

// TestJoinRedialStopsWhenReplicaJoinedMeanwhile_FR_CRT_04: when the
// replica refuses the regular certificate and has joined by the redial
// (it offers only the edge protocol, so a Go replica refuses the
// handshake with no_application_protocol), the dialer tries no further
// join certificate; the next regular dial links the replica (FR-CRT-04).
func TestJoinRedialStopsWhenReplicaJoinedMeanwhile_FR_CRT_04(t *testing.T) {
	refusing := replicaTLS(t, true, edgelink.ALPNJoin)
	joined := replicaTLS(t, false, edgelink.ALPN)
	addr, conns := scriptedReplica(t, func(n int64, raw net.Conn) {
		cfg := joined
		if n == 1 {
			cfg = refusing
		}
		c := tls.Server(raw, cfg)
		if c.Handshake() == nil {
			_, _ = c.Read(make([]byte, 1))
		}
	})
	calls, log := joinDialer(t, addr, nil)
	w := firstWarning(t, log, 10*time.Second)
	if !strings.Contains(w, "join redial handshake failed") {
		t.Fatalf("warning %q", w)
	}
	if got := conns.Load(); got != 2 || calls.Load() != 1 {
		t.Fatalf("%d connections, %d JoinCertificates calls; want 2 and 1", got, calls.Load())
	}
}
