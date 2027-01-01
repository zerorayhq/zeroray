package tunnelclient_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
	"github.com/zerorayhq/zeroray/internal/ray/tunnelclient"
)

// heldStream is a data stream the test handler keeps open: HandleStream
// returns only after release is closed, like the agent's HandleStream,
// which returns when the session ends.
type heldStream struct {
	net.Conn
	release chan struct{}
}

type holdHandler struct{ held chan *heldStream }

func (holdHandler) Hello() *tunnelv1.Hello                                        { return fakes.ExampleHello() }
func (holdHandler) HandleConfig(*tunnelclient.Tunnel, *tunnelv1.ConfigUpdate)     {}
func (holdHandler) HandleRevoke(*tunnelclient.Tunnel, *tunnelv1.Revoke)           {}
func (holdHandler) ConfirmRayRevocation(*commonv1.SignedMessage) bool             { return false }
func (holdHandler) HandleTrustUpdate(*tunnelclient.Tunnel, *tunnelv1.TrustUpdate) {}
func (h holdHandler) HandleStream(_ *tunnelclient.Tunnel, c net.Conn) {
	s := &heldStream{Conn: c, release: make(chan struct{})}
	h.held <- s
	<-s.release
	_ = c.Close()
}
func (holdHandler) Health() *tunnelv1.Health { return &tunnelv1.Health{} }

func selfSigned(t *testing.T, cn string, serial int64) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
}

type tlsFixture struct {
	dp      *fakes.TunnelDataPlane
	client  *tunnelclient.Client
	current atomic.Pointer[tls.Certificate]
	first   *tls.Certificate
	second  *tls.Certificate
	third   *tls.Certificate
	held    chan *heldStream

	// refuse makes the data plane answer Hello with Close; refused counts
	// those answers.
	refuse  atomic.Bool
	refused atomic.Int64
}

// startTLS runs a client with one tunnel over real TLS to a fake data
// plane; the client presents f.current.
func startTLS(t *testing.T) *tlsFixture {
	t.Helper()
	return startTLSWithHook(t, nil)
}

// startTLSWithHook is startTLS with afterTLS, when not nil, run on the
// data plane side of every dial after the TLS handshake (the client
// certificate is presented) and before the IF-3 handshake.
func startTLSWithHook(t *testing.T, afterTLS func()) *tlsFixture {
	t.Helper()
	f := &tlsFixture{dp: fakes.StartTunnelDataPlane(t), held: make(chan *heldStream, 4)}
	server := selfSigned(t, "tunnel.test", 1)
	roots := x509.NewCertPool()
	roots.AddCert(server.Leaf)
	first, second, third := selfSigned(t, "ray", 2), selfSigned(t, "ray", 3), selfSigned(t, "ray", 4)
	f.first, f.second, f.third = &first, &second, &third
	f.current.Store(f.first)
	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		cli, srv := net.Pipe()
		go func() {
			tc := tls.Server(srv, &tls.Config{
				MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server},
				ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{tunnelframe.ALPN},
			})
			if tc.HandshakeContext(context.WithoutCancel(ctx)) != nil {
				_ = srv.Close()
				return
			}
			if afterTLS != nil {
				afterTLS()
			}
			if f.refuse.Load() {
				refuseTunnel(tc)
				f.refused.Add(1)
				return
			}
			plain, err := f.dp.Dial(ctx)
			if err != nil {
				_ = tc.Close()
				return
			}
			go func() { _, _ = io.Copy(plain, tc); _ = plain.Close() }()
			_, _ = io.Copy(tc, plain)
			_ = tc.Close()
		}()
		return cli, nil
	}
	c, err := tunnelclient.New(tunnelclient.Config{
		Endpoints: func() []string { return []string{"tunnel.test:443"} },
		TLSConfig: func(string) (*tls.Config, error) {
			return &tls.Config{RootCAs: roots, GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return f.current.Load(), nil
			}}, nil
		},
		Dial: dial, Handler: holdHandler{held: f.held}, Tunnels: 1,
		BackoffMin: 10 * time.Millisecond, BackoffMax: 50 * time.Millisecond,
		RetireCheck: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.client = c
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = c.Run(ctx) }()
	return f
}

// refuseTunnel plays a data plane that refuses the tunnel: it reads Hello
// and answers Close (IF-3 handshake).
func refuseTunnel(conn net.Conn) {
	session, err := yamux.Server(conn, nil)
	if err != nil {
		_ = conn.Close()
		return
	}
	defer func() { _ = session.Close() }()
	control, err := session.Accept()
	if err != nil {
		return
	}
	if err := tunnelframe.Read(control, &tunnelv1.ControlMessage{}, tunnelframe.MaxControlFrame); err != nil {
		return
	}
	_ = tunnelframe.Write(control, &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Close{
		Close: &tunnelv1.Close{Code: tunnelv1.CloseCode_CLOSE_CODE_IDENTITY_MISMATCH, Message: "refused by test"},
	}}, tunnelframe.MaxControlFrame)
	select {
	case <-session.CloseChan():
	case <-time.After(time.Second):
	}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (f *tlsFixture) tunnelWith(cert *tls.Certificate) bool {
	for _, tun := range f.client.Tunnels() {
		if tun.ClientCertificate() == cert {
			return true
		}
	}
	return false
}

// onlyTunnelWith reports whether exactly one tunnel is open and it
// presented cert.
func (f *tlsFixture) onlyTunnelWith(cert *tls.Certificate) bool {
	ts := f.client.Tunnels()
	return len(ts) == 1 && ts[0].ClientCertificate() == cert
}

// holdStream opens a data stream on the data plane tunnel and returns it
// once the handler holds it.
func (f *tlsFixture) holdStream(t *testing.T, tun *fakes.DataPlaneTunnel) *heldStream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	t.Cleanup(cancel)
	go func() {
		_, _, _ = tun.OpenStream(ctx, &tunnelv1.StreamOpen{StreamType: tunnelv1.StreamType_STREAM_TYPE_TCP, ApplicationId: "0190a5c4-1234-7abc-8def-0123456789ab", AccessGrant: "v4.public.x", RequestId: "r1"})
	}()
	select {
	case s := <-f.held:
		return s
	case <-time.After(wait):
		t.Fatal("stream not handed to the handler")
		return nil
	}
}

func stillOpen(t *testing.T, tun *fakes.DataPlaneTunnel, why string) {
	t.Helper()
	select {
	case <-tun.Done():
		t.Fatalf("old tunnel closed %s", why)
	default:
	}
}

func closesSoon(t *testing.T, tun *fakes.DataPlaneTunnel, why string) {
	t.Helper()
	select {
	case <-tun.Done():
	case <-time.After(wait):
		t.Fatalf("old tunnel not closed %s", why)
	}
}

func hasDrain(tun *fakes.DataPlaneTunnel) bool {
	for _, m := range tun.Received() {
		if m.GetDrain() != nil {
			return true
		}
	}
	return false
}

// TestTunnelRecordsClientCertificate_FR_CON_01 checks that a tunnel
// remembers the client certificate it presented in the TLS handshake, so
// messages that name the tunnel's certificate (IF-3 SshHostKeyReport,
// ADR-0050) are signed with that certificate's key even after the
// ray's current certificate changed.
func TestTunnelRecordsClientCertificate_FR_CON_01(t *testing.T) {
	f := startTLS(t)
	f.dp.WaitTunnel(wait)
	eventually(t, "tunnel", func() bool { return f.tunnelWith(f.first) })
	f.current.Store(f.second) // a renewal after the handshake
	if got := f.client.Tunnels()[0].ClientCertificate(); got != f.first {
		t.Fatalf("tunnel certificate %v, want the one presented in the handshake", got)
	}
}

// TestRotateAfterRenewal_FR_CON_02 checks Client.Rotate after a
// certificate renewal: a replacement tunnel with the renewed certificate
// opens first; the old tunnel then gets Drain, keeps its open stream, and
// closes once that stream ended (make-before-break).
func TestRotateAfterRenewal_FR_CON_02(t *testing.T) {
	f := startTLS(t)
	old := f.dp.WaitTunnel(wait)
	eventually(t, "tunnel", func() bool { return f.tunnelWith(f.first) })
	// The handler holds the stream without answering, so it stays open.
	stream := f.holdStream(t, old)

	f.current.Store(f.second)
	f.client.Rotate()
	f.dp.WaitTunnel(wait)
	eventually(t, "replacement tunnel with the renewed certificate", func() bool { return f.tunnelWith(f.second) })
	old.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetDrain() != nil })
	time.Sleep(100 * time.Millisecond)
	stillOpen(t, old, "while its stream was open")
	close(stream.release)
	closesSoon(t, old, "after its last stream ended")
	eventually(t, "only the new tunnel left", func() bool { return f.onlyTunnelWith(f.second) })
}

// TestRotateKeepsHalfClosedStream_FR_CON_02 checks that a stream counts
// as open until HandleStream returns: Close on a yamux stream is only a
// half-close, and the data plane may still send on it, so a rotated
// tunnel must not be retired before the handler is done with the session
// (FR-ACC-03 reports and live sessions depend on the old tunnel until
// then).
func TestRotateKeepsHalfClosedStream_FR_CON_02(t *testing.T) {
	f := startTLS(t)
	old := f.dp.WaitTunnel(wait)
	eventually(t, "tunnel", func() bool { return f.tunnelWith(f.first) })
	stream := f.holdStream(t, old)
	_ = stream.Close() // half-close while the handler keeps running

	f.current.Store(f.second)
	f.client.Rotate()
	f.dp.WaitTunnel(wait)
	old.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetDrain() != nil })
	time.Sleep(200 * time.Millisecond) // twenty retire checks
	stillOpen(t, old, "after a half-close while HandleStream was running")
	close(stream.release)
	closesSoon(t, old, "after HandleStream returned")
	eventually(t, "only the new tunnel left", func() bool { return f.onlyTunnelWith(f.second) })
}

// TestRotateDuringHandshake_FR_CON_02 checks a renewal that overlaps a
// tunnel's handshake: the tunnel presented the superseded certificate but
// was not registered yet when Rotate ran, so it is rotated as soon as it
// registers instead of running on the old certificate until it
// reconnects (which would skip its FR-ACC-03 host key reports).
func TestRotateDuringHandshake_FR_CON_02(t *testing.T) {
	entered, proceed := make(chan struct{}), make(chan struct{})
	var once atomic.Bool
	f := startTLSWithHook(t, func() {
		if once.CompareAndSwap(false, true) {
			close(entered)
			<-proceed
		}
	})
	select {
	case <-entered:
	case <-time.After(wait):
		t.Fatal("first handshake did not start")
	}
	// The first certificate is presented; renew and rotate before the
	// tunnel registers.
	f.current.Store(f.second)
	f.client.Rotate()
	close(proceed)

	old := f.dp.WaitTunnel(wait)
	f.dp.WaitTunnel(wait)
	old.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetDrain() != nil })
	closesSoon(t, old, "after a renewal overlapped its handshake")
	eventually(t, "only the renewed tunnel left", func() bool { return f.onlyTunnelWith(f.second) })
}

// TestRotateReplacementRefused_FR_CON_02 checks rotation when the data
// plane refuses the replacement tunnel: the old tunnel keeps serving
// without Drain while the ray retries with backoff, and is retired
// only once a replacement is accepted.
func TestRotateReplacementRefused_FR_CON_02(t *testing.T) {
	f := startTLS(t)
	old := f.dp.WaitTunnel(wait)
	eventually(t, "tunnel", func() bool { return f.tunnelWith(f.first) })
	stream := f.holdStream(t, old)

	f.refuse.Store(true)
	f.current.Store(f.second)
	f.client.Rotate()
	eventually(t, "refused replacement attempts", func() bool { return f.refused.Load() >= 3 })
	stillOpen(t, old, "while no replacement was accepted")
	if hasDrain(old) {
		t.Fatal("old tunnel drained before a replacement was up")
	}
	if !f.onlyTunnelWith(f.first) {
		t.Fatalf("tunnels during refusals: %d, want only the old one", len(f.client.Tunnels()))
	}
	// The old tunnel still carries new streams.
	second := f.holdStream(t, old)

	f.refuse.Store(false)
	f.dp.WaitTunnel(wait)
	old.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetDrain() != nil })
	stillOpen(t, old, "while its streams were open")
	close(stream.release)
	close(second.release)
	closesSoon(t, old, "after its streams ended")
	eventually(t, "only the renewed tunnel left", func() bool { return f.onlyTunnelWith(f.second) })
}

// TestRotateTwice_FR_CON_02 checks two renewals in a row, the second
// while the first replacement may still be connecting: the ray ends
// with one tunnel on the latest certificate and every older tunnel
// closed.
func TestRotateTwice_FR_CON_02(t *testing.T) {
	f := startTLS(t)
	old := f.dp.WaitTunnel(wait)
	eventually(t, "tunnel", func() bool { return f.tunnelWith(f.first) })

	f.current.Store(f.second)
	f.client.Rotate()
	f.current.Store(f.third)
	f.client.Rotate()

	closesSoon(t, old, "after two rotations")
	eventually(t, "only the latest tunnel left", func() bool { return f.onlyTunnelWith(f.third) })
	// It stays that way: no rotation loop.
	time.Sleep(100 * time.Millisecond)
	if !f.onlyTunnelWith(f.third) {
		t.Fatalf("tunnels after settling: %d", len(f.client.Tunnels()))
	}
}

const wait = 5 * time.Second
