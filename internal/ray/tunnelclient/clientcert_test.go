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

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/ray/tunnelclient"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
)

type nopHandler struct{ held chan net.Conn }

func (nopHandler) Hello() *tunnelv1.Hello                                    { return fakes.ExampleHello() }
func (nopHandler) HandleConfig(*tunnelclient.Tunnel, *tunnelv1.ConfigUpdate) {}
func (nopHandler) HandleRevoke(*tunnelclient.Tunnel, *tunnelv1.Revoke)       {}
func (h nopHandler) HandleStream(_ *tunnelclient.Tunnel, c net.Conn) {
	if h.held == nil {
		_ = c.Close()
		return
	}
	h.held <- c
}
func (nopHandler) Health() *tunnelv1.Health { return &tunnelv1.Health{} }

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

// TestTunnelRecordsClientCertificate_FR_CON_01 checks that a tunnel
// remembers the client certificate it presented in the TLS handshake, so
// messages that name the tunnel's certificate (IF-3 SshHostKeyReport,
// ADR-0050) are signed with that certificate's key even after the
// ray's current certificate changed.
type tlsFixture struct {
	dp      *fakes.TunnelDataPlane
	client  *tunnelclient.Client
	current atomic.Pointer[tls.Certificate]
	first   *tls.Certificate
	second  *tls.Certificate
	held    chan net.Conn
}

// startTLS runs a client with one tunnel over real TLS to a fake data
// plane; the client presents f.current.
func startTLS(t *testing.T) *tlsFixture {
	t.Helper()
	f := &tlsFixture{dp: fakes.StartTunnelDataPlane(t), held: make(chan net.Conn, 4)}
	server := selfSigned(t, "tunnel.test", 1)
	roots := x509.NewCertPool()
	roots.AddCert(server.Leaf)
	first, second := selfSigned(t, "ray", 2), selfSigned(t, "ray", 3)
	f.first, f.second = &first, &second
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
		Dial: dial, Handler: nopHandler{held: f.held}, Tunnels: 1, BackoffMin: 10 * time.Millisecond,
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
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	// The handler holds the stream without answering, so it stays open.
	go func() {
		_, _, _ = old.OpenStream(ctx, &tunnelv1.StreamOpen{StreamType: tunnelv1.StreamType_STREAM_TYPE_TCP, ApplicationId: "0190a5c4-1234-7abc-8def-0123456789ab", AccessGrant: "v4.public.x", RequestId: "r1"})
	}()
	var stream net.Conn
	select {
	case stream = <-f.held:
	case <-time.After(wait):
		t.Fatal("stream not handed to the handler")
	}

	f.current.Store(f.second)
	f.client.Rotate()
	f.dp.WaitTunnel(wait)
	eventually(t, "replacement tunnel with the renewed certificate", func() bool { return f.tunnelWith(f.second) })
	old.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetDrain() != nil })
	time.Sleep(100 * time.Millisecond)
	select {
	case <-old.Done():
		t.Fatal("old tunnel closed while its stream was open")
	default:
	}
	_ = stream.Close()
	select {
	case <-old.Done():
	case <-time.After(wait):
		t.Fatal("old tunnel not closed after its last stream ended")
	}
	eventually(t, "only the new tunnel left", func() bool {
		ts := f.client.Tunnels()
		return len(ts) == 1 && ts[0].ClientCertificate() == f.second
	})
}

const wait = 5 * time.Second
