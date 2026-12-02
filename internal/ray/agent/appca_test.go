package agent_test

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/ray/agent/agenttest"
)

// tlsTarget starts an HTTPS target with its own self-signed certificate for
// example.com (httptest's built-in certificate is shared by all servers).
func tlsTarget(t *testing.T) (*httptest.Server, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "test upstream CA"},
		DNSNames: []string{"example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "upstream ok")
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // refused handshakes are expected
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, der
}

// TestPerApplicationUpstreamCA_FR_ACC_07 checks RayApplication
// .ca_certificates (#120): an application with its own CA bundle is verified
// against that bundle instead of the group's upstream_ca_certificates, so a
// CA trusted for one application is never trusted for another (FR-ACC-07).
func TestPerApplicationUpstreamCA_FR_ACC_07(t *testing.T) {
	srvA, caA := tlsTarget(t)
	srvB, caB := tlsTarget(t)
	h := enrolledHarness(t)
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	tun := dp.WaitTunnel(wait)
	h.initialRevoke(t, tun)

	appB := newID(t)
	entry := func(id string, srv *httptest.Server, cas ...[]byte) *tunnelv1.RayApplication {
		return &tunnelv1.RayApplication{
			ApplicationId: id, Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTPS,
			TargetHost: "127.0.0.1", TargetPort: uint32(srv.Listener.Addr().(*net.TCPAddr).Port), //nolint:gosec // test port
			TlsServerName: "example.com", TlsVerify: true, CaCertificates: cas,
		}
	}
	rev := uint64(0)
	apply := func(group [][]byte, apps ...*tunnelv1.RayApplication) {
		t.Helper()
		rev++
		cfg := h.pki.Config(rev, h.group, apps...)
		cfg.UpstreamCaCertificates = group
		sendConfig(t, tun, h.pki.Sign(t, cfg))
		eventually(t, "configuration", func() bool { return h.store.Revision() == rev })
	}
	get := func(t *testing.T, app string) {
		t.Helper()
		g := h.pki.Grant(t, agenttest.GrantSpec{App: app, CG: h.group})
		o := h.tcpOpen(g)
		o.ApplicationId = app
		res, conn := open(t, tun, o)
		if conn == nil {
			t.Fatalf("stream rejected: %v", res)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(wait))
		if _, err := fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	reject := func(t *testing.T, app string) {
		t.Helper()
		o := h.tcpOpen(h.pki.Grant(t, agenttest.GrantSpec{App: app, CG: h.group}))
		o.ApplicationId = app
		expectReject(t, tun, o, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_TARGET_UNREACHABLE)
	}

	t.Run("own CA bundle", func(t *testing.T) {
		apply(nil, entry(h.app, srvA, caA), entry(appB, srvB, caB))
		get(t, h.app)
		get(t, appB)
	})
	t.Run("another application's CA is not trusted", func(t *testing.T) {
		apply(nil, entry(h.app, srvA, caB), entry(appB, srvB, caB))
		reject(t, h.app)
		get(t, appB)
	})
	t.Run("own bundle replaces the group bundle", func(t *testing.T) {
		apply([][]byte{caA}, entry(h.app, srvA, caB))
		reject(t, h.app)
	})
	t.Run("empty bundle uses the group bundle", func(t *testing.T) {
		apply([][]byte{caA}, entry(h.app, srvA))
		get(t, h.app)
	})
}
