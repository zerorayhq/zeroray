package agent_test

import (
	"bufio"
	"fmt"
	"io"
	"log"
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

// TestUpstreamTLSVerification_FR_ACC_07 checks that the ray verifies
// HTTPS targets against the upstream CA bundle in its signed configuration
// (the private ACME root in a deployment): a target whose CA is not in the
// bundle is unreachable, the same target works once the configuration
// carries its CA, and an application with verification turned off by the
// administrator connects without it (FR-ACC-07, FR-CRT-03).
func TestUpstreamTLSVerification_FR_ACC_07(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "upstream ok")
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // refused handshakes are expected
	srv.StartTLS()
	t.Cleanup(srv.Close)
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	h := enrolledHarness(t)
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	tun := dp.WaitTunnel(wait)
	h.initialRevoke(t, tun)

	entry := func(verify bool) *tunnelv1.RayApplication {
		return &tunnelv1.RayApplication{
			ApplicationId: h.app, Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTPS,
			TargetHost: "127.0.0.1", TargetPort: uint32(port), //nolint:gosec // test port
			TlsServerName: "example.com", TlsVerify: verify,
		}
	}
	rev := uint64(0)
	apply := func(cfg *tunnelv1.RayConfig) {
		t.Helper()
		sendConfig(t, tun, h.pki.Sign(t, cfg))
		eventually(t, "configuration", func() bool { return h.store.Revision() == cfg.GetRevision() })
	}
	grant := h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group})
	get := func(t *testing.T) {
		t.Helper()
		res, conn := open(t, tun, h.tcpOpen(grant))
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

	t.Run("unknown CA is refused", func(t *testing.T) {
		rev++
		apply(h.pki.Config(rev, h.group, entry(true)))
		expectReject(t, tun, h.tcpOpen(grant), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_TARGET_UNREACHABLE)
	})
	t.Run("CA from the signed configuration", func(t *testing.T) {
		rev++
		cfg := h.pki.Config(rev, h.group, entry(true))
		cfg.UpstreamCaCertificates = [][]byte{srv.Certificate().Raw}
		apply(cfg)
		get(t)
	})
	t.Run("wrong server name is refused", func(t *testing.T) {
		rev++
		e := entry(true)
		e.TlsServerName = "other.invalid"
		cfg := h.pki.Config(rev, h.group, e)
		cfg.UpstreamCaCertificates = [][]byte{srv.Certificate().Raw}
		apply(cfg)
		expectReject(t, tun, h.tcpOpen(grant), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_TARGET_UNREACHABLE)
	})
	t.Run("verification disabled for the application", func(t *testing.T) {
		rev++
		apply(h.pki.Config(rev, h.group, entry(false)))
		get(t)
	})
}
