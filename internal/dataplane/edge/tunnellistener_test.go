package edge_test

import (
	"crypto/tls"
	"net"
	"net/url"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

const (
	tunnelHost   = "tunnel." + baseDomain
	revokedRayID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a76"
	unknownRayID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a77"
	controlRayID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a78"
)

// dialTunnel opens a TLS connection to the tunnel hostname of the edge's
// real public listener with ALPN zeroray-tunnel/1 and client certificate
// cert (none when nil). It returns whether the server admitted the
// tunnel: under TLS 1.3 the server checks the client certificate after the
// client's handshake has finished, so a refusal shows up as an alert on the
// first read.
func dialTunnel(t *testing.T, h *harness, cert *tls.Certificate) (admitted bool, negotiated string) {
	t.Helper()
	cfg := &tls.Config{RootCAs: h.ca.Pool, ServerName: tunnelHost, NextProtos: []string{edge.ALPNTunnel}, MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	before := h.tunnels.served.Load()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", h.addr, cfg)
	if err != nil {
		return false, ""
	}
	defer func() { _ = conn.Close() }()
	negotiated = conn.ConnectionState().NegotiatedProtocol
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	// The fake tunnel server closes an admitted tunnel at once; a refused
	// one ends in an alert. Either way the read returns.
	_, _ = conn.Read(make([]byte, 1))
	if h.tunnels.served.Load() > before {
		return true, negotiated
	}
	// A refused handshake never reaches ServeTunnel; give an admitted one
	// a moment to be counted before concluding.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if h.tunnels.served.Load() > before {
			return true, negotiated
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false, negotiated
}

func rayCert(t *testing.T, ca *mtlstest.CA, id mtls.ID) tls.Certificate {
	t.Helper()
	return ca.Issue(t, mtlstest.Options{URIs: []*url.URL{id.URL()}, Client: true})
}

// TestTunnelListenerClientCertificate covers FR-CON-02, FR-CON-05,
// NFR-SEC-01 and the section 8.4 threat "Rogue ray joins a group" on the
// real TLS listener of the tunnel hostname (IF-3, review control GW-10):
// a tunnel without a client certificate, with a certificate of another
// CA, with a non-ray role, with a revoked serial or for an unknown ray is
// refused before the tunnel server sees it; an active ray is admitted.
func TestTunnelListenerClientCertificate(t *testing.T) {
	internal := mtlstest.NewCA(t, "internal CA")
	other := mtlstest.NewCA(t, "other CA")

	active := rayCert(t, internal, mtls.ID{Role: mtls.RoleRay, Name: rayID})
	revoked := rayCert(t, internal, mtls.ID{Role: mtls.RoleRay, Name: revokedRayID})
	unknown := rayCert(t, internal, mtls.ID{Role: mtls.RoleRay, Name: unknownRayID})
	foreign := rayCert(t, other, mtls.ID{Role: mtls.RoleRay, Name: rayID})
	dataPlane := rayCert(t, internal, mtls.ID{Role: mtls.RoleDataPlane, Name: rayID})

	h := newHarness(t, func(h *harness, _ *edge.Options) {
		h.snapHook = func(s *edgev1.ConfigSnapshot) {
			s.TrustBundle = &edgev1.TrustBundle{ComponentCaCertificates: [][]byte{internal.Cert.Raw},
				RevokedCertificateSerials: []string{revoked.Leaf.SerialNumber.Text(16)}}
			// The revoked ray is still active in the configuration: only
			// its certificate serial is on the revocation list.
			s.RayGroups[0].Rays = append(s.RayGroups[0].Rays,
				&edgev1.Ray{RayId: revokedRayID, Name: "conn-a2", State: edgev1.RayState_RAY_STATE_ACTIVE})
		}
	})
	waitFor(t, 5*time.Second, func() bool { return h.edge.Store().Load().TrustPool() != nil })

	for _, tc := range []struct {
		name string
		cert *tls.Certificate
	}{
		{"no client certificate", nil},
		{"certificate of another CA", &foreign},
		{"non-ray role", &dataPlane},
		{"revoked serial", &revoked},
		{"unknown ray", &unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if admitted, _ := dialTunnel(t, h, tc.cert); admitted {
				t.Fatal("tunnel admitted")
			}
		})
	}
	t.Run("active ray", func(t *testing.T) {
		admitted, alpn := dialTunnel(t, h, &active)
		if !admitted {
			t.Fatal("active ray refused")
		}
		if alpn != edge.ALPNTunnel {
			t.Fatalf("negotiated %q, want %q", alpn, edge.ALPNTunnel)
		}
	})
}

// TestTunnelListenerRayStates covers FR-CON-05: once the configuration
// marks the ray revoked, its still-valid certificate no longer opens a
// tunnel. A second, active ray of the same group is the control: it is
// admitted, so the refusal cannot come from a broken route.
func TestTunnelListenerRayStates(t *testing.T) {
	internal := mtlstest.NewCA(t, "internal CA")
	active := rayCert(t, internal, mtls.ID{Role: mtls.RoleRay, Name: rayID})
	control := rayCert(t, internal, mtls.ID{Role: mtls.RoleRay, Name: controlRayID})
	h := newHarness(t, func(h *harness, _ *edge.Options) {
		h.snapHook = func(s *edgev1.ConfigSnapshot) {
			s.TrustBundle = &edgev1.TrustBundle{ComponentCaCertificates: [][]byte{internal.Cert.Raw}}
			s.RayGroups[0].Rays[0].State = edgev1.RayState_RAY_STATE_REVOKED
			s.RayGroups[0].Rays = append(s.RayGroups[0].Rays,
				&edgev1.Ray{RayId: controlRayID, Name: "conn-a3", State: edgev1.RayState_RAY_STATE_ACTIVE})
		}
	})
	waitFor(t, 5*time.Second, func() bool { return h.edge.Store().Load().TrustPool() != nil })
	if admitted, _ := dialTunnel(t, h, &control); !admitted {
		t.Fatal("active control ray refused")
	}
	if admitted, _ := dialTunnel(t, h, &active); admitted {
		t.Fatal("ray in state revoked admitted")
	}
}
