package edge_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// peerIdentity writes an identity for role/name issued by ca and loads it
// as replica.
func peerIdentity(t *testing.T, ca *mtlstest.CA, replica string, id mtls.ID) *edge.Identity {
	t.Helper()
	dir := t.TempDir()
	c := ca.Issue(t, mtlstest.Options{URIs: []*url.URL{id.URL()}, Server: true, Client: true})
	certFile, keyFile := mtlstest.WriteFiles(t, dir, c)
	caFile := ca.WriteCA(t, dir)
	ident, err := edge.NewIdentity(replica, certFile, keyFile, caFile)
	if err != nil {
		t.Fatal(err)
	}
	return ident
}

// peerFixture is replica dp-b: a peer listener whose local tunnel server
// reaches the CRM backend.
type peerFixture struct {
	addr    string
	tunnels *fakeTunnels
}

// startPeer starts dp-b with ident. internal, when set, is the component
// CA of its configuration (nil: no configuration yet); revoked lists
// revoked serials (lower-case hex).
func startPeer(t *testing.T, ident *edge.Identity, internal *mtlstest.CA, revoked ...string) *peerFixture {
	t.Helper()
	f := &peerFixture{tunnels: newFakeTunnels(t)}
	f.tunnels.backends[crmID] = echoBackend("crm-via-b")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	eb := edge.New(edge.Options{Logger: log, Conn: fakes.StartEdgeAPI(t).Conn(), Tunnels: f.tunnels})
	if internal != nil {
		err := eb.Store().Apply(&edgev1.WatchConfigResponse{Revision: 1, Update: &edgev1.WatchConfigResponse_Snapshot{Snapshot: &edgev1.ConfigSnapshot{
			Settings:    &edgev1.EdgeSettings{BaseDomain: baseDomain, PortalHostname: portalHost, TunnelHostname: "tunnel." + baseDomain},
			TrustBundle: &edgev1.TrustBundle{ComponentCaCertificates: [][]byte{internal.Cert.Raw}, RevokedCertificateSerials: revoked},
		}}}, true)
		if err != nil {
			t.Fatal(err)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = (&edge.PeerListener{Edge: eb, Identity: ident, Local: f.tunnels, Logger: log}).Serve(ctx, ln)
	}()
	t.Cleanup(func() { cancel(); <-done })
	return f
}

// relayHarness starts replica dp-a without tunnels and with the peer relay
// on; mapName is the replica name the tunnel map gives the peer at addr.
func relayHarness(t *testing.T, internal *mtlstest.CA, peerAddr, mapName string, revoked ...string) *harness {
	t.Helper()
	return relayHarnessAs(t, internal, peerIdentity(t, internal, "dp-a", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-a"}), peerAddr, mapName, revoked...)
}

func relayHarnessAs(t *testing.T, internal *mtlstest.CA, a *edge.Identity, peerAddr, mapName string, revoked ...string) *harness {
	t.Helper()
	return newHarness(t, func(h *harness, o *edge.Options) {
		o.PeerIdentity = a
		h.snapHook = func(s *edgev1.ConfigSnapshot) {
			s.TrustBundle = &edgev1.TrustBundle{ComponentCaCertificates: [][]byte{internal.Cert.Raw}, RevokedCertificateSerials: revoked}
			s.TunnelMap = &edgev1.TunnelMap{Generation: 3,
				Replicas: []*edgev1.DataPlaneReplica{{ReplicaId: "dp-a", PeerAddress: "127.0.0.1:1"}, {ReplicaId: mapName, PeerAddress: peerAddr}},
				Entries: []*edgev1.TunnelMapEntry{{ReplicaId: mapName, RayId: rayID, RayGroupId: groupID, TunnelCount: 1,
					Status: commonv1.ComponentStatus_COMPONENT_STATUS_READY}},
			}
		}
	})
}

// TestPeerRelay covers NFR-HA-01 and the WS4 criterion "with two replicas
// and the tunnel on only one, requests arriving at the other succeed
// through the peer relay" (ADR-0039): dp-a has no tunnel, dp-b has one,
// and the request through dp-a reaches the target over dp-b with the grant
// in the relayed StreamOpen.
func TestPeerRelay(t *testing.T) {
	internal := mtlstest.NewCA(t, "internal CA")
	peer := startPeer(t, peerIdentity(t, internal, "dp-b", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-b"}), internal)
	h := relayHarness(t, internal, peer.addr, "dp-b")
	c := h.client(false)
	login(c, aliceToken)
	resp, body := get(t, c, "https://"+crmHost+"/via-peer")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	var e echoed
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatal(err)
	}
	if e.App != "crm-via-b" || e.Path != "/via-peer" {
		t.Fatalf("target saw %+v", e)
	}
	if h.tunnels.openCount() != 1 || peer.tunnels.openCount() != 1 {
		t.Fatalf("local opens %d, peer opens %d; want 1 and 1", h.tunnels.openCount(), peer.tunnels.openCount())
	}
	if open := peer.tunnels.opens[0]; open.GetApplicationId() != crmID || open.GetAccessGrant() == "" || open.GetRequestId() == "" {
		t.Fatalf("relayed StreamOpen %v", open)
	}
}

// TestPeerRelayAuthentication covers NFR-SEC-01 and ADR-0039 decision 2
// (dialing side): a peer whose
// certificate names another replica than the tunnel map, or that another CA
// issued, is not used.
func TestPeerRelayAuthentication(t *testing.T) {
	for name, issuer := range map[string]func(internal *mtlstest.CA) *edge.Identity{
		"other replica": func(internal *mtlstest.CA) *edge.Identity {
			return peerIdentity(t, internal, "dp-c", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-c"})
		},
		"foreign CA": func(*mtlstest.CA) *edge.Identity {
			return peerIdentity(t, mtlstest.NewCA(t, "foreign CA"), "dp-b", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-b"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			internal := mtlstest.NewCA(t, "internal CA")
			peer := startPeer(t, issuer(internal), internal)
			h := relayHarness(t, internal, peer.addr, "dp-b")
			c := h.client(false)
			login(c, aliceToken)
			if resp, body := get(t, c, "https://"+crmHost+"/"); resp.StatusCode == http.StatusOK {
				t.Fatalf("relayed through an unauthenticated peer: %s", body)
			}
			if peer.tunnels.openCount() != 0 {
				t.Fatal("peer opened a stream")
			}
		})
	}
}

// TestPeerListenerRefusesNonReplicas covers NFR-SEC-01 and ADR-0039
// decision 2 on the listening side: a client certificate of another role is refused before
// any stream is opened.
func TestPeerListenerRefusesNonReplicas(t *testing.T) {
	internal := mtlstest.NewCA(t, "internal CA")
	peer := startPeer(t, peerIdentity(t, internal, "dp-b", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-b"}), internal)
	conn := internal.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleRay, Name: "conn-a1"}.URL()}, Client: true})
	c, err := tls.Dial("tcp", peer.addr, &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{edge.ALPNPeer}, Certificates: []tls.Certificate{conn},
		InsecureSkipVerify: true, //nolint:gosec // the test checks the server's refusal, not its certificate
	})
	if err == nil {
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		// TLS 1.3 reports the client certificate refusal on the first read.
		if _, err = c.Read(make([]byte, 1)); err == nil {
			t.Fatal("peer listener accepted a ray certificate")
		}
	}
	if peer.tunnels.openCount() != 0 {
		t.Fatal("peer opened a stream")
	}
}

// TestPeerRelayRevocation covers FR-ACC-03 and NFR-HA-01: the 2-second bound for relayed
// streams: the relaying replica keeps the PEP role, so a revocation closes
// a WebSocket that runs over the peer.
func TestPeerRelayRevocation(t *testing.T) {
	internal := mtlstest.NewCA(t, "internal CA")
	peer := startPeer(t, peerIdentity(t, internal, "dp-b", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-b"}), internal)
	h := relayHarness(t, internal, peer.addr, "dp-b")
	cookie := appCookie(t, h, crmHost)
	_, br := openWebSocket(t, h, crmHost, cookie)
	now := time.Now()
	h.revs <- &edgev1.WatchRevocationsResponse{Revocations: []*edgev1.Revocation{{
		Sequence: 5, Target: &edgev1.Revocation_UserId{UserId: aliceUserID}, Reason: edgev1.RevocationReason_REVOCATION_REASON_USER_CHANGED,
		RevokedAt: timestamppbNow(now), KeepUntil: timestamppbNow(now.Add(330 * time.Second)),
	}}}
	done := make(chan error, 1)
	go func() {
		_, err := br.ReadByte()
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read data after revocation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("relayed stream still open 2 seconds after the revocation")
	}
}

func serialHex(id *edge.Identity) string { return id.Certificate().Leaf.SerialNumber.Text(16) }

// TestPeerRelayRevokedSerials covers NFR-SEC-01 and ADR-0039 decision 2:
// a revoked peer certificate is refused by the dialing replica, and a
// revoked dialing replica is refused by the peer listener.
func TestPeerRelayRevokedSerials(t *testing.T) {
	t.Run("dialed peer revoked", func(t *testing.T) {
		internal := mtlstest.NewCA(t, "internal CA")
		b := peerIdentity(t, internal, "dp-b", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-b"})
		peer := startPeer(t, b, internal)
		h := relayHarness(t, internal, peer.addr, "dp-b", serialHex(b))
		c := h.client(false)
		login(c, aliceToken)
		if resp, body := get(t, c, "https://"+crmHost+"/"); resp.StatusCode == http.StatusOK {
			t.Fatalf("relayed through a revoked peer: %s", body)
		}
		if peer.tunnels.openCount() != 0 {
			t.Fatal("revoked peer opened a stream")
		}
	})
	t.Run("dialing replica revoked", func(t *testing.T) {
		internal := mtlstest.NewCA(t, "internal CA")
		a := peerIdentity(t, internal, "dp-a", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-a"})
		peer := startPeer(t, peerIdentity(t, internal, "dp-b", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-b"}), internal, serialHex(a))
		h := relayHarnessAs(t, internal, a, peer.addr, "dp-b")
		c := h.client(false)
		login(c, aliceToken)
		if resp, body := get(t, c, "https://"+crmHost+"/"); resp.StatusCode == http.StatusOK {
			t.Fatalf("peer served a revoked replica: %s", body)
		}
		if peer.tunnels.openCount() != 0 {
			t.Fatal("peer opened a stream for a revoked replica")
		}
	})
}

// TestPeerListenerDeniesBeforeConfiguration covers NFR-SEC-01 and ADR-0039
// decision 2 (default deny): without a configuration carrying the trust
// bundle and revocation list, the listener refuses even a valid replica.
func TestPeerListenerDeniesBeforeConfiguration(t *testing.T) {
	internal := mtlstest.NewCA(t, "internal CA")
	peer := startPeer(t, peerIdentity(t, internal, "dp-b", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-b"}), nil)
	h := relayHarness(t, internal, peer.addr, "dp-b")
	c := h.client(false)
	login(c, aliceToken)
	if resp, body := get(t, c, "https://"+crmHost+"/"); resp.StatusCode == http.StatusOK {
		t.Fatalf("unconfigured peer served a relayed stream: %s", body)
	}
	if peer.tunnels.openCount() != 0 {
		t.Fatal("unconfigured peer opened a stream")
	}
}

// TestPeerRelayRefusesNonReplicaPeer covers NFR-SEC-01 and ADR-0039
// decision 2 (dialing side): a server at the mapped address that presents a
// certificate of another role (here a ray of the same name) gets no
// StreamOpen.
func TestPeerRelayRefusesNonReplicaPeer(t *testing.T) {
	internal := mtlstest.NewCA(t, "internal CA")
	cert := internal.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleRay, Name: "dp-b"}.URL()}, Server: true, Client: true})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		NextProtos: []string{edge.ALPNPeer}, ClientAuth: tls.RequestClientCert})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var got atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				n, _ := io.Copy(io.Discard, c)
				got.Add(n)
			}()
		}
	}()
	h := relayHarness(t, internal, ln.Addr().String(), "dp-b")
	c := h.client(false)
	login(c, aliceToken)
	if resp, body := get(t, c, "https://"+crmHost+"/"); resp.StatusCode == http.StatusOK {
		t.Fatalf("relayed through a non-replica peer: %s", body)
	}
	if n := got.Load(); n != 0 {
		t.Fatalf("non-replica peer received %d bytes of relay frames", n)
	}
}
