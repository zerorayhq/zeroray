package edge_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

type mapPeer struct {
	name string
	addr string
	load uint32
}

// multiRelayHarness starts dp-a with the peer relay on and a tunnel map
// that lists peers with their open stream counts.
func multiRelayHarness(t *testing.T, internal *mtlstest.CA, local func(*fakeTunnels), peers ...mapPeer) *harness {
	t.Helper()
	a := peerIdentity(t, internal, "dp-a", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-a"})
	h := newHarness(t, func(h *harness, o *edge.Options) {
		o.PeerIdentity = a
		h.snapHook = func(s *edgev1.ConfigSnapshot) {
			tm := &edgev1.TunnelMap{Generation: 3, Replicas: []*edgev1.DataPlaneReplica{{ReplicaId: "dp-a", PeerAddress: "127.0.0.1:1"}}}
			for _, p := range peers {
				tm.Replicas = append(tm.Replicas, &edgev1.DataPlaneReplica{ReplicaId: p.name, PeerAddress: p.addr})
				tm.Entries = append(tm.Entries, &edgev1.TunnelMapEntry{ReplicaId: p.name, RayId: rayID, RayGroupId: groupID,
					TunnelCount: 1, OpenStreams: p.load, Status: commonv1.ComponentStatus_COMPONENT_STATUS_READY})
			}
			s.TrustBundle = &edgev1.TrustBundle{ComponentCaCertificates: [][]byte{internal.Cert.Raw}}
			s.TunnelMap = tm
		}
	})
	if local != nil {
		local(h.tunnels)
	}
	return h
}

func reject(code tunnelv1.StreamRejectCode) *tunnelv1.StreamReject {
	return &tunnelv1.StreamReject{Code: code}
}

// TestPeerRelayFailover covers NFR-HA-01 and ADR-0039 decision 5: peers are
// tried least loaded first, and a peer without a local tunnel makes the
// edge move on to the next one.
func TestPeerRelayFailover(t *testing.T) {
	internal := mtlstest.NewCA(t, "internal CA")
	b := startPeer(t, peerIdentity(t, internal, "dp-b", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-b"}), internal)
	c := startPeer(t, peerIdentity(t, internal, "dp-c", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-c"}), internal)
	b.tunnels.mu.Lock()
	delete(b.tunnels.backends, crmID) // dp-b lost its tunnel since the map was sent
	b.tunnels.mu.Unlock()
	h := multiRelayHarness(t, internal, nil, mapPeer{"dp-c", c.addr, 7}, mapPeer{"dp-b", b.addr, 2})
	cl := h.client(false)
	login(cl, aliceToken)
	if resp, body := get(t, cl, "https://"+crmHost+"/"); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if b.tunnels.openCount() != 1 || c.tunnels.openCount() != 1 {
		t.Fatalf("dp-b opens %d, dp-c opens %d; want dp-b (least loaded) tried first, then dp-c", b.tunnels.openCount(), c.tunnels.openCount())
	}
}

// TestPeerRelayLoadOrder covers ADR-0039 decision 5: the least loaded peer
// is tried first, so a busier peer is not used when it succeeds.
func TestPeerRelayLoadOrder(t *testing.T) {
	internal := mtlstest.NewCA(t, "internal CA")
	b := startPeer(t, peerIdentity(t, internal, "dp-b", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-b"}), internal)
	c := startPeer(t, peerIdentity(t, internal, "dp-c", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-c"}), internal)
	h := multiRelayHarness(t, internal, nil, mapPeer{"dp-b", b.addr, 9}, mapPeer{"dp-c", c.addr, 1})
	cl := h.client(false)
	login(cl, aliceToken)
	if resp, body := get(t, cl, "https://"+crmHost+"/"); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if b.tunnels.openCount() != 0 || c.tunnels.openCount() != 1 {
		t.Fatalf("dp-b opens %d, dp-c opens %d; want only dp-c (least loaded)", b.tunnels.openCount(), c.tunnels.openCount())
	}
}

// TestPeerRelayRejects covers NFR-HA-01 and ADR-0039 decision 5 as amended:
// a draining or overloaded ray on this replica sends the stream to a
// peer, while every other reject is final; when the peers are draining as
// well, the local reject is returned.
func TestPeerRelayRejects(t *testing.T) {
	cases := []struct {
		name       string
		local      tunnelv1.StreamRejectCode
		peerReject bool
		wantStatus int
		wantPeer   int
	}{
		{"local draining", tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_DRAINING, false, http.StatusOK, 1},
		{"local overloaded", tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_OVERLOADED, false, http.StatusOK, 1},
		{"reject is final", tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_TARGET_UNREACHABLE, false, http.StatusBadGateway, 0},
		{"peer draining too", tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_DRAINING, true, http.StatusBadGateway, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			internal := mtlstest.NewCA(t, "internal CA")
			b := startPeer(t, peerIdentity(t, internal, "dp-b", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-b"}), internal)
			if tc.peerReject {
				b.tunnels.reject = reject(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_DRAINING)
			}
			h := multiRelayHarness(t, internal, func(f *fakeTunnels) { f.reject = reject(tc.local) }, mapPeer{"dp-b", b.addr, 0})
			cl := h.client(false)
			login(cl, aliceToken)
			if resp, body := get(t, cl, "https://"+crmHost+"/"); resp.StatusCode != tc.wantStatus {
				t.Fatalf("status %d, want %d: %s", resp.StatusCode, tc.wantStatus, body)
			}
			if n := b.tunnels.openCount(); n != tc.wantPeer {
				t.Fatalf("peer opens %d, want %d", n, tc.wantPeer)
			}
		})
	}
}

// TestPeerListenerConnectionCap covers NFR-HA-01 and ADR-0039 (#110
// follow-up): beyond MaxConns the peer listener closes new connections at
// once instead of letting them wait for a handshake slot, and the refusal
// is logged at Warn.
func TestPeerListenerConnectionCap(t *testing.T) {
	internal := mtlstest.NewCA(t, "internal CA")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	eb := edge.New(edge.Options{Logger: log, Conn: fakes.StartEdgeAPI(t).Conn(), Tunnels: newFakeTunnels(t)})
	warns := &syncBuffer{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		pl := &edge.PeerListener{Edge: eb, Identity: peerIdentity(t, internal, "dp-b", mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-b"}), Local: newFakeTunnels(t),
			Logger: slog.New(slog.NewTextHandler(warns, &slog.HandlerOptions{Level: slog.LevelWarn})), MaxConns: 1}
		_ = pl.Serve(ctx, ln)
	}()
	t.Cleanup(func() { cancel(); <-done })

	// The first connection sends nothing and holds the only slot until its
	// handshake deadline.
	first, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()
	time.Sleep(100 * time.Millisecond)
	second, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	_ = second.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := second.Read(make([]byte, 1)); err == nil {
		t.Fatal("second connection got data instead of being closed")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("second connection waited %v instead of being closed at once", d)
	}
	if !strings.Contains(warns.String(), "connection limit reached") {
		t.Fatalf("refusal not logged at Warn: %q", warns.String())
	}
}

// syncBuffer is a bytes.Buffer safe for a logger and a test reading it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
