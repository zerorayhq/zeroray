package tunnelserver

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/contracttest"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
	"github.com/zerorayhq/zeroray/internal/ray/agent/agenttest"
)

const wait = 5 * time.Second

func newID(t testing.TB) string {
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return u.String()
}

type fixture struct {
	s      *Server
	pki    *agenttest.PKI
	group  string
	conns  []string
	ctx    context.Context
	config *commonv1.SignedMessage
	// rotations are published as TrustBundle.ray_root_rotations.
	rotations []*commonv1.SignedMessage
}

// newFixture starts a server with one group of the given rays, all
// active, and a completed revocation replay.
func newFixture(t *testing.T, rayIDs ...string) *fixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	f := &fixture{
		s:   New(Options{ReplicaID: "dataplane-test", KeepaliveInterval: time.Second, KeepaliveTimeout: 3 * time.Second}),
		pki: agenttest.NewPKI(t), group: newID(t), conns: rayIDs, ctx: ctx,
	}
	f.config = f.pki.Sign(t, f.pki.Config(7, f.group))
	f.apply(nil)
	f.s.ApplyRevocations(nil, true)
	return f
}

// apply publishes a snapshot; states overrides ray states.
func (f *fixture) apply(states map[string]edgev1.RayState) {
	g := &edgev1.RayGroup{RayGroupId: f.group, Name: "group", RayConfig: f.config}
	for _, id := range f.conns {
		st := edgev1.RayState_RAY_STATE_ACTIVE
		if s, ok := states[id]; ok {
			st = s
		}
		g.Rays = append(g.Rays, &edgev1.Ray{RayId: id, Name: id, State: st})
	}
	f.s.ApplyConfig(&edgev1.ConfigSnapshot{RayGroups: []*edgev1.RayGroup{g}, TrustBundle: &edgev1.TrustBundle{RayRootRotations: f.rotations}})
}

// dial returns a dial function that authenticates as rayID (the edge
// has already verified the certificate in production).
func (f *fixture) dial(rayID string) func(context.Context) (net.Conn, error) {
	return func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() { _ = f.s.serve(f.ctx, server, rayID, "") }()
		return client, nil
	}
}

func hello(id string) *tunnelv1.Hello {
	return &tunnelv1.Hello{SupportedVersions: []uint32{1}, RayId: id, RayVersion: "1.0.0", Capabilities: []string{"stream.tcp"}}
}

func (f *fixture) connect(t *testing.T, id string) *fakes.TunnelRay {
	t.Helper()
	c := fakes.StartTunnelRay(t, f.dial(id), hello(id))
	f.waitTunnels(t, id, 1)
	return c
}

func (f *fixture) waitTunnels(t *testing.T, id string, n int) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for {
		got := 0
		for _, ts := range f.s.tunnelsSnapshot() {
			if ts.rayID == id && ts.usable() {
				got++
			}
		}
		if got == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ray %s has %d usable tunnels, want %d", id, got, n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func tcpOpen() *tunnelv1.StreamOpen {
	return &tunnelv1.StreamOpen{StreamType: tunnelv1.StreamType_STREAM_TYPE_TCP, ApplicationId: "0190a5c4-1234-7abc-8def-0123456789ab", AccessGrant: "v4.public.opaque-to-the-data-plane", RequestId: "req-1"}
}

// TestTunnelDataPlaneContract runs the IF-3 data plane conformance suite
// against the real tunnel server.
func TestTunnelDataPlaneContract_FR_CON_01(t *testing.T) {
	id := fakes.ExampleHello().GetRayId()
	f := newFixture(t, id)
	contracttest.RunTunnelDataPlane(t, contracttest.TunnelDataPlaneTarget{Dial: f.dial(id)})
}

// TestHandshakeOrder covers ADR-0010 decision 5 and section 4.5 step 5:
// after HelloAck the ray gets its signed configuration and then the
// full revocation list before any data stream.
func TestHandshakeOrder_FR_CON_04(t *testing.T) {
	id := newID(t)
	f := newFixture(t, id)
	jti := newID(t)
	f.s.ApplyRevocations([]*edgev1.Revocation{{Sequence: 1, Target: &edgev1.Revocation_GrantJti{GrantJti: jti}, KeepUntil: timestamppb.New(time.Now().Add(time.Minute))}}, true)
	c := f.connect(t, id)
	c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetRevoke() != nil })
	got := c.Received()
	if got[0].GetConfigUpdate() == nil || got[1].GetRevoke() == nil {
		t.Fatalf("first messages %v, want ConfigUpdate then Revoke", got[:2])
	}
	if r := got[1].GetRevoke(); len(r.GetGrants()) != 1 || r.GetGrants()[0].GetJti() != jti {
		t.Fatalf("initial Revoke %v", r)
	}
}

// TestInitialRevokeWaitsForReplay checks that no tunnel completes its
// initial Revoke, and so takes no streams, before the WatchRevocations
// replay completed (ADR-0010).
func TestInitialRevokeWaitsForReplay_FR_CON_04(t *testing.T) {
	id := newID(t)
	s := New(Options{ReplicaID: "r"})
	g := &edgev1.RayGroup{RayGroupId: newID(t), Rays: []*edgev1.Ray{{RayId: id, State: edgev1.RayState_RAY_STATE_ACTIVE}}}
	s.ApplyConfig(&edgev1.ConfigSnapshot{RayGroups: []*edgev1.RayGroup{g}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := fakes.StartTunnelRay(t, func(context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { _ = s.serve(ctx, b, id, "") }()
		return a, nil
	}, hello(id))
	time.Sleep(200 * time.Millisecond)
	for _, m := range c.Received() {
		if m.GetRevoke() != nil {
			t.Fatal("Revoke sent before the replay completed")
		}
	}
	if _, _, err := s.OpenStream(ctx, g.GetRayGroupId(), tcpOpen()); !errors.Is(err, ErrNoTunnel) {
		t.Fatalf("OpenStream before the initial Revoke: %v, want ErrNoTunnel", err)
	}
	s.ApplyRevocations(nil, true)
	c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetRevoke() != nil })
}

// TestIdentityAndVersion covers the Hello checks of IF-3: identity mismatch
// and version negotiation, including a ray one version behind
// (section 6.3, WS5 acceptance).
func TestIdentityAndVersion_NFR_OPS_01(t *testing.T) {
	id := newID(t)
	f := newFixture(t, id)
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	_, err := fakes.ConnectTunnel(ctx, t, f.dial(id), hello(newID(t)))
	var ce *fakes.CloseError
	if !errors.As(err, &ce) || ce.Close.GetCode() != tunnelv1.CloseCode_CLOSE_CODE_IDENTITY_MISMATCH {
		t.Fatalf("foreign ray_id: %v", err)
	}

	t.Run("ray one version behind", func(t *testing.T) {
		saved := SupportedVersions
		SupportedVersions = []uint32{2, 1} // current 2, previous 1
		defer func() { SupportedVersions = saved }()
		c := fakes.StartTunnelRay(t, f.dial(id), hello(id))
		if c.HelloAck.GetSelectedVersion() != 1 {
			t.Fatalf("selected %d, want 1", c.HelloAck.GetSelectedVersion())
		}
		h := hello(id)
		h.SupportedVersions = []uint32{1, 2}
		c2 := fakes.StartTunnelRay(t, f.dial(id), h)
		if c2.HelloAck.GetSelectedVersion() != 2 {
			t.Fatalf("selected %d, want 2", c2.HelloAck.GetSelectedVersion())
		}
	})
}

// TestLeastLoadAndFailover_FR_CON_03 opens streams over a group of three
// rays: load spreads within 20 percent of even, and after one
// ray dies new streams go to the other two at once (FR-CON-03).
func TestLeastLoadAndFailover_FR_CON_03(t *testing.T) {
	ids := []string{newID(t), newID(t), newID(t)}
	f := newFixture(t, ids...)
	conns := map[string]*fakes.TunnelRay{}
	for _, id := range ids {
		conns[id] = f.connect(t, id)
	}
	count := map[string]int{}
	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	const n = 300
	for range n {
		c, res, err := f.s.OpenStream(t.Context(), f.group, tcpOpen())
		if err != nil || c == nil {
			t.Fatalf("OpenStream: %v %v", res, err)
		}
		count[res.GetAccept().GetRayId()]++
		held = append(held, c)
	}
	for _, id := range ids {
		if d := count[id] - n/3; d > n/3/5 || d < -n/3/5 {
			t.Errorf("ray %s got %d of %d streams, more than 20%% off even", id, count[id], n)
		}
	}

	victim := ids[0]
	conns[victim].Close(tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, "killed")
	start := time.Now()
	for i := range 30 {
		c, res, err := f.s.OpenStream(t.Context(), f.group, tcpOpen())
		if err != nil || c == nil {
			t.Fatalf("stream %d after failover: %v %v", i, res, err)
		}
		if res.GetAccept().GetRayId() == victim {
			t.Fatal("stream sent to the dead ray")
		}
		_ = c.Close()
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("failover took %s", d)
	}
}

// TestRejectAndRetry checks that DRAINING and OVERLOADED rejects move the
// stream to another ray, while a grant reject is returned as is.
func TestRejectAndRetry_FR_CON_03(t *testing.T) {
	a, b := newID(t), newID(t)
	f := newFixture(t, a, b)
	ca := f.connect(t, a)
	cb := f.connect(t, b)
	reject := func(code tunnelv1.StreamRejectCode) func(*tunnelv1.StreamOpen) (*tunnelv1.StreamOpenResult, func(net.Conn)) {
		return func(*tunnelv1.StreamOpen) (*tunnelv1.StreamOpenResult, func(net.Conn)) {
			return &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Reject{Reject: &tunnelv1.StreamReject{Code: code}}}, nil
		}
	}
	ca.OnStreamOpen(reject(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_DRAINING))
	cb.OnStreamOpen(reject(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_OVERLOADED))
	_, res, err := f.s.OpenStream(t.Context(), f.group, tcpOpen())
	if err != nil || res.GetReject() == nil {
		t.Fatalf("both busy: %v %v", res, err)
	}
	if len(ca.StreamOpens())+len(cb.StreamOpens()) != 2 {
		t.Fatal("stream not retried on the second ray")
	}
	cb.OnStreamOpen(reject(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_EXPIRED))
	ca.OnStreamOpen(reject(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_EXPIRED))
	_, res, _ = f.s.OpenStream(t.Context(), f.group, tcpOpen())
	if res.GetReject().GetCode() != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_EXPIRED || len(ca.StreamOpens())+len(cb.StreamOpens()) != 3 {
		t.Fatalf("grant reject: %v, %d opens", res, len(ca.StreamOpens())+len(cb.StreamOpens()))
	}
	if _, _, err := f.s.OpenStream(t.Context(), newID(t), tcpOpen()); !errors.Is(err, ErrNoTunnel) {
		t.Fatalf("unknown group: %v", err)
	}
}

// TestRayRevocation_FR_CON_05 checks that a ray revocation from
// WatchRevocations closes the ray's tunnel within 10 seconds, that a
// reconnect is refused, and that a REVOKED state in the configuration has
// the same effect.
func TestRayRevocation_FR_CON_05(t *testing.T) {
	a, b := newID(t), newID(t)
	f := newFixture(t, a, b)
	ca := f.connect(t, a)
	start := time.Now()
	f.s.ApplyRevocations([]*edgev1.Revocation{{Sequence: 2, Target: &edgev1.Revocation_RayId{RayId: a}}}, false)
	ca.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetRevoke().GetRayRevoked() })
	select {
	case <-ca.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("tunnel open 10 s after revocation")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("revocation took %s", d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	_, err := fakes.ConnectTunnel(ctx, t, f.dial(a), hello(a))
	var ce *fakes.CloseError
	if !errors.As(err, &ce) || ce.Close.GetCode() != tunnelv1.CloseCode_CLOSE_CODE_REVOKED {
		t.Fatalf("reconnect of a revoked ray: %v", err)
	}

	cb := f.connect(t, b)
	f.apply(map[string]edgev1.RayState{b: edgev1.RayState_RAY_STATE_REVOKED})
	select {
	case <-cb.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("tunnel of a ray revoked in the configuration still open")
	}
}

// TestRevocationForwarding covers ADR-0010: session, user and application
// revocations reach every ray as scopes; grants as jtis.
func TestRevocationForwarding_FR_CON_04(t *testing.T) {
	id := newID(t)
	f := newFixture(t, id)
	c := f.connect(t, id)
	c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetRevoke() != nil })
	now := time.Now()
	sid := newID(t)
	f.s.ApplyRevocations([]*edgev1.Revocation{
		{Sequence: 3, Target: &edgev1.Revocation_SessionTokenSha256{SessionTokenSha256: make([]byte, 32)}, SessionId: sid, RevokedAt: timestamppb.New(now), KeepUntil: timestamppb.New(now.Add(330 * time.Second))},
		{Sequence: 4, Target: &edgev1.Revocation_GrantJti{GrantJti: newID(t)}, KeepUntil: timestamppb.New(now.Add(time.Minute))},
	}, false)
	m := c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return len(m.GetRevoke().GetScopes()) > 0 })
	if m.GetRevoke().GetScopes()[0].GetSessionId() != sid || len(m.GetRevoke().GetGrants()) != 1 {
		t.Fatalf("forwarded %v", m.GetRevoke())
	}
}

// TestRegistryReport checks the ReportTunnels stream: a full report with the
// ray's health after it connects (sections 5.4, 5.5).
func TestRegistryReport_FR_CON_03(t *testing.T) {
	edge := fakes.StartEdgeAPI(t)
	reports := make(chan *edgev1.ReportTunnelsRequest, 100)
	edge.Handle(edgev1.TunnelRegistryService_ReportTunnels_FullMethodName, fakes.ClientStream(func(ctx context.Context, recv func() (*edgev1.ReportTunnelsRequest, error)) (*edgev1.ReportTunnelsResponse, error) {
		for {
			r, err := recv()
			if err != nil {
				return &edgev1.ReportTunnelsResponse{}, nil
			}
			reports <- r
		}
	}))
	id := newID(t)
	f := newFixture(t, id)
	f.s.o.EdgeAPI = edge.Conn()
	f.s.o.ReportInterval = 100 * time.Millisecond
	go func() { _ = f.s.Run(f.ctx) }()
	c := f.connect(t, id)
	if err := c.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Health{Health: &tunnelv1.Health{
		Status: commonv1.ComponentStatus_COMPONENT_STATUS_READY, RayVersion: "1.0.0", OpenStreams: 3, ConfigRevision: 7, SentAt: timestamppb.Now(),
	}}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(wait)
	for {
		select {
		case r := <-reports:
			if len(r.GetTunnels()) == 1 && r.GetTunnels()[0].GetOpenStreams() == 3 {
				st := r.GetTunnels()[0]
				if !r.GetFull() || st.GetRayId() != id || st.GetRayGroupId() != f.group || st.GetState() != edgev1.TunnelState_TUNNEL_STATE_CONNECTED {
					t.Fatalf("report %v", r)
				}
				return
			}
		case <-deadline:
			t.Fatal("no report with the ray's health")
		}
	}
}

// TestReplicaState checks that the replica reports its own ID and software
// version as a ComponentState event for the component registry, so the
// dashboard shows the data plane version (FR-ADM-04, #171).
func TestReplicaState_FR_ADM_04(t *testing.T) {
	edge := fakes.StartEdgeAPI(t)
	edge.Handle(edgev1.TunnelRegistryService_ReportTunnels_FullMethodName, fakes.ClientStream(func(ctx context.Context, recv func() (*edgev1.ReportTunnelsRequest, error)) (*edgev1.ReportTunnelsResponse, error) {
		for {
			if _, err := recv(); err != nil {
				return &edgev1.ReportTunnelsResponse{}, nil
			}
		}
	}))
	got := make(chan *edgev1.TelemetryEvent, 10)
	edge.Handle(edgev1.TelemetryService_ReportEvents_FullMethodName, fakes.ClientStream(func(ctx context.Context, recv func() (*edgev1.ReportEventsRequest, error)) (*edgev1.ReportEventsResponse, error) {
		var n uint64
		for {
			r, err := recv()
			if err != nil {
				return &edgev1.ReportEventsResponse{BatchesPersisted: n}, nil
			}
			n++
			for _, e := range r.GetEvents() {
				got <- e
			}
		}
	}))
	f := newFixture(t, newID(t))
	f.s.o.EdgeAPI = edge.Conn()
	f.s.o.Version = "1.2.3-test"
	go func() { _ = f.s.Run(f.ctx) }()
	select {
	case e := <-got:
		st := e.GetComponentState()
		if e.GetRelayedFromRayId() != "" || st.GetKind() != edgev1.ComponentKind_COMPONENT_KIND_DATA_PLANE ||
			st.GetComponentId() != "dataplane-test" || st.GetVersion() != "1.2.3-test" || st.GetObservedAt() == nil ||
			st.GetStatus() != commonv1.ComponentStatus_COMPONENT_STATUS_UNSPECIFIED {
			t.Fatalf("state event %v", e)
		}
	case <-time.After(wait):
		t.Fatal("no state event")
	}
}

// TestEventRelay checks that ray audit events reach
// TelemetryService.ReportEvents marked with the ray ID.
func TestEventRelay_FR_AUD_01(t *testing.T) {
	edge := fakes.StartEdgeAPI(t)
	got := make(chan *edgev1.TelemetryEvent, 10)
	edge.Handle(edgev1.TelemetryService_ReportEvents_FullMethodName, fakes.ClientStream(func(ctx context.Context, recv func() (*edgev1.ReportEventsRequest, error)) (*edgev1.ReportEventsResponse, error) {
		var n uint64
		for {
			r, err := recv()
			if err != nil {
				return &edgev1.ReportEventsResponse{BatchesPersisted: n}, nil
			}
			n++
			for _, e := range r.GetEvents() {
				if e.GetComponentState() != nil {
					continue // the replica's own state, not a relayed event
				}
				got <- e
			}
		}
	}))
	id := newID(t)
	f := newFixture(t, id)
	f.s.o.EdgeAPI = edge.Conn()
	go func() { _ = f.s.Run(f.ctx) }()
	c := f.connect(t, id)
	time.Sleep(50 * time.Millisecond)
	if err := f.s.Run(f.ctx); !errors.Is(err, ErrRunning) {
		t.Fatalf("second Run: %v, want ErrRunning", err)
	}
	eid := newID(t)
	if err := c.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Events{Events: &tunnelv1.Events{Audit: []*commonv1.AuditRecord{{EventId: eid, EventJson: []byte(`{}`)}}}}}); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-got:
		if e.GetRelayedFromRayId() != id || e.GetAudit().GetEventId() != eid {
			t.Fatalf("relayed %v", e)
		}
	case <-time.After(wait):
		t.Fatal("event not relayed")
	}
}

// TestManyStreams covers the WS5 load criterion in a short form: 1,000
// concurrent streams over one tunnel without stall or leak. The full
// 10-minute run is TestPerformance in cmd/ray (ZERORAY_PERF=1).
//
// It checks correctness under load, not timing: the fixture's short
// keepalive, write and stream-open timeouts (3 s) close the session when a
// busy CI runner (seen at 98 s for this test under -race) delays the in-memory ray, so they are relaxed here.
func TestManyStreams_NFR_PERF_01(t *testing.T) {
	id := newID(t)
	f := newFixture(t, id)
	f.s.o.KeepaliveTimeout = 5 * time.Minute
	f.s.o.StreamOpenTimeout = 5 * time.Minute
	f.connect(t, id)
	const n = 1000
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, res, err := f.s.OpenStream(t.Context(), f.group, tcpOpen())
			if err != nil || c == nil {
				errs <- errors.Join(err, errors.New(res.String()))
				return
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(5 * time.Minute))
			msg := make([]byte, 4096)
			if _, err := c.Write(msg); err != nil {
				errs <- err
				return
			}
			if _, err := io.ReadFull(c, msg); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	deadline := time.Now().Add(wait)
	for {
		var open int64
		for _, tu := range f.s.tunnelsSnapshot() {
			open += tu.localOpen.Load()
		}
		if open == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d streams still counted after closing all", open)
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = tunnelframe.ALPN
}

// stallConn stops reading once stalled is set, like a ray host that
// vanished without closing TCP.
type stallConn struct {
	net.Conn
	stalled *atomic.Bool
}

func (c stallConn) Read(b []byte) (int, error) {
	for c.stalled.Load() {
		time.Sleep(10 * time.Millisecond)
	}
	return c.Conn.Read(b)
}

// TestStalledTunnelDoesNotDelayRevocation_FR_CON_05: one ray host stops
// reading. Revocations must still reach the other rays at once, the
// stalled tunnel must be closed after the control write timeout, and a
// ray revocation must take it out of selection immediately.
func TestStalledTunnelDoesNotDelayRevocation_FR_CON_05(t *testing.T) {
	a, b := newID(t), newID(t)
	f := newFixture(t, a, b)
	f.s.o.ControlWriteTimeout = time.Second
	var stalled atomic.Bool
	dialA := func(ctx context.Context) (net.Conn, error) {
		c, err := f.dial(a)(ctx)
		return stallConn{Conn: c, stalled: &stalled}, err
	}
	ca := fakes.StartTunnelRay(t, dialA, hello(a))
	f.waitTunnels(t, a, 1)
	cb := f.connect(t, b)
	ca.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetRevoke() != nil })
	cb.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetRevoke() != nil })
	stalled.Store(true)
	defer stalled.Store(false)

	// Fill A's pipe so that its next control write blocks.
	now := time.Now()
	big := make([]*edgev1.Revocation, 0, 2000)
	for i := range 2000 {
		big = append(big, &edgev1.Revocation{Sequence: uint64(10 + i), Target: &edgev1.Revocation_GrantJti{GrantJti: newID(t)}, KeepUntil: timestamppb.New(now.Add(time.Minute))}) //nolint:gosec // small test index
	}
	start := time.Now()
	done := make(chan struct{})
	go func() {
		f.s.ApplyRevocations(big, false)
		f.s.ApplyRevocations([]*edgev1.Revocation{{Sequence: 5000, Target: &edgev1.Revocation_RayId{RayId: a}}}, false)
		close(done)
	}()
	cb.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return len(m.GetRevoke().GetGrants()) == len(big) })
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("healthy ray got the revocation after %s", d)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ApplyRevocations blocked on the stalled tunnel")
	}
	for _, tn := range f.s.tunnelsSnapshot() {
		if tn.rayID == a && tn.usable() {
			t.Fatal("revoked ray still selectable")
		}
	}
	deadline := time.Now().Add(wait)
	for {
		open := false
		for _, tn := range f.s.tunnelsSnapshot() {
			open = open || tn.rayID == a
		}
		if !open {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stalled tunnel not closed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestEventRelayRetry_FR_AUD_01: an event whose stream failed before the
// acknowledgement is sent again on the next stream, not lost.
func TestEventRelayRetry_FR_AUD_01(t *testing.T) {
	edge := fakes.StartEdgeAPI(t)
	var streams atomic.Int32
	got := make(chan string, 10)
	edge.Handle(edgev1.TelemetryService_ReportEvents_FullMethodName, fakes.ClientStream(func(ctx context.Context, recv func() (*edgev1.ReportEventsRequest, error)) (*edgev1.ReportEventsResponse, error) {
		first := streams.Add(1) == 1
		var n uint64
		for {
			r, err := recv()
			if err != nil {
				return &edgev1.ReportEventsResponse{BatchesPersisted: n}, nil
			}
			if first {
				return nil, errors.New("edge link lost before the acknowledgement")
			}
			n++
			for _, e := range r.GetEvents() {
				if e.GetComponentState() != nil {
					continue // the replica's own state, not a relayed event
				}
				got <- e.GetAudit().GetEventId()
			}
		}
	}))
	id := newID(t)
	f := newFixture(t, id)
	f.s.o.EdgeAPI = edge.Conn()
	go func() { _ = f.s.Run(f.ctx) }()
	c := f.connect(t, id)
	eid := newID(t)
	if err := c.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Events{Events: &tunnelv1.Events{Audit: []*commonv1.AuditRecord{{EventId: eid, EventJson: []byte(`{}`)}}}}}); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-got:
		if e != eid {
			t.Fatalf("relayed %s, want %s", e, eid)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("event lost after the failed stream")
	}
	if streams.Load() < 2 {
		t.Fatal("event delivered without a retry")
	}
}

// TestConfigClosesTunnels_FR_CON_05: a certificate serial revoked after the
// tunnel connected closes it, and a ray dropped from the configuration
// is closed with SHUTDOWN, not REVOKED, so it is not stopped for good
// (ADR-0015 decision 4).
func TestConfigClosesTunnels_FR_CON_05(t *testing.T) {
	a, b := newID(t), newID(t)
	f := newFixture(t, a, b)
	ca := fakes.StartTunnelRay(t, func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() { _ = f.s.serve(f.ctx, server, a, "1f") }()
		return client, nil
	}, hello(a))
	f.waitTunnels(t, a, 1)
	cb := f.connect(t, b)

	g := &edgev1.RayGroup{RayGroupId: f.group, Name: "group", RayConfig: f.config, Rays: []*edgev1.Ray{
		{RayId: a, Name: a, State: edgev1.RayState_RAY_STATE_ACTIVE},
		{RayId: b, Name: b, State: edgev1.RayState_RAY_STATE_ACTIVE},
	}}
	f.s.ApplyConfig(&edgev1.ConfigSnapshot{RayGroups: []*edgev1.RayGroup{g}, TrustBundle: &edgev1.TrustBundle{RevokedCertificateSerials: []string{"001F"}}}) // byte-wise hex with a leading zero byte
	select {
	case <-ca.Done():
	case <-time.After(wait):
		t.Fatal("tunnel with a revoked certificate still open")
	}
	select {
	case <-cb.Done():
		t.Fatal("tunnel with a valid certificate closed")
	default:
	}

	f.conns = []string{a}
	f.apply(nil)
	m := cb.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetClose() != nil })
	if got := m.GetClose().GetCode(); got != tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN {
		t.Fatalf("ray dropped from the configuration closed with %s, want SHUTDOWN", got)
	}
}

// TestNormSerial_FR_CON_05 compares revoked serials independent of hex form.
func TestNormSerial_FR_CON_05(t *testing.T) {
	for in, want := range map[string]string{"001F": "1f", "1f": "1f", "0A1B": "a1b", "00": "0"} {
		if got := normSerial(in); got != want {
			t.Errorf("normSerial(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestSlowConfigUpdateKeepsTunnel_FR_CON_04: a configuration update that
// cannot leave a busy tunnel in time does not close it (the ray keeps
// enforcing its current signed configuration); new streams prefer
// rays that are up to date, and the update arrives once the link
// drains (ADR-0015 decision 3).
func TestSlowConfigUpdateKeepsTunnel_FR_CON_04(t *testing.T) {
	a, b := newID(t), newID(t)
	f := newFixture(t, a, b)
	f.s.o.ControlWriteTimeout = 300 * time.Millisecond
	var stalled atomic.Bool
	ca := fakes.StartTunnelRay(t, func(ctx context.Context) (net.Conn, error) {
		c, err := f.dial(a)(ctx)
		return stallConn{Conn: c, stalled: &stalled}, err
	}, hello(a))
	f.waitTunnels(t, a, 1)
	cb := f.connect(t, b)
	ca.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetRevoke() != nil })

	stalled.Store(true)
	f.config = f.pki.Sign(t, f.pki.Config(8, f.group))
	start := time.Now()
	f.apply(nil)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("ApplyConfig blocked %s on the busy tunnel", d)
	}
	var ta *tunnel
	for _, tn := range f.s.tunnelsSnapshot() {
		if tn.rayID == a {
			ta = tn
		}
	}
	if ta == nil || ta.configPending.Load() == 0 {
		t.Fatal("busy tunnel closed or update not pending")
	}
	for range 20 {
		if p := f.s.pick(f.group, nil); p == nil || p.rayID != b {
			t.Fatal("stream not steered to the up-to-date ray")
		}
	}
	time.Sleep(500 * time.Millisecond) // past ControlWriteTimeout
	stalled.Store(false)
	ca.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return proto.Equal(m.GetConfigUpdate().GetConfig(), f.config) })
	deadline := time.Now().Add(wait)
	for ta.configPending.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("update still pending after the link drained")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-ca.Done():
		t.Fatal("tunnel closed by a slow configuration update")
	default:
	}
	cb.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return proto.Equal(m.GetConfigUpdate().GetConfig(), f.config) })
}

// bufferedConn makes writes return at once and delivers them in the
// background, like a socket buffer: yamux then fills its send window
// without blocking, which net.Pipe alone does not show.
type bufferedConn struct {
	net.Conn
	mu  sync.Mutex
	q   [][]byte
	sig chan struct{}
}

func newBufferedConn(c net.Conn) *bufferedConn {
	k := &bufferedConn{Conn: c, sig: make(chan struct{}, 1)}
	go func() {
		for range k.sig {
			for {
				k.mu.Lock()
				if len(k.q) == 0 {
					k.mu.Unlock()
					break
				}
				b := k.q[0]
				k.q = k.q[1:]
				k.mu.Unlock()
				if _, err := k.Conn.Write(b); err != nil {
					return
				}
			}
		}
	}()
	return k
}

func (k *bufferedConn) Write(b []byte) (int, error) {
	k.mu.Lock()
	k.q = append(k.q, append([]byte(nil), b...))
	k.mu.Unlock()
	select {
	case k.sig <- struct{}{}:
	default:
	}
	return len(b), nil
}

// TestLargeConfigOnBusyTunnel_FR_CON_04: a configuration larger than the
// yamux send window, sent while the ray is not reading, does not
// close the tunnel; a revocation sent meanwhile still closes it within
// ControlWriteTimeout (FR-CON-05).
func TestLargeConfigOnBusyTunnel_FR_CON_04(t *testing.T) {
	a, b := newID(t), newID(t)
	f := newFixture(t, a, b)
	f.s.o.ControlWriteTimeout = 300 * time.Millisecond
	var stalled atomic.Bool
	ca := fakes.StartTunnelRay(t, func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() { _ = f.s.serve(f.ctx, newBufferedConn(server), a, "") }()
		return stallConn{Conn: client, stalled: &stalled}, nil
	}, hello(a))
	f.waitTunnels(t, a, 1)
	f.connect(t, b)
	ca.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetRevoke() != nil })

	apps := make([]*tunnelv1.RayApplication, 0, 3000)
	for range 3000 {
		apps = append(apps, &tunnelv1.RayApplication{ApplicationId: newID(t), TargetHost: strings.Repeat("h", 200), TargetPort: 443})
	}
	stalled.Store(true)
	f.config = f.pki.Sign(t, f.pki.Config(8, f.group, apps...))
	f.apply(nil)
	time.Sleep(time.Second) // well past ControlWriteTimeout, under the 3 s keepalive timeout
	stalled.Store(false)
	ca.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return proto.Equal(m.GetConfigUpdate().GetConfig(), f.config) })
	select {
	case <-ca.Done():
		t.Fatal("tunnel closed by a large configuration update")
	default:
	}

	t.Run("revocation while a configuration is pending", func(t *testing.T) {
		var ta *tunnel
		for _, tn := range f.s.tunnelsSnapshot() {
			if tn.rayID == a {
				ta = tn
			}
		}
		if ta == nil {
			t.Fatal("tunnel missing")
		}
		stalled.Store(true)
		defer stalled.Store(false)
		f.config = f.pki.Sign(t, f.pki.Config(9, f.group, apps...))
		f.apply(nil)
		// The configuration frame must be queued and blocked on the stalled
		// ray before the revocation arrives. Otherwise, on a slow
		// runner, the small revocation can overtake it and is written
		// normally, which is correct behaviour but not what this checks.
		deadline := time.Now().Add(wait)
		for ta.configPending.Load() == 0 {
			if time.Now().After(deadline) {
				t.Fatal("configuration update never queued")
			}
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(200 * time.Millisecond) // let the frame fill the send window
		start := time.Now()
		f.s.ApplyRevocations([]*edgev1.Revocation{{Sequence: 100, Target: &edgev1.Revocation_GrantJti{GrantJti: newID(t)}, KeepUntil: timestamppb.New(start.Add(time.Minute))}}, false)
		// The stalled fake cannot notice the close; check the server end.
		select {
		case <-ta.done:
		case <-time.After(wait):
			t.Fatal("tunnel that cannot take a revocation still open")
		}
		// ControlWriteTimeout is 300 ms; the margin absorbs late timers on a
		// busy runner and stays well below the 3 s configuration deadline.
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("revocation fail-safe took %s", d)
		}
	})
}

// TestSupersededConfigDropped_FR_CON_04: revisions queued behind a frame
// that is still being written are collapsed; the ray gets the newest
// one and never the overtaken one.
func TestSupersededConfigDropped_FR_CON_04(t *testing.T) {
	a := newID(t)
	f := newFixture(t, a)
	f.s.o.ControlWriteTimeout = 200 * time.Millisecond
	var stalled atomic.Bool
	ca := fakes.StartTunnelRay(t, func(ctx context.Context) (net.Conn, error) {
		c, err := f.dial(a)(ctx)
		return stallConn{Conn: c, stalled: &stalled}, err
	}, hello(a))
	f.waitTunnels(t, a, 1)
	ca.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetRevoke() != nil })

	stalled.Store(true)
	revs := map[uint64]*commonv1.SignedMessage{}
	for _, r := range []uint64{8, 9, 10} {
		revs[r] = f.pki.Sign(t, f.pki.Config(r, f.group))
		f.config = revs[r]
		f.apply(nil) // returns after ControlWriteTimeout; 9 and 10 queue behind 8
	}
	stalled.Store(false)
	ca.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return proto.Equal(m.GetConfigUpdate().GetConfig(), revs[10]) })
	time.Sleep(100 * time.Millisecond)
	for _, m := range ca.Received() {
		if proto.Equal(m.GetConfigUpdate().GetConfig(), revs[9]) {
			t.Fatal("overtaken revision 9 was still written")
		}
	}
}

// frozenConn simulates a ray host that vanished without closing its
// connection (power loss, network black hole): once frozen, reads and
// writes block until the test ends.
type frozenConn struct {
	net.Conn
	frozen  atomic.Bool
	release chan struct{}
}

func (c *frozenConn) block() error {
	<-c.release
	return net.ErrClosed
}

func (c *frozenConn) Read(p []byte) (int, error) {
	if c.frozen.Load() {
		return 0, c.block()
	}
	n, err := c.Conn.Read(p)
	if c.frozen.Load() {
		return 0, c.block()
	}
	return n, err
}

func (c *frozenConn) Write(p []byte) (int, error) {
	if c.frozen.Load() {
		return 0, c.block()
	}
	return c.Conn.Write(p)
}

// TestFailoverWithoutClose_FR_CON_03 kills one ray of a group of three
// without any close on the wire. New streams must reach the other two within
// 5 seconds of the failure, including the stream that happens to pick the
// dead ray first (FR-CON-03).
func TestFailoverWithoutClose_FR_CON_03(t *testing.T) {
	ids := []string{newID(t), newID(t), newID(t)}
	f := newFixture(t, ids...)
	victim := ids[0]
	release := make(chan struct{})
	var fc *frozenConn
	dialVictim := func(ctx context.Context) (net.Conn, error) {
		c, err := f.dial(victim)(ctx)
		if err != nil {
			return nil, err
		}
		fc = &frozenConn{Conn: c, release: release}
		return fc, nil
	}
	fakes.StartTunnelRay(t, dialVictim, hello(victim))
	// Registered after the ray so that it runs before the
	// ray's own cleanup, which would otherwise block on the frozen
	// connection.
	t.Cleanup(func() { close(release) })
	f.waitTunnels(t, victim, 1)
	for _, id := range ids[1:] {
		f.connect(t, id)
	}

	fc.frozen.Store(true)
	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for i := range 30 {
		c, res, err := f.s.OpenStream(ctx, f.group, tcpOpen())
		if err != nil || c == nil {
			t.Fatalf("stream %d after the failure: %v %v (after %s)", i, res, err, time.Since(start))
		}
		if res.GetAccept().GetRayId() == victim {
			t.Fatal("stream accepted by the dead ray")
		}
		_ = c.Close()
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("failover took %s", d)
	}
}

// TestReportConfigRevision checks that the tunnel reports name the
// configuration revision the replica runs and that a new configuration is
// reported at once, so the control plane's ACME challenge publisher sees
// when every replica serves a challenge (ADR-0076, FR-CRT-01).
func TestReportConfigRevision_FR_CRT_01(t *testing.T) {
	edge := fakes.StartEdgeAPI(t)
	reports := make(chan *edgev1.ReportTunnelsRequest, 100)
	edge.Handle(edgev1.TunnelRegistryService_ReportTunnels_FullMethodName, fakes.ClientStream(func(ctx context.Context, recv func() (*edgev1.ReportTunnelsRequest, error)) (*edgev1.ReportTunnelsResponse, error) {
		for {
			r, err := recv()
			if err != nil {
				return &edgev1.ReportTunnelsResponse{}, nil
			}
			reports <- r
		}
	}))
	var rev atomic.Uint64
	rev.Store(41)
	f := newFixture(t, newID(t))
	f.s.o.EdgeAPI = edge.Conn()
	f.s.o.ReportInterval = time.Hour
	f.s.o.ConfigRevision = rev.Load
	go func() { _ = f.s.Run(f.ctx) }()
	want := func(n uint64) {
		t.Helper()
		deadline := time.After(wait)
		for {
			select {
			case r := <-reports:
				if r.GetConfigRevision() == n {
					return
				}
			case <-deadline:
				t.Fatalf("no report with revision %d", n)
			}
		}
	}
	want(41)
	rev.Store(42)
	f.s.ApplyConfig(&edgev1.ConfigSnapshot{})
	want(42)
}

// TestDrainOnStop_NFR_OPS_01 checks the data plane side of a rolling
// update: when the replica stops, each tunnel gets Drain (IF-3, "sent by
// the data plane before it shuts down") so the ray can open a replacement
// elsewhere first, no new stream goes to the draining tunnel, a stream
// that is open keeps working, and the tunnel is closed with SHUTDOWN once
// that stream has ended.
func TestDrainOnStop_NFR_OPS_01(t *testing.T) {
	id := newID(t)
	f := newFixture(t, id)
	ctx, stop := context.WithCancel(f.ctx)
	f.ctx = ctx
	c := f.connect(t, id)
	open, _, err := f.s.OpenStream(t.Context(), f.group, tcpOpen())
	if err != nil || open == nil {
		t.Fatalf("OpenStream: %v", err)
	}
	stop()
	m := c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetDrain() != nil })
	if dl := m.GetDrain().GetDeadline().AsTime(); time.Until(dl) <= 0 || time.Until(dl) > 11*time.Second {
		t.Errorf("Drain deadline %s, want within the 10 s drain timeout", dl)
	}
	if _, _, err := f.s.OpenStream(t.Context(), f.group, tcpOpen()); !errors.Is(err, ErrNoTunnel) {
		t.Errorf("OpenStream on a stopping replica: %v, want ErrNoTunnel at once", err)
	}
	if n := len(c.StreamOpens()); n != 1 {
		t.Errorf("%d streams opened, want 1 (none on the draining tunnel)", n)
	}
	// The open stream still carries data (the fake echoes).
	if _, err := open.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(open, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo on the open stream during the drain: %q %v", buf, err)
	}
	for _, r := range c.Received() {
		if r.GetClose() != nil {
			t.Fatalf("tunnel closed while a stream was open: %v", r.GetClose())
		}
	}
	_ = open.Close()
	cl := c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetClose() != nil })
	if cl.GetClose().GetCode() != tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN {
		t.Errorf("Close %v, want SHUTDOWN", cl.GetClose())
	}
}

// TestDrainTimeout_NFR_OPS_01 checks that a stream that does not end
// does not hold the tunnel past DrainTimeout.
func TestDrainTimeout_NFR_OPS_01(t *testing.T) {
	id := newID(t)
	f := newFixture(t, id)
	f.s.o.DrainTimeout = 300 * time.Millisecond
	ctx, stop := context.WithCancel(f.ctx)
	f.ctx = ctx
	c := f.connect(t, id)
	open, _, err := f.s.OpenStream(t.Context(), f.group, tcpOpen())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = open.Close() }()
	start := time.Now()
	stop()
	cl := c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetClose() != nil })
	if cl.GetClose().GetCode() != tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN {
		t.Errorf("Close %v, want SHUTDOWN", cl.GetClose())
	}
	if d := time.Since(start); d < 250*time.Millisecond || d > 3*time.Second {
		t.Errorf("tunnel closed %s after the stop, want about the 300 ms drain timeout", d)
	}
}

// TestTunnelExpected_NFR_OPS_01 checks when the replica tells the edge
// that a tunnel of a group may appear soon: while a tunnel is in its
// handshake and for a minute after the group's last tunnel here ended, not
// for a group that never had one (an offline application fails at once),
// not for a group the configuration does not have, and not on a stopping
// replica. OpenStream itself never waits.
func TestTunnelExpected_NFR_OPS_01(t *testing.T) {
	id := newID(t)
	f := newFixture(t, id)
	if f.s.TunnelExpected(f.group) {
		t.Error("group that never had a tunnel here: expected")
	}
	start := time.Now()
	if _, _, err := f.s.OpenStream(t.Context(), f.group, tcpOpen()); !errors.Is(err, ErrNoTunnel) || time.Since(start) > time.Second {
		t.Errorf("OpenStream without a tunnel: %v after %s, want ErrNoTunnel at once", err, time.Since(start))
	}
	if f.s.TunnelExpected(newID(t)) {
		t.Error("unknown group: expected")
	}
	ctx, cancel := context.WithCancel(f.ctx)
	f.ctx = ctx
	c := f.connect(t, id)
	if f.s.TunnelExpected(f.group) {
		t.Error("usable tunnel open: TunnelExpected should be false (nothing to wait for)")
	}
	c.Close(tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, "ray moving")
	deadline := time.Now().Add(wait)
	for !f.s.TunnelExpected(f.group) {
		if time.Now().After(deadline) {
			t.Fatal("tunnel of the group ended a moment ago: not expected")
		}
		time.Sleep(5 * time.Millisecond)
	}
	f.s.mu.Lock()
	f.s.lastTunnel[f.group] = time.Now().Add(-2 * tunnelRecentWindow)
	f.s.mu.Unlock()
	if f.s.TunnelExpected(f.group) {
		t.Error("last tunnel ended long ago: expected")
	}
	f.s.mu.Lock()
	f.s.lastTunnel[f.group] = time.Now()
	f.s.mu.Unlock()
	runCtx, stopRun := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = f.s.Run(runCtx) }()
	stopRun()
	<-done
	cancel()
	if !f.s.Stopping() || f.s.TunnelExpected(f.group) {
		t.Errorf("stopping replica: Stopping %v, TunnelExpected %v; want true, false", f.s.Stopping(), f.s.TunnelExpected(f.group))
	}
}
