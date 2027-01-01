package agent_test

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/ray/agent"
	"github.com/zerorayhq/zeroray/internal/ray/agent/agenttest"
)

// fakeRemote stands in for WS6's gateway: Prepare records what the agent
// passed, and the session echoes bytes until its context ends.
type fakeRemote struct {
	mu       sync.Mutex
	code     tunnelv1.StreamRejectCode
	prepared []prepared
	running  atomic.Int64
	ended    chan error // context error when a session ended
}

type prepared struct {
	params *commonv1.SignedMessage
	claims *agent.GrantClaims
	app    *tunnelv1.RayApplication
}

type echoSession struct{ f *fakeRemote }

func (s echoSession) Run(ctx context.Context, conn net.Conn) {
	s.f.running.Add(1)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_, _ = io.Copy(conn, conn)
	_ = conn.Close()
	// Leave running before reporting the end, so a test that saw ended
	// also sees the session gone.
	s.f.running.Add(-1)
	s.f.ended <- ctx.Err()
}

func newFakeRemote() *fakeRemote { return &fakeRemote{ended: make(chan error, 16)} }

func (f *fakeRemote) prepare(params *commonv1.SignedMessage, claims *agent.GrantClaims, app *tunnelv1.RayApplication) (agent.RemoteSession, tunnelv1.StreamRejectCode, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prepared = append(f.prepared, prepared{params, claims, app})
	if f.code != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED {
		return nil, f.code, "refused by gateway"
	}
	return echoSession{f}, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED, ""
}

func (f *fakeRemote) setCode(c tunnelv1.StreamRejectCode) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.code = c
}

func (f *fakeRemote) last() prepared {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.prepared[len(f.prepared)-1]
}

func (f *fakeRemote) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.prepared)
}

type remoteHarness struct {
	*harness
	rdpApp string
	f      *fakeRemote
	tun    *fakes.DataPlaneTunnel
}

func (h *remoteHarness) rdpEntry() *tunnelv1.RayApplication {
	return &tunnelv1.RayApplication{
		ApplicationId: h.rdpApp, Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP,
		TargetHost: "rdp.internal.test", TargetPort: 3389,
	}
}

func (h *remoteHarness) remoteOpen(app, grant string) *tunnelv1.StreamOpen {
	return &tunnelv1.StreamOpen{
		StreamType: tunnelv1.StreamType_STREAM_TYPE_REMOTE, ApplicationId: app, AccessGrant: grant, RequestId: "remote-request",
		RemoteParameters: &commonv1.SignedMessage{Payload: []byte("signed-parameters")},
	}
}

func startRemote(t *testing.T, withRemote bool) *remoteHarness {
	t.Helper()
	h := &remoteHarness{harness: enrolledHarness(t), f: newFakeRemote()}
	h.rdpApp = newID(t)
	if withRemote {
		h.remote = h.f.prepare
	}
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	h.tun = dp.WaitTunnel(wait)
	sendConfig(t, h.tun, h.pki.Sign(t, h.pki.Config(1, h.group, h.appEntry(), h.rdpEntry())))
	h.initialRevoke(t, h.tun)
	eventually(t, "configuration", func() bool { return h.store.Revision() == 1 })
	return h
}

func (h *remoteHarness) waitEnded(t *testing.T, within time.Duration) error {
	t.Helper()
	select {
	case err := <-h.f.ended:
		return err
	case <-time.After(within):
		t.Fatalf("remote session still running after %s", within)
		return nil
	}
}

// TestRemoteStreamAccepted_FR_ACC_03 checks that a STREAM_TYPE_REMOTE
// stream with a valid grant for an RDP application reaches the protocol
// gateway with the verified grant and the target from the signed
// configuration, is accepted and carries data (FR-ACC-03, FR-CON-04,
// IF-7 section 3 steps 6 and 7).
func TestRemoteStreamAccepted_FR_ACC_03(t *testing.T) {
	h := startRemote(t, true)
	if caps := h.agent.Hello().GetCapabilities(); !slices.Contains(caps, agent.CapabilityRemote) {
		t.Fatalf("Hello capabilities %v lack %s", caps, agent.CapabilityRemote)
	}
	jti := newID(t)
	g := h.pki.Grant(t, agenttest.GrantSpec{JTI: jti, App: h.rdpApp, CG: h.group})
	res, conn := open(t, h.tun, h.remoteOpen(h.rdpApp, g))
	if conn == nil {
		t.Fatalf("remote stream rejected: %v", res)
	}
	defer func() { _ = conn.Close() }()
	if res.GetAccept().GetRayId() != h.state.Identity().RayID {
		t.Errorf("accept names %q", res.GetAccept().GetRayId())
	}
	echoOK(t, conn)
	p := h.f.last()
	if p.claims.JTI != jti || p.claims.AppID != h.rdpApp {
		t.Errorf("gateway got claims %+v", p.claims)
	}
	if p.app.GetTargetHost() != "rdp.internal.test" || p.app.GetTargetPort() != 3389 || p.app.GetProtocol() != commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP {
		t.Errorf("gateway got target %v", p.app)
	}
	if string(p.params.GetPayload()) != "signed-parameters" {
		t.Errorf("gateway got parameters %v", p.params)
	}
	if h.agent.OpenStreams() != 1 {
		t.Errorf("open streams %d, want 1 (remote sessions count as load)", h.agent.OpenStreams())
	}
	_ = conn.Close()
	if err := h.waitEnded(t, wait); err != nil {
		t.Errorf("session context %v after a normal close", err)
	}
	eventually(t, "stream unregistered", func() bool { return h.agent.OpenStreams() == 0 })
}

// TestRemoteStreamRejected_NFR_SEC_03 keeps the grant checks in front of the
// gateway for remote streams: no grant, an expired grant, an application
// outside the allow-list and a remote stream to a web application are all
// rejected before the gateway sees them, and a gateway refusal (for example
// forged parameters) is passed on with its code (NFR-SEC-03, FR-CON-04,
// section 5.6).
func TestRemoteStreamRejected_NFR_SEC_03(t *testing.T) {
	h := startRemote(t, true)
	otherApp := newID(t)
	cases := []struct {
		name string
		open *tunnelv1.StreamOpen
		want tunnelv1.StreamRejectCode
	}{
		{"no grant", h.remoteOpen(h.rdpApp, ""), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_GRANT_MISSING},
		{"expired grant", h.remoteOpen(h.rdpApp, h.pki.Grant(t, agenttest.GrantSpec{App: h.rdpApp, CG: h.group, IAT: time.Now().Add(-10 * time.Minute).Truncate(time.Second)})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_EXPIRED},
		{"application outside allow-list", h.remoteOpen(otherApp, h.pki.Grant(t, agenttest.GrantSpec{App: otherApp, CG: h.group})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_APPLICATION_NOT_ALLOWED},
		{"grant for another application", h.remoteOpen(h.rdpApp, h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_APPLICATION_NOT_ALLOWED},
		{"remote stream to a web application", h.remoteOpen(h.app, h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSUPPORTED_STREAM_TYPE},
		{"tcp stream to a remote application", h.tcpOpen(h.pki.Grant(t, agenttest.GrantSpec{App: h.rdpApp, CG: h.group})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSUPPORTED_STREAM_TYPE},
	}
	// tcpOpen names h.app; point the last case at the RDP application.
	cases[len(cases)-1].open.ApplicationId = h.rdpApp
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { expectReject(t, h.tun, c.open, c.want) })
	}
	if n := h.f.count(); n != 0 {
		t.Fatalf("gateway prepared %d sessions for rejected streams", n)
	}
	t.Run("gateway refusal", func(t *testing.T) {
		h.f.setCode(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_PARAMETERS_INVALID)
		defer h.f.setCode(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED)
		expectReject(t, h.tun, h.remoteOpen(h.rdpApp, h.pki.Grant(t, agenttest.GrantSpec{App: h.rdpApp, CG: h.group})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_PARAMETERS_INVALID)
	})
	eventually(t, "no stream left registered", func() bool { return h.agent.OpenStreams() == 0 })
}

// TestRemoteStreamWithoutGateway_NFR_SEC_03 checks that a ray without
// guacd neither announces stream.remote nor accepts remote streams.
func TestRemoteStreamWithoutGateway_NFR_SEC_03(t *testing.T) {
	h := startRemote(t, false)
	if caps := h.agent.Hello().GetCapabilities(); slices.Contains(caps, agent.CapabilityRemote) {
		t.Fatalf("Hello announces %s without a gateway", agent.CapabilityRemote)
	}
	expectReject(t, h.tun, h.remoteOpen(h.rdpApp, h.pki.Grant(t, agenttest.GrantSpec{App: h.rdpApp, CG: h.group})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSUPPORTED_STREAM_TYPE)
}

// TestRemoteSessionRevoked_FR_CON_05 checks that revoking the session of a
// running remote stream, removing its application from the allow-list and
// revoking the ray each end the guacd session within 2 s (section 5.6
// revocation bound, FR-CON-05).
func TestRemoteSessionRevoked_FR_CON_05(t *testing.T) {
	const bound = 2 * time.Second
	h := startRemote(t, true)
	run := func(t *testing.T, sid string) net.Conn {
		t.Helper()
		g := h.pki.Grant(t, agenttest.GrantSpec{SID: sid, App: h.rdpApp, CG: h.group})
		res, conn := open(t, h.tun, h.remoteOpen(h.rdpApp, g))
		if conn == nil {
			t.Fatalf("remote stream rejected: %v", res)
		}
		t.Cleanup(func() { _ = conn.Close() })
		echoOK(t, conn)
		return conn
	}
	closedWithin := func(t *testing.T, conn net.Conn) {
		t.Helper()
		if err := h.waitEnded(t, bound); !errors.Is(err, context.Canceled) {
			t.Errorf("session context %v, want cancelled", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(bound))
		if _, err := io.ReadAll(conn); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatal("stream still open after revocation")
			}
		}
	}

	t.Run("session revoked", func(t *testing.T) {
		sid := newID(t)
		conn := run(t, sid)
		now := time.Now()
		sendRevoke(t, h.tun, &tunnelv1.Revoke{Scopes: []*tunnelv1.RevokedScope{{
			Target: &tunnelv1.RevokedScope_SessionId{SessionId: sid}, RevokedAt: timestamppb.New(now), KeepUntil: timestamppb.New(now.Add(330 * time.Second)),
		}}})
		closedWithin(t, conn)
		expectReject(t, h.tun, h.remoteOpen(h.rdpApp, h.pki.Grant(t, agenttest.GrantSpec{SID: sid, App: h.rdpApp, CG: h.group})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_REVOKED)
	})

	t.Run("application removed", func(t *testing.T) {
		conn := run(t, newID(t))
		sendConfig(t, h.tun, h.pki.Sign(t, h.pki.Config(2, h.group, h.appEntry())))
		closedWithin(t, conn)
	})

	t.Run("ray revoked", func(t *testing.T) {
		sendConfig(t, h.tun, h.pki.Sign(t, h.pki.Config(3, h.group, h.appEntry(), h.rdpEntry())))
		eventually(t, "configuration", func() bool { return h.store.Revision() == 3 })
		conn := run(t, newID(t))
		sendRevoke(t, h.tun, &tunnelv1.Revoke{RayRevoked: true, RayRevocation: h.pki.RayRevocation(t, h.state.Identity().RayID, time.Now())})
		closedWithin(t, conn)
		// The tunnel ended because the ray took the revocation, not for
		// another reason (sendRevoke accepts a shutdown for RayRevoked).
		eventually(t, "ray revoked", h.state.IsRevoked)
	})
	if h.f.running.Load() != 0 {
		t.Fatalf("%d remote sessions still running", h.f.running.Load())
	}
}

// TestRemoteStreamInGrace_NFR_HA_02 checks that a remote stream on a grant in
// its degraded grace period reaches the gateway with InGrace and the grant's
// dgr, so the gateway can extend the signed parameters by the same amount
// (ADR-0042), and that a configuration issued after exp ends it.
func TestRemoteStreamInGrace_NFR_HA_02(t *testing.T) {
	h := &remoteHarness{harness: enrolledHarness(t), f: newFakeRemote()}
	h.rdpApp = newID(t)
	h.remote = h.f.prepare
	h.metrics = metrics.NewRay(prometheus.NewRegistry())
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	h.tun = dp.WaitTunnel(wait)
	iat := time.Now().Add(-6 * time.Minute).Truncate(time.Second)
	exp := iat.Add(5 * time.Minute)
	apply := func(rev uint64, issued time.Time) {
		t.Helper()
		cfg := h.pki.Config(rev, h.group, h.rdpEntry())
		cfg.IssuedAt = timestamppb.New(issued)
		sendConfig(t, h.tun, h.pki.Sign(t, cfg))
		eventually(t, "configuration", func() bool { return h.store.Revision() == rev })
	}
	apply(1, exp.Add(-time.Minute))
	h.initialRevoke(t, h.tun)
	g := h.pki.Grant(t, agenttest.GrantSpec{App: h.rdpApp, CG: h.group, IAT: iat, DGR: 300})
	res, conn := open(t, h.tun, h.remoteOpen(h.rdpApp, g))
	if conn == nil {
		t.Fatalf("remote stream in grace rejected: %v", res)
	}
	_ = conn.Close()
	if p := h.f.last(); !p.claims.InGrace || p.claims.DegradedGrace != 300*time.Second {
		t.Fatalf("gateway got InGrace %v, dgr %s", p.claims.InGrace, p.claims.DegradedGrace)
	}
	apply(2, exp.Add(time.Second))
	expectReject(t, h.tun, h.remoteOpen(h.rdpApp, g), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_EXPIRED)

	// Metrics (api/spec/observability.md): one remote grace stream, one
	// expired rejection, no stream left open.
	if n := testutil.ToFloat64(h.metrics.GraceStreams.WithLabelValues("remote")); n != 1 {
		t.Errorf("grace_streams_total{remote} %v, want 1", n)
	}
	if n := testutil.ToFloat64(h.metrics.StreamRejects.WithLabelValues("expired")); n != 1 {
		t.Errorf("stream_rejects_total{expired} %v, want 1", n)
	}
	if n := testutil.ToFloat64(h.metrics.ConfigRevision); n != 2 {
		t.Errorf("config_revision %v, want 2", n)
	}
	eventually(t, "remote stream closed", func() bool {
		return testutil.ToFloat64(h.metrics.StreamsOpen.WithLabelValues("remote")) == 0
	})
}
