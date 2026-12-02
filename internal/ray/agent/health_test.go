package agent_test

import (
	"context"
	"net"
	"testing"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/ray/agent/agenttest"
)

// closedPort returns a loopback port with nothing listening on it.
func closedPort(t *testing.T) uint32 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return uint32(port) //nolint:gosec // test port
}

func health(m *tunnelv1.ControlMessage) *tunnelv1.Health { return m.GetHealth() }

// TestHealthAndTargetProbes_FR_CON_03 checks the section 5.5 health report
// over the tunnel: status, version, configuration revision, load (open
// streams) and one reachability probe per allow-listed target, with an
// unreachable target turning the ray DEGRADED (FR-CON-03, the data
// plane balances on these reports).
func TestHealthAndTargetProbes_FR_CON_03(t *testing.T) {
	h := enrolledHarness(t)
	h.healthInterval = 50 * time.Millisecond
	h.probeInterval = 50 * time.Millisecond
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go h.agent.RunProbes(ctx)
	tun := dp.WaitTunnel(wait)

	tun.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool {
		return health(m).GetStatus() == commonv1.ComponentStatus_COMPONENT_STATUS_STARTING
	})

	down := newID(t)
	downEntry := &tunnelv1.RayApplication{
		ApplicationId: down, Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH,
		TargetHost: "127.0.0.1", TargetPort: closedPort(t),
	}
	sendConfig(t, tun, h.pki.Sign(t, h.pki.Config(3, h.group, h.appEntry(), downEntry)))
	h.initialRevoke(t, tun)
	m := tun.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool {
		return health(m).GetConfigRevision() == 3 && len(health(m).GetTargetProbes()) == 2
	})
	hl := health(m)
	if hl.GetStatus() != commonv1.ComponentStatus_COMPONENT_STATUS_DEGRADED {
		t.Errorf("status %s with one target down, want DEGRADED", hl.GetStatus())
	}
	if hl.GetRayVersion() != "1.0.0" {
		t.Errorf("version %q", hl.GetRayVersion())
	}
	for _, p := range hl.GetTargetProbes() {
		switch p.GetApplicationId() {
		case h.app:
			if !p.GetReachable() || p.GetCheckedAt() == nil {
				t.Errorf("reachable target probe %v", p)
			}
		case down:
			if p.GetReachable() || p.GetError() == "" {
				t.Errorf("unreachable target probe %v", p)
			}
		default:
			t.Errorf("probe for unknown application %s", p.GetApplicationId())
		}
	}

	// Load: an open stream shows in the next report.
	res, conn := open(t, tun, h.tcpOpen(h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group})))
	if conn == nil {
		t.Fatalf("stream rejected: %v", res)
	}
	defer func() { _ = conn.Close() }()
	tun.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return health(m).GetOpenStreams() == 1 })

	// The target comes back: READY again once its probe succeeds.
	sendConfig(t, tun, h.pki.Sign(t, h.pki.Config(4, h.group, h.appEntry())))
	tun.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool {
		return health(m).GetConfigRevision() == 4 && health(m).GetStatus() == commonv1.ComponentStatus_COMPONENT_STATUS_READY
	})
	if inv := tun.Invalid(); len(inv) > 0 {
		t.Fatalf("ray sent contract violations: %v", inv)
	}
}

// TestReconnectKeepsConfiguration_FR_CON_03 closes the tunnel from the data
// plane side: the ray reconnects with backoff, offers the
// configuration revision it kept in Hello, and serves streams again on the
// new tunnel once the revocation list is replayed (section 5.5: keeps going
// on existing configuration when the data plane is unreachable).
func TestReconnectKeepsConfiguration_FR_CON_03(t *testing.T) {
	h := enrolledHarness(t)
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	tun := dp.WaitTunnel(wait)
	sendConfig(t, tun, h.pki.Sign(t, h.pki.Config(6, h.group, h.appEntry())))
	h.initialRevoke(t, tun)
	eventually(t, "configuration", func() bool { return h.store.Revision() == 6 })

	tun.Close(tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, "replica restart")
	next := dp.WaitTunnel(wait)
	if got := next.Hello.GetConfigRevision(); got != 6 {
		t.Fatalf("Hello after reconnect offers revision %d, want 6", got)
	}
	if h.store.Revision() != 6 {
		t.Fatalf("revision %d after reconnect, want 6", h.store.Revision())
	}
	grant := h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group})
	// No configuration is resent: the kept one serves the stream once the
	// new tunnel has its revocation list (ADR-0010).
	sendRevoke(t, next, &tunnelv1.Revoke{})
	eventually(t, "stream on the new tunnel", func() bool {
		// The Revoke and the stream travel on different tunnel streams,
		// so the first open may still meet the revocation gate.
		_, conn := open(t, next, h.tcpOpen(grant))
		if conn == nil {
			return false
		}
		defer func() { _ = conn.Close() }()
		echoOK(t, conn)
		return true
	})
}
