package agent_test

import (
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/ray/agent"
	"github.com/zerorayhq/zeroray/internal/ray/agent/agenttest"
)

// TestDegradedGrace_NFR_HA_02 checks the ray rule of ADR-0042 end to
// end: a grant past exp + 30 s with a dgr claim opens a stream only while the
// newest signed configuration was issued at or before the grant's exp (no
// sign of the control plane since then). Once a configuration issued after
// exp arrives, the same grant is expired. Revocations still apply in the
// grace period, and grants without dgr get no grace (NFR-HA-02, NFR-SEC-03).
func TestDegradedGrace_NFR_HA_02(t *testing.T) {
	h := enrolledHarness(t)
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	tun := dp.WaitTunnel(wait)

	iat := time.Now().Add(-6 * time.Minute).Truncate(time.Second)
	exp := iat.Add(5 * time.Minute) // one minute ago: past exp + 30 s
	apply := func(rev uint64, issuedAt time.Time) {
		t.Helper()
		cfg := h.pki.Config(rev, h.group, h.appEntry())
		cfg.IssuedAt = timestamppb.New(issuedAt)
		sendConfig(t, tun, h.pki.Sign(t, cfg))
		eventually(t, "configuration", func() bool { return h.store.Revision() == rev })
	}
	apply(1, exp.Add(-30*time.Second)) // control plane last spoke before exp
	h.initialRevoke(t, tun)

	inGrace := h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group, IAT: iat, DGR: 300})
	t.Run("grace while the control plane is silent", func(t *testing.T) {
		res, conn := open(t, tun, h.tcpOpen(inGrace))
		if conn == nil {
			t.Fatalf("stream rejected: %v", res)
		}
		defer func() { _ = conn.Close() }()
		echoOK(t, conn)
	})
	t.Run("no dgr, no grace", func(t *testing.T) {
		expectReject(t, tun, h.tcpOpen(h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group, IAT: iat})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_EXPIRED)
	})
	t.Run("dgr shorter than the elapsed time", func(t *testing.T) {
		expectReject(t, tun, h.tcpOpen(h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group, IAT: iat, DGR: 10})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_EXPIRED)
	})
	t.Run("revocation applies in the grace period", func(t *testing.T) {
		jti := newID(t)
		sendRevoke(t, tun, &tunnelv1.Revoke{Grants: []*tunnelv1.RevokedGrant{{Jti: jti, KeepUntil: timestamppb.New(exp.Add(330 * time.Second))}}})
		g := h.pki.Grant(t, agenttest.GrantSpec{JTI: jti, App: h.app, CG: h.group, IAT: iat, DGR: 300})
		eventually(t, "revocation applied", func() bool {
			res, conn := open(t, tun, h.tcpOpen(g))
			if conn != nil {
				_ = conn.Close()
				return false
			}
			return res.GetReject().GetCode() == tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_REVOKED
		})
	})
	t.Run("invalid dgr literals", func(t *testing.T) {
		for _, raw := range []string{"null", "-0", "3e2", "300.0", `"300"`, "301"} {
			g := h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group, IAT: iat, RawDGR: raw})
			expectReject(t, tun, h.tcpOpen(g), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_INVALID_CLAIMS)
		}
	})
	t.Run("configuration issued after exp ends the grace", func(t *testing.T) {
		apply(2, exp.Add(time.Second))
		expectReject(t, tun, h.tcpOpen(inGrace), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_EXPIRED)
	})
	t.Run("higher revision with an earlier issued_at does not reopen the grace", func(t *testing.T) {
		apply(3, exp.Add(-time.Minute)) // a control plane replica with a slow clock
		expectReject(t, tun, h.tcpOpen(inGrace), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_EXPIRED)
	})
	t.Run("newest issued_at survives a restart", func(t *testing.T) {
		reloaded, err := agent.NewConfigStore(h.group, h.state.CAPool, h.state.ConfigPath())
		if err != nil {
			t.Fatal(err)
		}
		got, ok := reloaded.NewestIssuedAt()
		if !ok || !got.Equal(exp.Add(time.Second)) {
			t.Fatalf("newest issued_at after reload %v %v, want %v", got, ok, exp.Add(time.Second))
		}
		if reloaded.Revision() != 3 {
			t.Fatalf("revision %d after reload, want 3", reloaded.Revision())
		}
	})
}

// TestDegradedGraceNeedsIssuedAt_NFR_SEC_03 checks that a ray whose
// signed configuration carries no issued_at never accepts a grant in its
// grace period (ADR-0042: no evidence about the control plane, no grace).
func TestDegradedGraceNeedsIssuedAt_NFR_SEC_03(t *testing.T) {
	h := enrolledHarness(t)
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	tun := dp.WaitTunnel(wait)
	cfg := h.pki.Config(1, h.group, h.appEntry())
	cfg.IssuedAt = nil
	sendConfig(t, tun, h.pki.Sign(t, cfg))
	h.initialRevoke(t, tun)
	eventually(t, "configuration", func() bool { return h.store.Revision() == 1 })
	iat := time.Now().Add(-6 * time.Minute).Truncate(time.Second)
	g := h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group, IAT: iat, DGR: 300})
	expectReject(t, tun, h.tcpOpen(g), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_EXPIRED)
	// A live grant still works.
	res, conn := open(t, tun, h.tcpOpen(h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group, DGR: 300})))
	if conn == nil {
		t.Fatalf("live grant rejected: %v", res)
	}
	_ = conn.Close()
}
