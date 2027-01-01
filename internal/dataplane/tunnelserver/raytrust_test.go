package tunnelserver

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/contracttest"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
)

// capableHello is a Hello of a ray that implements ADR-0094.
func capableHello(id string) *tunnelv1.Hello {
	h := hello(id)
	h.Capabilities = append(h.Capabilities, raytrust.Capability)
	return h
}

func (f *fixture) connectWith(t *testing.T, h *tunnelv1.Hello) *fakes.TunnelRay {
	t.Helper()
	c := fakes.StartTunnelRay(t, f.dial(h.GetRayId()), h)
	f.waitTunnels(t, h.GetRayId(), 1)
	return c
}

func trustUpdates(c *fakes.TunnelRay) []*tunnelv1.TrustUpdate {
	var out []*tunnelv1.TrustUpdate
	for _, m := range c.Received() {
		if u := m.GetTrustUpdate(); u != nil {
			out = append(out, u)
		}
	}
	return out
}

// TestTunnelDataPlaneContractRootRotations_NFR_SEC_03_FR_CRT_05 runs the IF-3 data
// plane suite with root rotations in the trust bundle: a capable ray gets
// them unchanged in a TrustUpdate before any ConfigUpdate or Revoke, a ray
// without the capability gets none (ADR-0094 decision 3.6 and 3.8).
func TestTunnelDataPlaneContractRootRotations_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	id := fakes.ExampleHello().GetRayId()
	f := newFixture(t, id)
	cur, next := fakes.NewComponentCA(t, "current"), fakes.NewComponentCA(t, "next")
	f.rotations = []*commonv1.SignedMessage{
		cur.RootRotation(next, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED, time.Now()),
	}
	f.apply(nil)
	contracttest.RunTunnelDataPlane(t, contracttest.TunnelDataPlaneTarget{Dial: f.dial(id), RootRotations: f.rotations})
}

// TestTrustUpdateResentOnChange_NFR_SEC_03_FR_CRT_05 covers ADR-0094 decision 3.6: a
// changed list of root rotations is relayed again to every capable ray,
// before the ConfigUpdate of the same snapshot, an unchanged list is not
// resent, and a ray without the capability never gets TrustUpdate
// (NFR-OPS-01).
func TestTrustUpdateResentOnChange_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	capable, old := newID(t), newID(t)
	f := newFixture(t, capable, old)
	cur, next := fakes.NewComponentCA(t, "current"), fakes.NewComponentCA(t, "next")
	published := cur.RootRotation(next, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED, time.Now().Add(-time.Minute))
	f.rotations = []*commonv1.SignedMessage{published}
	f.apply(nil)
	cc := f.connectWith(t, capableHello(capable))
	co := f.connectWith(t, hello(old))
	cc.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetTrustUpdate() != nil })

	// Same list, new configuration: no second TrustUpdate.
	f.config = f.pki.Sign(t, f.pki.Config(8, f.group))
	f.apply(nil)
	cc.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetConfigUpdate() != nil && configRevision(t, m) == 8 })
	if n := len(trustUpdates(cc)); n != 1 {
		t.Fatalf("%d TrustUpdates for an unchanged list, want 1", n)
	}

	// Changed list with a new configuration: TrustUpdate first.
	switched := cur.RootRotation(next, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED, time.Now())
	f.rotations = []*commonv1.SignedMessage{switched}
	f.config = f.pki.Sign(t, f.pki.Config(9, f.group))
	f.apply(nil)
	cfg9 := cc.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetConfigUpdate() != nil && configRevision(t, m) == 9 })
	var second *tunnelv1.TrustUpdate
	for _, m := range cc.Received() {
		if m == cfg9 {
			break
		}
		if u := m.GetTrustUpdate(); u != nil {
			second = u
		}
	}
	if !proto.Equal(second, &tunnelv1.TrustUpdate{RootRotations: []*commonv1.SignedMessage{switched}}) {
		t.Fatalf("TrustUpdate before configuration 9: %v, want the changed list unchanged", second)
	}

	co.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetConfigUpdate() != nil && configRevision(t, m) == 9 })
	if n := len(trustUpdates(co)); n != 0 {
		t.Fatalf("a ray without %s got %d TrustUpdates", raytrust.Capability, n)
	}
}

// TestSnapshotDuringHandshake_NFR_SEC_03_FR_CRT_05 covers a snapshot applied while a
// handshake has sent its TrustUpdate and ConfigUpdate but has not
// registered the tunnel yet, so ApplyConfig does not reach it (ADR-0094
// decision 3.6, FR-CON-04): a changed list of root rotations is sent after
// the registration and the configuration is sent again after it, even at a
// revision the tunnel already queued, and a configuration that changed
// without new rotations is sent too.
func TestSnapshotDuringHandshake_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	cur, next := fakes.NewComponentCA(t, "current"), fakes.NewComponentCA(t, "next")
	published := cur.RootRotation(next, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED, time.Now().Add(-time.Minute))
	switched := cur.RootRotation(next, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED, time.Now())

	// handshake connects h while change applies a snapshot in the window
	// between the initial sends and the registration.
	handshake := func(t *testing.T, f *fixture, h *tunnelv1.Hello, change func()) *fakes.TunnelRay {
		t.Helper()
		entered, release := make(chan struct{}), make(chan struct{})
		f.s.beforeRegister = func() {
			close(entered)
			<-release
		}
		c := fakes.StartTunnelRay(t, f.dial(h.GetRayId()), h)
		select {
		case <-entered:
		case <-time.After(wait):
			t.Fatal("handshake did not reach the registration")
		}
		change()
		close(release)
		f.waitTunnels(t, h.GetRayId(), 1)
		return c
	}

	t.Run("changed rotations resend the configuration", func(t *testing.T) {
		id := newID(t)
		f := newFixture(t, id)
		f.rotations = []*commonv1.SignedMessage{published}
		f.config = f.pki.Sign(t, f.pki.Config(8, f.group))
		f.apply(nil)
		c := handshake(t, f, capableHello(id), func() {
			// Same configuration revision, new rotation list: the ray
			// may have refused revision 8 while it lacked the new root.
			f.rotations = []*commonv1.SignedMessage{switched}
			f.apply(nil)
		})
		want := &tunnelv1.TrustUpdate{RootRotations: []*commonv1.SignedMessage{switched}}
		c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return proto.Equal(m.GetTrustUpdate(), want) })
		var trustAt, lastConfigAt = -1, -1
		waitUntil(t, func() bool {
			trustAt, lastConfigAt = -1, -1
			for i, m := range c.Received() {
				if proto.Equal(m.GetTrustUpdate(), want) {
					trustAt = i
				}
				if m.GetConfigUpdate() != nil && configRevision(t, m) == 8 {
					lastConfigAt = i
				}
			}
			return trustAt >= 0 && lastConfigAt > trustAt
		})
		if n := len(trustUpdates(c)); n != 2 {
			t.Fatalf("%d TrustUpdates, want 2 (the handshake's and the changed list)", n)
		}
	})

	t.Run("changed configuration is sent", func(t *testing.T) {
		id := newID(t)
		f := newFixture(t, id)
		c := handshake(t, f, hello(id), func() {
			f.config = f.pki.Sign(t, f.pki.Config(9, f.group))
			f.apply(nil)
		})
		c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetConfigUpdate() != nil && configRevision(t, m) == 9 })
	})
}

// TestConfigResendNeverOlder_FR_CON_04 covers the configuration sends that
// run concurrently after a tunnel registers (ADR-0094 decision 3.6): a
// forced resend repeats the revision last queued, but no send, forced or
// not, queues a revision older than one already sent.
func TestConfigResendNeverOlder_FR_CON_04(t *testing.T) {
	id := newID(t)
	f := newFixture(t, id)
	c := f.connect(t, id)
	c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetConfigUpdate() != nil && configRevision(t, m) == 7 })
	older := f.config
	f.config = f.pki.Sign(t, f.pki.Config(9, f.group))
	f.apply(nil)
	c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetConfigUpdate() != nil && configRevision(t, m) == 9 })
	ts := f.s.tunnelsSnapshot()
	if len(ts) != 1 {
		t.Fatalf("%d tunnels, want 1", len(ts))
	}
	tun := ts[0]
	tun.sendConfigAgain(older, true)
	tun.sendConfig(older)
	tun.sendConfig(f.config) // equal, not forced: not resent
	tun.sendConfigAgain(f.config, true)
	var revs []uint64
	waitUntil(t, func() bool {
		revs = revs[:0]
		for _, m := range c.Received() {
			if m.GetConfigUpdate() != nil {
				revs = append(revs, configRevision(t, m))
			}
		}
		return len(revs) >= 3
	})
	time.Sleep(100 * time.Millisecond)
	revs = revs[:0]
	for _, m := range c.Received() {
		if m.GetConfigUpdate() != nil {
			revs = append(revs, configRevision(t, m))
		}
	}
	if !slices.Equal(revs, []uint64{7, 9, 9}) {
		t.Fatalf("configuration revisions sent %v, want [7 9 9] (no older revision, one forced resend)", revs)
	}
}

// waitUntil polls cond for up to wait.
func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func configRevision(t *testing.T, m *tunnelv1.ControlMessage) uint64 {
	t.Helper()
	cfg := &tunnelv1.RayConfig{}
	if err := proto.Unmarshal(m.GetConfigUpdate().GetConfig().GetPayload(), cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.GetRevision()
}

// TestSignedRayRevocationRelayed_FR_CON_05 covers ADR-0094 decision 2.3: the
// data plane relays the control-plane-signed RayRevocation unchanged next to
// ray_revoked and in the REVOKED Close of the live tunnel, in the REVOKED
// Close that refuses a reconnect, also after a later unsigned record of the
// same ray, and for a ray revoked through the configuration.
func TestSignedRayRevocationRelayed_FR_CON_05(t *testing.T) {
	a, b := newID(t), newID(t)
	f := newFixture(t, a, b)
	ca := fakes.NewComponentCA(t, "root")
	signedA := ca.RayRevocation(a, time.Now())
	c := f.connectWith(t, capableHello(a))
	f.s.ApplyRevocations([]*edgev1.Revocation{{Sequence: 2, Target: &edgev1.Revocation_RayId{RayId: a}, SignedRayRevocation: signedA}}, false)
	m := c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetRevoke().GetRayRevoked() })
	if !proto.Equal(m.GetRevoke().GetRayRevocation(), signedA) {
		t.Fatal("Revoke lacks the signed ray revocation, or it was changed")
	}
	cl := c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetClose() != nil }).GetClose()
	if cl.GetCode() != tunnelv1.CloseCode_CLOSE_CODE_REVOKED || !proto.Equal(cl.GetRayRevocation(), signedA) {
		t.Fatalf("Close %v, want CLOSE_CODE_REVOKED with the signed ray revocation", cl)
	}

	// A replayed unsigned record does not drop the signed form.
	f.s.ApplyRevocations([]*edgev1.Revocation{{Sequence: 3, Target: &edgev1.Revocation_RayId{RayId: a}}}, false)
	refused := func(t *testing.T, id string) *tunnelv1.Close {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		_, err := fakes.ConnectTunnel(ctx, t, f.dial(id), capableHello(id))
		var ce *fakes.CloseError
		if !errors.As(err, &ce) || ce.Close.GetCode() != tunnelv1.CloseCode_CLOSE_CODE_REVOKED {
			t.Fatalf("reconnect of a revoked ray: %v", err)
		}
		return ce.Close
	}
	if got := refused(t, a).GetRayRevocation(); !proto.Equal(got, signedA) {
		t.Fatal("the handshake refusal lacks the signed ray revocation")
	}

	// Revoked in the configuration, with the signed form from
	// WatchRevocations held: both the live tunnel and a reconnect get it.
	signedB := ca.RayRevocation(b, time.Now())
	cb := f.connectWith(t, capableHello(b))
	f.s.revMu.Lock()
	f.s.revokedConns[b] = signedB // as if the revocation arrived but its fan-out has not reached the tunnel yet
	f.s.revMu.Unlock()
	f.apply(map[string]edgev1.RayState{b: edgev1.RayState_RAY_STATE_REVOKED})
	m = cb.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetRevoke().GetRayRevoked() })
	if !proto.Equal(m.GetRevoke().GetRayRevocation(), signedB) {
		t.Fatal("Revoke for a ray revoked in the configuration lacks the signed ray revocation")
	}
	if got := refused(t, b).GetRayRevocation(); !proto.Equal(got, signedB) {
		t.Fatal("the refusal of a ray revoked in the configuration lacks the signed ray revocation")
	}
}

// TestUnsignedRayRevocationStillSent_FR_CON_05 covers the ADR-0094
// compatibility table: without a signed form (a control plane that does not
// sign yet) the data plane still sends ray_revoked and CLOSE_CODE_REVOKED,
// so old rays stop and new rays lose the tunnel.
func TestUnsignedRayRevocationStillSent_FR_CON_05(t *testing.T) {
	a := newID(t)
	f := newFixture(t, a)
	c := f.connectWith(t, capableHello(a))
	f.s.ApplyRevocations([]*edgev1.Revocation{{Sequence: 2, Target: &edgev1.Revocation_RayId{RayId: a}}}, false)
	m := c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetRevoke().GetRayRevoked() })
	if m.GetRevoke().GetRayRevocation() != nil {
		t.Fatal("a signed ray revocation appeared from nowhere")
	}
	cl := c.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetClose() != nil }).GetClose()
	if cl.GetCode() != tunnelv1.CloseCode_CLOSE_CODE_REVOKED || cl.GetRayRevocation() != nil {
		t.Fatalf("Close %v", cl)
	}
	if slices.ContainsFunc(c.Received(), func(m *tunnelv1.ControlMessage) bool { return m.GetTrustUpdate() != nil }) {
		t.Fatal("TrustUpdate without any root rotation")
	}
}
