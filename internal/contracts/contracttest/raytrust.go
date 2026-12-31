package contracttest

import (
	"crypto/x509"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
)

// RayTrustTarget is a ray's implementation of the trust anchor rules of
// ADR-0094. A ray that calls package raytrust directly passes the raytrust
// functions; one with its own code passes wrappers around it.
type RayTrustTarget struct {
	// PinRoots keeps the roots of an enrollment CA bundle whose fingerprint
	// is pinned (IF-4 "Trust anchors of a ray").
	PinRoots func(bundle []*x509.Certificate, pins []string) ([]*x509.Certificate, error)
	// VerifyRayRevocation accepts a signed RayRevocation for rayID or
	// returns an error.
	VerifyRayRevocation func(m *commonv1.SignedMessage, rayID string, anchors []*x509.Certificate, now time.Time) error
	// ApplyRootRotation applies a signed RootRotation and returns the new
	// anchors, or an error and leaves a unchanged.
	ApplyRootRotation func(a *raytrust.Anchors, m *commonv1.SignedMessage, now time.Time) (*raytrust.Anchors, error)
	// ApplyRootRotations applies the entries of a TrustUpdate or of IF-4
	// root_rotations in ascending issued_at order, skipping entries that
	// fail, and returns the new anchors.
	ApplyRootRotations func(a *raytrust.Anchors, ms []*commonv1.SignedMessage, now time.Time) *raytrust.Anchors
	// VerifyEnrollment checks an IF-4 enrollment response (bundle, pins,
	// root_rotations, issued chain) and returns the anchors to persist.
	VerifyEnrollment func(bundle []*x509.Certificate, pins []string, rotations []*commonv1.SignedMessage, chain []*x509.Certificate, now time.Time) (*raytrust.Anchors, error)
}

// ReferenceRayTrust is the RayTrustTarget of package raytrust.
func ReferenceRayTrust() RayTrustTarget {
	return RayTrustTarget{
		PinRoots: raytrust.PinRoots,
		VerifyRayRevocation: func(m *commonv1.SignedMessage, rayID string, anchors []*x509.Certificate, now time.Time) error {
			_, err := raytrust.VerifyRayRevocation(m, rayID, anchors, now)
			return err
		},
		ApplyRootRotation: func(a *raytrust.Anchors, m *commonv1.SignedMessage, now time.Time) (*raytrust.Anchors, error) {
			return a.ApplyRootRotation(m, now)
		},
		ApplyRootRotations: func(a *raytrust.Anchors, ms []*commonv1.SignedMessage, now time.Time) *raytrust.Anchors {
			out, _ := a.ApplyRootRotations(ms, now)
			return out
		},
		VerifyEnrollment: raytrust.VerifyEnrollment,
	}
}

const exampleRayID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75"

// RunRayTrust runs the conformance suite for enrollment pinning, signed ray
// revocation and signed root rotation (ADR-0094, issue #26 items 1 to 3)
// against a ray's implementation: what a data plane can and cannot make a
// ray trust or do (NFR-SEC-03, FR-CON-05).
func RunRayTrust(t *testing.T, target RayTrustTarget) {
	t.Helper()
	now := time.Now()
	ca := fakes.NewComponentCA(t, "root A")
	next := fakes.NewComponentCA(t, "root B")
	rogue := fakes.NewComponentCA(t, "rogue root")
	anchorsA := func() *raytrust.Anchors { return raytrust.NewAnchors([]*x509.Certificate{ca.Root}) }
	const (
		published = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED
		switched  = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED
		retired   = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED
		withdrawn = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_WITHDRAWN
	)
	apply := func(t *testing.T, a *raytrust.Anchors, m *commonv1.SignedMessage, at time.Time) *raytrust.Anchors {
		t.Helper()
		before := a.Clone()
		out, err := target.ApplyRootRotation(a, m, at)
		if err != nil {
			t.Fatalf("root rotation refused: %v", err)
		}
		if !equalAnchors(a, before) {
			t.Fatal("ApplyRootRotation changed its input")
		}
		return out
	}
	refuse := func(t *testing.T, a *raytrust.Anchors, m *commonv1.SignedMessage, at time.Time) {
		t.Helper()
		before := a.Clone()
		if _, err := target.ApplyRootRotation(a, m, at); err == nil {
			t.Fatal("root rotation accepted")
		}
		if !equalAnchors(a, before) {
			t.Fatal("a refused root rotation changed the anchors")
		}
	}
	// resign changes a RootRotation payload and signs it again with s.
	resign := func(t *testing.T, s fakes.Signer, m *commonv1.SignedMessage, edit func(*tunnelv1.RootRotation)) *commonv1.SignedMessage {
		t.Helper()
		rr := &tunnelv1.RootRotation{}
		if err := proto.Unmarshal(m.GetPayload(), rr); err != nil {
			t.Fatal(err)
		}
		edit(rr)
		return s.Sign(t, raytrust.RootRotationType, rr)
	}

	t.Run("FR-CON-02 pin keeps only pinned roots", func(t *testing.T) {
		got, err := target.PinRoots([]*x509.Certificate{rogue.Root, ca.Root}, []string{ca.Fingerprint()})
		if err != nil || len(got) != 1 || !got[0].Equal(ca.Root) {
			t.Fatalf("pinned roots %v, %v; want root A only", got, err)
		}
		if _, err := target.PinRoots([]*x509.Certificate{rogue.Root}, []string{ca.Fingerprint()}); err == nil {
			t.Fatal("a substituted CA bundle without the pinned root was accepted")
		}
		if got, err := target.PinRoots([]*x509.Certificate{rogue.Root, ca.Root}, nil); err != nil || len(got) != 2 {
			t.Fatalf("without a pin the whole bundle is kept: %v, %v", got, err)
		}
	})

	t.Run("FR-CON-05 signed ray revocation", func(t *testing.T) {
		roots := []*x509.Certificate{ca.Root}
		if err := target.VerifyRayRevocation(ca.RayRevocation(exampleRayID, now), exampleRayID, roots, now); err != nil {
			t.Fatalf("valid revocation refused: %v", err)
		}
		cases := map[string]*commonv1.SignedMessage{
			"another ray":        ca.RayRevocation("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a99", now),
			"signed by a rogue":  rogue.RayRevocation(exampleRayID, now),
			"issued in 1 minute": ca.RayRevocation(exampleRayID, now.Add(time.Minute)),
			"missing":            nil,
		}
		tampered := ca.RayRevocation(exampleRayID, now)
		tampered.Signature[0] ^= 1
		cases["bad signature"] = tampered
		wrongType := proto.Clone(ca.RayRevocation(exampleRayID, now)).(*commonv1.SignedMessage)
		wrongType.PayloadType = raytrust.RootRotationType
		cases["other payload type"] = wrongType
		for name, m := range cases {
			if err := target.VerifyRayRevocation(m, exampleRayID, roots, now); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	})

	t.Run("NFR-SEC-03 ray revocation verifies at issued_at", func(t *testing.T) {
		// A signer certificate that expired before now but was valid when
		// the revocation was signed: a ray that reconnects days later still
		// accepts it.
		issued := now.Add(-30 * time.Minute)
		old := fakes.Signer{Key: ca.Signer.Key, Chain: ca.IssueSigner(ca.Signer.Key, issued.Add(-10*time.Minute), issued.Add(10*time.Minute))}
		m := old.Sign(t, raytrust.RayRevocationType, &tunnelv1.RayRevocation{RayId: exampleRayID, IssuedAt: timestamppb.New(issued)})
		if err := target.VerifyRayRevocation(m, exampleRayID, []*x509.Certificate{ca.Root}, now); err != nil {
			t.Fatalf("revocation signed under a since expired signer certificate refused: %v", err)
		}
		bad := old.Sign(t, raytrust.RayRevocationType, &tunnelv1.RayRevocation{RayId: exampleRayID, IssuedAt: timestamppb.New(now)})
		if err := target.VerifyRayRevocation(bad, exampleRayID, []*x509.Certificate{ca.Root}, now); err == nil {
			t.Fatal("revocation dated outside its signer certificate accepted")
		}
	})

	t.Run("FR-CON-02 published root is added", func(t *testing.T) {
		out := apply(t, anchorsA(), ca.RootRotation(next, published, now), now)
		if !out.Has(next.Fingerprint()) || !out.Has(ca.Fingerprint()) {
			t.Fatalf("anchors %v, want root A and root B", out.Fingerprints())
		}
	})

	t.Run("NFR-SEC-03 a data plane cannot inject a root", func(t *testing.T) {
		// Signed by a root the ray does not hold, while claiming root A as
		// the previous root.
		forged := rogue.RootRotation(next, published, now)
		forged = resign(t, rogue.Signer, forged, func(rr *tunnelv1.RootRotation) { rr.PreviousRootSha256 = ca.SHA256() })
		refuse(t, anchorsA(), forged, now)
		// A valid message whose payload was altered after signing.
		altered := proto.Clone(ca.RootRotation(next, published, now)).(*commonv1.SignedMessage)
		rr := &tunnelv1.RootRotation{}
		_ = proto.Unmarshal(altered.Payload, rr)
		rr.RootCertificate = rogue.Root.Raw
		altered.Payload, _ = proto.Marshal(rr)
		refuse(t, anchorsA(), altered, now)
		// Previous root unknown to the ray.
		refuse(t, anchorsA(), rogue.RootRotation(next, published, now), now)
	})

	t.Run("NFR-SEC-03 replay and time window", func(t *testing.T) {
		m := ca.RootRotation(next, published, now)
		out := apply(t, anchorsA(), m, now)
		refuse(t, out, m, now)
		refuse(t, anchorsA(), ca.RootRotation(next, published, now.Add(-25*time.Hour)), now)
		refuse(t, anchorsA(), ca.RootRotation(next, published, now.Add(2*time.Minute)), now)
		long := resign(t, ca.Signer, m, func(rr *tunnelv1.RootRotation) {
			rr.ExpiresAt = timestamppb.New(now.Add(raytrust.MaxRootRotationValidity + time.Hour))
		})
		refuse(t, anchorsA(), long, now)
	})

	t.Run("FR-CON-02 a ray that missed the publish window catches up", func(t *testing.T) {
		// After the switch the control plane signs with a key certified by
		// root B and endorses it from root A
		// (spiffe://zeroray/signer/root-endorsement).
		endorsed := ca.Endorse(next)
		sw := resign(t, endorsed, ca.RootRotation(next, switched, now), func(*tunnelv1.RootRotation) {})
		out := apply(t, anchorsA(), sw, now)
		if !out.Has(next.Fingerprint()) {
			t.Fatal("root B not added from SWITCHED")
		}
		// The same message signed only under root B cannot reach a ray
		// that holds only root A.
		refuse(t, anchorsA(), resign(t, next.Signer, sw, func(*tunnelv1.RootRotation) {}), now)
		// An endorsement certificate signs RootRotation messages only.
		rev := endorsed.Sign(t, raytrust.RayRevocationType, &tunnelv1.RayRevocation{RayId: exampleRayID, IssuedAt: timestamppb.New(now)})
		if err := target.VerifyRayRevocation(rev, exampleRayID, []*x509.Certificate{ca.Root}, now); err == nil {
			t.Fatal("ray revocation signed under an endorsement certificate accepted")
		}
	})

	t.Run("NFR-SEC-03 re-signed messages of the same phase", func(t *testing.T) {
		a := apply(t, anchorsA(), ca.RootRotation(next, published, now.Add(-2*time.Hour)), now)
		a = apply(t, a, ca.RootRotation(next, published, now.Add(-time.Hour)), now)
		a = apply(t, a, ca.RootRotation(next, switched, now.Add(-30*time.Minute)), now)
		a = apply(t, a, resign(t, ca.Endorse(next), ca.RootRotation(next, switched, now), func(*tunnelv1.RootRotation) {}), now)
		if !a.Has(next.Fingerprint()) {
			t.Fatal("root B lost")
		}
		// Back to PUBLISHED after SWITCHED is refused even when newer.
		refuse(t, a, ca.RootRotation(next, published, now.Add(time.Second)), now)
	})

	t.Run("NFR-SEC-03 entries apply in issued_at order", func(t *testing.T) {
		// Rotation A to B retires while rotation B to C is published. The
		// control plane computes trusted_root_sha256 at signing from the
		// live roots then: before C was published only B; delivered in
		// reverse order, the ray must still end with B and C.
		third := fakes.NewComponentCA(t, "root C")
		held := raytrust.NewAnchors([]*x509.Certificate{ca.Root, next.Root})
		retire := ca.RootRotationWith(next, retired, now.Add(-time.Hour), next.Signer, [][]byte{next.SHA256()})
		publishC := next.RootRotationWith(third, published, now.Add(-30*time.Minute), next.Signer, nil)
		got := target.ApplyRootRotations(held, []*commonv1.SignedMessage{publishC, retire}, now)
		if f := got.Fingerprints(); len(f) != 2 || !got.Has(next.Fingerprint()) || !got.Has(third.Fingerprint()) {
			t.Fatalf("anchors %v, want root B and root C", f)
		}
		// Signed after C was published, RETIRED lists C as live.
		retireLater := ca.RootRotationWith(next, retired, now, next.Signer, [][]byte{next.SHA256(), third.SHA256()})
		got = target.ApplyRootRotations(held, []*commonv1.SignedMessage{retireLater, publishC}, now)
		if f := got.Fingerprints(); len(f) != 2 || !got.Has(third.Fingerprint()) {
			t.Fatalf("anchors %v, want root B and root C", f)
		}
		// An older RETIRED that arrives in a later TrustUpdate, after the
		// newer PUBLISHED of C was applied, keeps C.
		got = target.ApplyRootRotations(held, []*commonv1.SignedMessage{publishC}, now)
		got = target.ApplyRootRotations(got, []*commonv1.SignedMessage{retire}, now)
		if f := got.Fingerprints(); len(f) != 2 || !got.Has(next.Fingerprint()) || !got.Has(third.Fingerprint()) {
			t.Fatalf("anchors %v after a late older RETIRED, want root B and root C", f)
		}
		// One bad entry is skipped, the valid ones still apply.
		bad := rogue.RootRotation(third, published, now.Add(-10*time.Minute))
		got = target.ApplyRootRotations(raytrust.NewAnchors([]*x509.Certificate{ca.Root}), []*commonv1.SignedMessage{bad, ca.RootRotation(next, published, now)}, now)
		if !got.Has(next.Fingerprint()) || got.Has(third.Fingerprint()) {
			t.Fatalf("anchors %v, want root A and root B", got.Fingerprints())
		}
	})

	t.Run("FR-CON-02 enrollment response", func(t *testing.T) {
		leafA := []*x509.Certificate{ca.IssueRayCertificate(exampleRayID)}
		leafB := []*x509.Certificate{next.IssueRayCertificate(exampleRayID)}
		pins := []string{ca.Fingerprint()}
		if a, err := target.VerifyEnrollment([]*x509.Certificate{ca.Root, rogue.Root}, pins, nil, leafA, now); err != nil || a.Has(rogue.Fingerprint()) {
			t.Fatalf("pinned enrollment: %v, %v", a, err)
		}
		// An emergency switch after the token was created: the leaf comes
		// from root B, which the pinned ray learns from the signed rotation.
		sw := resign(t, ca.Endorse(next), ca.RootRotation(next, switched, now), func(*tunnelv1.RootRotation) {})
		if a, err := target.VerifyEnrollment([]*x509.Certificate{ca.Root, next.Root}, pins, []*commonv1.SignedMessage{sw}, leafB, now); err != nil || !a.Has(next.Fingerprint()) {
			t.Fatalf("pinned enrollment after a switch: %v, %v", a, err)
		}
		// Without the rotation (an old data plane) the same response is refused.
		if _, err := target.VerifyEnrollment([]*x509.Certificate{ca.Root, next.Root}, pins, nil, leafB, now); err == nil {
			t.Fatal("leaf from an unpinned root accepted without a signed rotation")
		}
		// A substituted bundle and leaf.
		if _, err := target.VerifyEnrollment([]*x509.Certificate{rogue.Root}, pins, nil, []*x509.Certificate{rogue.IssueRayCertificate(exampleRayID)}, now); err == nil {
			t.Fatal("substituted CA bundle accepted")
		}
		// Without a pin the bundle is trusted on first use.
		if _, err := target.VerifyEnrollment([]*x509.Certificate{rogue.Root}, nil, nil, []*x509.Certificate{rogue.IssueRayCertificate(exampleRayID)}, now); err != nil {
			t.Fatalf("unpinned enrollment: %v", err)
		}
	})

	t.Run("NFR-SEC-03 retirement removes the previous root and endorsed roots", func(t *testing.T) {
		a := apply(t, anchorsA(), ca.RootRotation(next, published, now.Add(-2*time.Hour)), now)
		a = apply(t, a, ca.RootRotation(next, switched, now.Add(-time.Hour)), now)
		// A root endorsed under root A without a self-retirement (ADR-0094
		// residual risk: a self-retiring attacker is not stopped here).
		a = apply(t, a, ca.RootRotation(rogue, published, now.Add(-time.Hour)), now)
		a = apply(t, a, ca.RootRotation(next, retired, now), now)
		if got := a.Fingerprints(); len(got) != 1 || got[0] != next.Fingerprint() {
			t.Fatalf("anchors after retirement %v, want root B only", got)
		}
		// RETIRED must be signed under the new root, never the old one.
		b := apply(t, anchorsA(), ca.RootRotation(next, published, now.Add(-time.Hour)), now)
		refuse(t, b, resign(t, ca.Signer, ca.RootRotation(next, retired, now), func(*tunnelv1.RootRotation) {}), now)
		// A ray that never learned root B cannot apply RETIRED.
		refuse(t, anchorsA(), ca.RootRotation(next, retired, now), now)
		// RETIRED that would drop the new root is malformed.
		refuse(t, b, resign(t, next.Signer, ca.RootRotation(next, retired, now), func(rr *tunnelv1.RootRotation) {
			rr.TrustedRootSha256 = [][]byte{ca.SHA256()}
		}), now)
	})

	t.Run("NFR-SEC-03 withdrawn root is removed for good", func(t *testing.T) {
		a := apply(t, anchorsA(), ca.RootRotation(next, published, now.Add(-time.Hour)), now)
		a = apply(t, a, ca.RootRotation(next, withdrawn, now.Add(-30*time.Minute)), now)
		if a.Has(next.Fingerprint()) || !a.Has(ca.Fingerprint()) {
			t.Fatalf("anchors after withdrawal %v, want root A only", a.Fingerprints())
		}
		refuse(t, a, ca.RootRotation(next, published, now), now)
		refuse(t, a, ca.RootRotation(next, switched, now), now)
		// A root that has signed is never withdrawn.
		s := apply(t, anchorsA(), ca.RootRotation(next, switched, now.Add(-time.Hour)), now)
		refuse(t, s, ca.RootRotation(next, withdrawn, now), now)
	})

	t.Run("NFR-SEC-03 malformed root rotations", func(t *testing.T) {
		base := ca.RootRotation(next, published, now)
		for name, edit := range map[string]func(*tunnelv1.RootRotation){
			"unspecified phase":   func(rr *tunnelv1.RootRotation) { rr.Phase = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_UNSPECIFIED },
			"short previous hash": func(rr *tunnelv1.RootRotation) { rr.PreviousRootSha256 = rr.PreviousRootSha256[:16] },
			"new equals previous": func(rr *tunnelv1.RootRotation) { rr.RootCertificate = ca.Root.Raw },
			"not a certificate":   func(rr *tunnelv1.RootRotation) { rr.RootCertificate = []byte("not DER") },
			"trusted set when not retired": func(rr *tunnelv1.RootRotation) {
				rr.TrustedRootSha256 = [][]byte{next.SHA256()}
			},
			"no expiry": func(rr *tunnelv1.RootRotation) { rr.ExpiresAt = nil },
		} {
			t.Run(name, func(t *testing.T) { refuse(t, anchorsA(), resign(t, ca.Signer, base, edit), now) })
		}
		wrongType := proto.Clone(base).(*commonv1.SignedMessage)
		wrongType.PayloadType = raytrust.RayRevocationType
		refuse(t, anchorsA(), wrongType, now)
	})
}

func equalAnchors(a, b *raytrust.Anchors) bool {
	fa, fb := a.Fingerprints(), b.Fingerprints()
	if len(fa) != len(fb) || len(a.Applied) != len(b.Applied) {
		return false
	}
	for i := range fa {
		if fa[i] != fb[i] {
			return false
		}
	}
	for k, v := range a.Applied {
		if w, ok := b.Applied[k]; !ok || w.Phase != v.Phase || !w.IssuedAt.Equal(v.IssuedAt) {
			return false
		}
	}
	return true
}
