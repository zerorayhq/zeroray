package edge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// rotationMsg returns a listed root rotation as WS11 publishes it in
// TrustBundle.ray_root_rotations. The signature is not set: the data plane
// does not verify these messages.
func rotationMsg(t *testing.T, newRoot, prev *mtlstest.CA, phase tunnelv1.RootRotationPhase, signFrom, issued time.Time) *commonv1.SignedMessage {
	t.Helper()
	sum := sha256.Sum256(prev.Cert.Raw)
	payload, err := proto.Marshal(&tunnelv1.RootRotation{
		RootCertificate:    newRoot.Cert.Raw,
		PreviousRootSha256: sum[:],
		Phase:              phase,
		SignFrom:           timestamppb.New(signFrom),
		IssuedAt:           timestamppb.New(issued),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.SignedMessage{PayloadType: raytrust.RootRotationType, Payload: payload}
}

func bundleOf(roots []*mtlstest.CA, ms ...*commonv1.SignedMessage) *edgev1.TrustBundle {
	tb := &edgev1.TrustBundle{RayRootRotations: ms}
	for _, r := range roots {
		tb.ComponentCaCertificates = append(tb.ComponentCaCertificates, r.Cert.Raw)
	}
	return tb
}

const (
	published = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED
	switched  = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED
	retired   = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED
	withdrawn = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_WITHDRAWN
)

// TestCurrentSigningRoot_FR_CRT_05 derives the current signing root from
// the trust bundle in every phase of a planned and an emergency rotation
// (ADR-0047 decisions 1 to 4 and 7).
func TestCurrentSigningRoot_FR_CRT_05(t *testing.T) {
	r0, r1, r2, r3 := mtlstest.NewCA(t, "root-0"), mtlstest.NewCA(t, "root-1"), mtlstest.NewCA(t, "root-2"), mtlstest.NewCA(t, "root-3")
	now := time.Now()
	future, past := now.Add(21*24*time.Hour), now.Add(-time.Hour)
	skewed := now.Add(-rootSwitchSkew / 2)
	garbage := &commonv1.SignedMessage{PayloadType: raytrust.RootRotationType, Payload: []byte{0xff, 0xff}}
	for _, tc := range []struct {
		name string
		tb   *edgev1.TrustBundle
		want *mtlstest.CA
		next time.Time
	}{
		{"one root, no rotation", bundleOf([]*mtlstest.CA{r1}), r1, time.Time{}},
		{"planned publish: the new root does not sign before sign_from",
			bundleOf([]*mtlstest.CA{r2, r1}, rotationMsg(t, r2, r1, published, future, now)), r1, future.Add(rootSwitchSkew)},
		{"sign_from passed by less than the clock skew: not signing yet",
			bundleOf([]*mtlstest.CA{r2, r1}, rotationMsg(t, r2, r1, published, skewed, past)), r1, skewed.Add(rootSwitchSkew)},
		{"sign_from passed before the control plane re-signed the message",
			bundleOf([]*mtlstest.CA{r2, r1}, rotationMsg(t, r2, r1, published, past, past.Add(-time.Hour))), r2, time.Time{}},
		{"switched", bundleOf([]*mtlstest.CA{r2, r1}, rotationMsg(t, r2, r1, switched, past, now)), r2, time.Time{}},
		{"switched with a data plane clock behind sign_from",
			bundleOf([]*mtlstest.CA{r2, r1}, rotationMsg(t, r2, r1, switched, now.Add(time.Minute), now)), r2, time.Time{}},
		{"previous root retired", bundleOf([]*mtlstest.CA{r2}, rotationMsg(t, r2, r1, retired, past, now)), r2, time.Time{}},
		{"emergency supersedes a published root",
			bundleOf([]*mtlstest.CA{r3, r1}, rotationMsg(t, r2, r1, withdrawn, future, now), rotationMsg(t, r3, r1, switched, now, now)), r3, time.Time{}},
		{"next rotation published after a retired one",
			bundleOf([]*mtlstest.CA{r3, r2}, rotationMsg(t, r2, r1, retired, past, past), rotationMsg(t, r3, r2, published, future, now)), r2, future.Add(rootSwitchSkew)},
		{"emergency root without a message: bundle order, not the root a message names",
			bundleOf([]*mtlstest.CA{r3, r1}, rotationMsg(t, r1, r0, retired, past, past)), r3, time.Time{}},
		{"no rotation listed: WS11 bundle order", bundleOf([]*mtlstest.CA{r2, r1}), r2, time.Time{}},
		{"unreadable message ignored", bundleOf([]*mtlstest.CA{r1}, garbage), r1, time.Time{}},
		{"empty bundle", bundleOf(nil), nil, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := currentSigningRoot(tc.tb, now)
			switch {
			case tc.want == nil && got.cert != nil:
				t.Fatalf("current root %s, want none", got.cert.Subject.CommonName)
			case tc.want != nil && (got.cert == nil || !got.cert.Equal(tc.want.Cert)):
				t.Fatalf("current root %v, want %s", got.cert, tc.want.Cert.Subject.CommonName)
			}
			if !got.nextSignFrom.Equal(tc.next) {
				t.Fatalf("next sign_from %v, want %v", got.nextSignFrom, tc.next)
			}
		})
	}
}

func leafFrom(t *testing.T, ca *mtlstest.CA) *x509.Certificate {
	t.Helper()
	return ca.Issue(t, mtlstest.Options{Server: true, Client: true}).Leaf
}

// TestRootSwitchPlanPacing_FR_CRT_05 checks the pacing of the early
// renewal: a bounded jitter, idempotence when the same bundle is applied
// again, a further switch that does not postpone the renewal, one early
// renewal per current root and a minimum interval between them.
func TestRootSwitchPlanPacing_FR_CRT_05(t *testing.T) {
	r1, r2, r3 := mtlstest.NewCA(t, "root-1"), mtlstest.NewCA(t, "root-2"), mtlstest.NewCA(t, "root-3")
	now := time.Now()
	sw2 := bundleOf([]*mtlstest.CA{r2, r1}, rotationMsg(t, r2, r1, switched, now, now))
	old := leafFrom(t, r1)

	t.Run("jitter stays in its window", func(t *testing.T) {
		for range 200 {
			var rs rootSwitch
			rs.setBundle(sw2)
			due, _ := rs.plan(old, now)
			if d := due.Sub(now); d < 0 || d >= rootSwitchJitter {
				t.Fatalf("early renewal after %v, want within [0, %v)", d, rootSwitchJitter)
			}
		}
	})

	t.Run("nothing to do", func(t *testing.T) {
		var rs rootSwitch
		if due, _ := rs.plan(old, now); !due.IsZero() {
			t.Fatal("early renewal before any configuration")
		}
		rs.setBundle(bundleOf([]*mtlstest.CA{r2, r1}, rotationMsg(t, r2, r1, published, now.Add(time.Hour), now)))
		if due, reeval := rs.plan(old, now); !due.IsZero() || !reeval.Equal(now.Add(time.Hour+rootSwitchSkew)) {
			t.Fatalf("publish phase: due %v, reeval %v; want none and sign_from", due, reeval)
		}
		rs.setBundle(sw2)
		if due, _ := rs.plan(leafFrom(t, r2), now); !due.IsZero() {
			t.Fatal("early renewal of a certificate from the current root")
		}
	})

	t.Run("same snapshot again keeps the due time", func(t *testing.T) {
		rs := rootSwitch{jitter: func(time.Duration) time.Duration { return time.Minute }}
		rs.setBundle(sw2)
		due, _ := rs.plan(old, now)
		rs.jitter = func(time.Duration) time.Duration { return 4 * time.Minute }
		rs.setBundle(proto.Clone(sw2).(*edgev1.TrustBundle))
		if again, _ := rs.plan(old, now.Add(30*time.Second)); !again.Equal(due) {
			t.Fatalf("due moved from %v to %v on the same snapshot", due, again)
		}
		// A further switch while one is pending keeps the due time too.
		rs.setBundle(bundleOf([]*mtlstest.CA{r3, r1}, rotationMsg(t, r3, r1, switched, now, now)))
		if again, _ := rs.plan(old, now.Add(40*time.Second)); !again.Equal(due) {
			t.Fatalf("a further switch moved the due time from %v to %v", due, again)
		}
		if was, off := rs.renewed(leafFrom(t, r3), true, due); !was || off {
			t.Fatalf("renewed = %v, %v; want the pending switch to root-3 done", was, off)
		}
	})

	t.Run("one early renewal per root, then the minimum interval", func(t *testing.T) {
		rs := rootSwitch{jitter: func(time.Duration) time.Duration { return 0 }}
		rs.setBundle(sw2)
		due, _ := rs.plan(old, now)
		// The control plane still issued from root-1: logged, not retried.
		if was, off := rs.renewed(leafFrom(t, r1), true, due); !was || !off {
			t.Fatalf("renewed = %v, %v; want done and off target", was, off)
		}
		for i := range 3 {
			rs.setBundle(proto.Clone(sw2).(*edgev1.TrustBundle))
			if d, _ := rs.plan(old, due.Add(time.Duration(i)*time.Hour)); !d.IsZero() {
				t.Fatal("second early renewal for the same root")
			}
		}
		rs.setBundle(bundleOf([]*mtlstest.CA{r3, r1}, rotationMsg(t, r3, r1, switched, now, now)))
		next, _ := rs.plan(old, due.Add(time.Minute))
		if want := due.Add(rootSwitchMinInterval); !next.Equal(want) {
			t.Fatalf("next early renewal at %v, want %v (minimum interval)", next, want)
		}
	})
}

// fakeEnrollment issues the data plane certificate from one CA and counts
// the renewals (IF-2 RenewDataplaneCertificate).
type fakeEnrollment struct {
	edgev1.EnrollmentServiceClient
	issuer atomic.Pointer[mtlstest.CA]
	bundle string
	calls  atomic.Int32
}

func (f *fakeEnrollment) RenewDataplaneCertificate(_ context.Context, req *edgev1.RenewDataplaneCertificateRequest, _ ...grpc.CallOption) (*edgev1.RenewDataplaneCertificateResponse, error) {
	f.calls.Add(1)
	block, _ := pem.Decode([]byte(req.GetCsrPem()))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	ca := f.issuer.Load()
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: csr.Subject, URIs: csr.URIs,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, csr.PublicKey, ca.Key)
	if err != nil {
		return nil, err
	}
	return &edgev1.RenewDataplaneCertificateResponse{
		CertificatePem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		CaBundlePem:    f.bundle, NotAfter: timestamppb.New(tmpl.NotAfter)}, nil
}

func pemOf(cas ...*mtlstest.CA) string {
	var out []byte
	for _, c := range cas {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Cert.Raw})...)
	}
	return string(out)
}

type loopFixture struct {
	id     *Identity
	enroll *fakeEnrollment
	s      *LinkListener
	jitter func() []time.Duration
}

// newLoopFixture runs RenewLoop for a replica whose certificate comes from
// r1; the fake control plane issues from r1 until the test switches it.
func newLoopFixture(t *testing.T, r1, r2 *mtlstest.CA) *loopFixture {
	t.Helper()
	dir := t.TempDir()
	id0 := mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-0"}
	certFile, keyFile := mtlstest.WriteFiles(t, dir, r1.Issue(t, mtlstest.Options{URIs: []*url.URL{id0.URL()}, Server: true, Client: true}))
	caFile := filepath.Join(dir, "bundle.crt")
	if err := writeFileAtomic(caFile, []byte(pemOf(r1, r2))); err != nil {
		t.Fatal(err)
	}
	id, err := NewIdentity("dp-0", certFile, keyFile, caFile)
	if err != nil {
		t.Fatal(err)
	}
	enroll := &fakeEnrollment{bundle: pemOf(r2, r1)}
	enroll.issuer.Store(r1)
	var jitterMu sync.Mutex
	var jitterMax []time.Duration
	s := &LinkListener{Identity: id, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.rootSwitch.jitter = func(d time.Duration) time.Duration {
		jitterMu.Lock()
		jitterMax = append(jitterMax, d)
		jitterMu.Unlock()
		return 50 * time.Millisecond
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.RenewLoop(ctx, enroll) }()
	t.Cleanup(func() { cancel(); <-done })
	return &loopFixture{id: id, enroll: enroll, s: s, jitter: func() []time.Duration {
		jitterMu.Lock()
		defer jitterMu.Unlock()
		return append([]time.Duration(nil), jitterMax...)
	}}
}

func (f *loopFixture) waitOn(t *testing.T, root *mtlstest.CA, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !chainsTo(f.id.Certificate().Leaf, root.Cert) {
		if time.Now().After(deadline) {
			t.Fatalf("certificate not renewed onto %s (%d renewals)", root.Cert.Subject.CommonName, f.enroll.calls.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestEdgeLinkCertificateFollowsRootSwitch_FR_CRT_05 runs RenewLoop with a
// certificate from root-1: the publish phase does not renew; a switch to
// root-2 renews once, within the jitter and long before two thirds of the
// lifetime, onto root-2; the same snapshot applied again renews no more.
func TestEdgeLinkCertificateFollowsRootSwitch_FR_CRT_05(t *testing.T) {
	r1, r2 := mtlstest.NewCA(t, "root-1"), mtlstest.NewCA(t, "root-2")
	f := newLoopFixture(t, r1, r2)

	now := time.Now()
	f.s.TrustBundleChanged(bundleOf([]*mtlstest.CA{r2, r1}, rotationMsg(t, r2, r1, published, now.Add(time.Hour), now)))
	time.Sleep(300 * time.Millisecond)
	if n := f.enroll.calls.Load(); n != 0 {
		t.Fatalf("%d renewals in the publish phase, want 0", n)
	}

	f.enroll.issuer.Store(r2)
	sw := bundleOf([]*mtlstest.CA{r2, r1}, rotationMsg(t, r2, r1, switched, now, now))
	f.s.TrustBundleChanged(sw)
	f.waitOn(t, r2, 5*time.Second)
	for range 3 {
		f.s.TrustBundleChanged(proto.Clone(sw).(*edgev1.TrustBundle))
		time.Sleep(100 * time.Millisecond)
	}
	if n := f.enroll.calls.Load(); n != 1 {
		t.Fatalf("%d renewals, want exactly 1 after the switch", n)
	}
	if j := f.jitter(); len(j) != 1 || j[0] != rootSwitchJitter {
		t.Fatalf("jitter drawn %v, want once from [0, %v)", j, rootSwitchJitter)
	}
}

// TestEdgeLinkRenewalWakesAtSignFrom_FR_CRT_05 checks that RenewLoop wakes
// when a published root starts to sign (sign_from plus the clock skew)
// without a new configuration revision, and then renews onto it.
func TestEdgeLinkRenewalWakesAtSignFrom_FR_CRT_05(t *testing.T) {
	r1, r2 := mtlstest.NewCA(t, "root-1"), mtlstest.NewCA(t, "root-2")
	f := newLoopFixture(t, r1, r2)
	f.enroll.issuer.Store(r2)
	now := time.Now()
	// The new root signs 2 s from now; the negative check runs well before
	// that, so a loaded runner does not reach the target first.
	signs := now.Add(2 * time.Second)
	f.s.TrustBundleChanged(bundleOf([]*mtlstest.CA{r2, r1}, rotationMsg(t, r2, r1, published, signs.Add(-rootSwitchSkew), now)))
	time.Sleep(500 * time.Millisecond)
	if n := f.enroll.calls.Load(); n != 0 {
		t.Fatalf("%d renewals before the new root signs, want 0", n)
	}
	f.waitOn(t, r2, 10*time.Second)
	if time.Now().Before(signs) {
		t.Fatal("renewed before sign_from plus the clock skew")
	}
	if n := f.enroll.calls.Load(); n != 1 {
		t.Fatalf("%d renewals, want 1", n)
	}
}
