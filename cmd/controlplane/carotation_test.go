package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
	"github.com/zerorayhq/zeroray/internal/ray/agent"
)

// testRay is a ray's certificate state (WS5's agent.State, with its real
// trust rules) fed by WS11's EnrollmentService directly, the service the
// data plane relays IF-4 enrollment and renewal to.
type testRay struct {
	t     *testing.T
	svc   *pki.Service
	state *agent.State
	key   *ecdsa.PrivateKey
}

// rayCSR returns a fresh TLS key with its CSR and a credential key.
func rayCSR(t *testing.T) (*ecdsa.PrivateKey, []byte, *ecdh.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "zeroray-ray"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key, csr, cred
}

// rayProof is the IF-4 credential key proof: label, 0x00, credential key,
// SHA-256 of the CSR and, at renewal, the current serial, signed by key.
func rayProof(t *testing.T, key *ecdsa.PrivateKey, label string, credPub, csr, serial []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(csr)
	in := append(append(append([]byte(label), 0), credPub...), sum[:]...)
	digest := sha256.Sum256(append(in, serial...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func csrPEM(csr []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))
}

// enrollTestRay enrolls a ray with the token and pins the token's CA
// fingerprints, applying the signed root rotations of the response as the
// ray does (ADR-0094 decision 1).
func enrollTestRay(t *testing.T, svc *pki.Service, token string, pins []string) *testRay {
	t.Helper()
	st, err := agent.OpenState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, csr, cred := rayCSR(t)
	credPub := cred.PublicKey().Bytes()
	resp, err := svc.EnrollmentServer().Enroll(context.Background(), &edgev1.EnrollRequest{
		Token: token, CsrPem: csrPEM(csr), CredentialPublicKey: credPub,
		CredentialKeyProof: rayProof(t, key, "zeroray/ray-credential-key/v1", credPub, csr, nil),
		Hostname:           "ray.internal.example.com", Version: "1.0.0", ClientIp: "192.0.2.30", RequestId: "req-enroll",
	})
	if err != nil {
		t.Fatal(err)
	}
	id := &agent.Identity{RayID: resp.GetRayId(), RayGroupID: resp.GetRayGroupId(), TunnelEndpoints: []string{"tunnel.access.example.com:443"}}
	if err := st.Store(id, &agent.Issued{Key: key, CredentialKey: cred, CertPEM: []byte(resp.GetCertificatePem()),
		CAPEM: []byte(resp.GetCaBundlePem()), NotAfter: resp.GetNotAfter().AsTime(), RenewAfter: resp.GetRenewAfter().AsTime(),
		Pins: pins, RootRotations: resp.GetRootRotations()}, time.Now()); err != nil {
		t.Fatalf("ray enrollment not accepted by the agent: %v", err)
	}
	return &testRay{t: t, svc: svc, state: st, key: key}
}

// renew renews the ray's certificate and returns the agent's verdict on
// the issued certificate. WS11 refusing the renewal fails the test.
func (r *testRay) renew() error {
	t := r.t
	t.Helper()
	cur := r.leaf()
	key, csr, cred := rayCSR(t)
	credPub := cred.PublicKey().Bytes()
	resp, err := r.svc.EnrollmentServer().RenewCertificate(context.Background(), &edgev1.RenewCertificateRequest{
		CsrPem: csrPEM(csr), ClientCertificateChain: [][]byte{cur.Raw}, CredentialPublicKey: credPub,
		CredentialKeyProof: rayProof(t, r.key, "zeroray/ray-credential-key-renew/v1", credPub, csr, cur.SerialNumber.Bytes()),
		Version:            "1.0.0", ClientIp: "192.0.2.30", RequestId: "req-renew",
	})
	if err != nil {
		t.Fatalf("WS11 refused the ray renewal: %v", err)
	}
	err = r.state.Store(nil, &agent.Issued{Key: key, CredentialKey: cred, CertPEM: []byte(resp.GetCertificatePem()),
		CAPEM: []byte(resp.GetCaBundlePem()), NotAfter: resp.GetNotAfter().AsTime(), RenewAfter: resp.GetRenewAfter().AsTime()}, time.Now())
	if err == nil {
		r.key = key
	}
	return err
}

func (r *testRay) leaf() *x509.Certificate {
	r.t.Helper()
	c := r.state.Certificate()
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		r.t.Fatal(err)
	}
	return leaf
}

// chainsTo reports whether cert verifies against pool now for usage.
func chainsTo(cert *x509.Certificate, pool *x509.CertPool, usage x509.ExtKeyUsage) bool {
	_, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{usage}})
	return err == nil
}

func rootPool(t *testing.T, ca pki.ComponentCA) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(ca.CertificatePEM)) {
		t.Fatal("root PEM")
	}
	return pool
}

// bundleOf is the data planes' trust: the component CA roots of the
// current trust bundle (configuration revisions carry it).
func bundleOf(t *testing.T, svc *pki.Service) *x509.CertPool {
	t.Helper()
	tb, err := svc.TrustBundle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	for _, der := range tb.GetComponentCaCertificates() {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		pool.AddCert(c)
	}
	return pool
}

// TestComponentCARotationEndToEnd_FR_CRT_04_FR_CRT_05 is the control plane's end to
// end evidence for a planned component CA root rotation (#42 item 3,
// ADR-0047, FR-CRT-04, NFR-HA-02) with lifetimes of seconds: two WS4 data
// plane replicas renew over their edge links, the dialer replaces their
// links as in production, and the edge link rereads the roots on its own;
// the operator drives every step through `controlplane pki` (rotate-ca,
// ca-status, retire-ca) and the control plane is never restarted.
//   - Publish: the new root is trusted everywhere at once, the old root
//     keeps signing, and the data planes learn the new root at their next
//     renewal.
//   - Switch: data plane renewals and the control plane's certificate move
//     to the new root, and links presenting them are admitted.
//   - Retire: refused before retire_after, accepted at retire_after, after
//     which the trust bundle holds only the new root.
//   - Neither data plane is ever without an edge link, and WS11 audits no
//     certificate failure.
//
// Rays (ADR-0094, NFR-SEC-03): rays enroll with the token's CA
// fingerprints pinned unless noted. A ray enrolled before the rotation renews during the
// publish window, applies the trust bundle's signed PUBLISHED and SWITCHED
// messages to its agent state, as WS5's agent does with TrustUpdate, and
// renews onto the new root after the switch without a new enrollment. A ray
// enrolled before the rotation that never applies them (a ray built before
// ADR-0094, or one that never connected) learns no root from a relayed
// renewal (ADR-0015 decision 7), so it refuses its first renewal after the
// switch and has to enroll again; the ADR-0047 amendment of 2026-12-31
// records this for older rays. A ray enrolled again inside the publish
// window (without a pin) anchors on both roots and renews onto the new root
// after the switch, and a ray enrolled after the switch with the token's
// pin anchors on the new root only. Ray tokens carry the live fingerprints,
// and a ray holding only the old root also gets the new root from the
// SWITCHED message alone.
func TestComponentCARotationEndToEnd_FR_CRT_04_FR_CRT_05(t *testing.T) {
	if edgeLinkCheckInterval < time.Minute {
		t.Fatalf("check interval %v; this test needs the default", edgeLinkCheckInterval)
	}
	ttl := edgeLinkTrustTTL
	edgeLinkTrustTTL = 200 * time.Millisecond
	t.Cleanup(func() { edgeLinkTrustTTL = ttl })
	const publishWindow = 8 * time.Second
	cfg := pki.Config{AllowSoftwareKeys: true, ComponentCertLifetime: 6 * time.Second, LeafBackdate: time.Second,
		RayCertLifetime: time.Minute, CAPublishWindow: publishWindow, TunnelEndpoints: []string{"tunnel.access.example.com:443"}}
	// Serials of the data plane leaves the link check admitted or kept.
	var keptMu sync.Mutex
	kept := map[string]bool{}
	wrap := func(check func(context.Context, [][]byte) (edgelink.LinkAction, error)) func(context.Context, [][]byte) (edgelink.LinkAction, error) {
		return func(ctx context.Context, chain [][]byte) (edgelink.LinkAction, error) {
			a, err := check(ctx, chain)
			if err == nil && a == edgelink.LinkKeep && len(chain) > 0 {
				if leaf, perr := x509.ParseCertificate(chain[0]); perr == nil {
					keptMu.Lock()
					kept[leaf.SerialNumber.String()] = true
					keptMu.Unlock()
				}
			}
			return a, err
		}
	}
	f := newLinkFixtureConfig(t, cfg, nil, wrap)
	ctx := context.Background()
	dist := f.distributor(t)
	cctx, stopChecks := context.WithCancel(ctx)
	checks := make(chan struct{})
	go func() { defer close(checks); checkEdgeLinks(cctx, f.d, dist) }()
	t.Cleanup(func() { stopChecks(); <-checks })
	w0, w1 := watchLinks(t, f.links0, f.dp0), watchLinks(t, f.links1, f.dp1)
	for _, p := range []struct {
		ll    *edge.LinkListener
		links *edge.Links
	}{{f.ll0, f.links0}, {f.ll1, f.links1}} {
		rctx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); p.ll.RenewLoop(rctx, edgev1.NewEnrollmentServiceClient(p.links)) }()
		t.Cleanup(func() { stop(); <-done })
	}

	// The operator's `controlplane pki` runs out of process: its own WS11
	// service over the same database and key store, with the dependencies
	// openComponentCAs builds (caCommandDeps). opsSvc is replaced by one
	// whose clock is at retire_after for the retirement.
	sink, err := audit.New(f.pool, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	commandService := func(now func() time.Time) componentCAs {
		t.Helper()
		deps := caCommandDeps(f.pool, f.keys, sink, slog.New(slog.DiscardHandler))
		deps.Now = now
		svc, err := pki.New(cfg, deps)
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}
	opsSvc := commandService(nil)
	open := openComponentCAs
	openComponentCAs = func(context.Context, string, string, func(string) (string, bool)) (componentCAs, func(), error) {
		return opsSvc, func() {}, nil
	}
	t.Cleanup(func() { openComponentCAs = open })
	cli := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		err := run(ctx, append([]string{"pki"}, args...), func(string) (string, bool) { return "", false }, &out, nil)
		return out.String(), err
	}
	roots := func() []pki.ComponentCA {
		t.Helper()
		cas, err := f.svc.ComponentCAs(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return cas
	}
	// tokenPins records the ca_fingerprints of the last ray token
	// (ADR-0094 decision 1).
	var tokenPins []string
	rayToken := func() string {
		t.Helper()
		group := uuid.Must(uuid.NewV7())
		if _, err := store.InsertRayGroup(ctx, f.pool, store.RayGroup{ID: group.String(), Name: "dc-" + group.String()}); err != nil {
			t.Fatal(err)
		}
		kind := adminapi.EnrollmentTokenCreateKindRay
		resp, err := f.svc.AdminHandlers().CreateEnrollmentToken(ctx, adminapi.CreateEnrollmentTokenRequestObject{
			Body: &adminapi.EnrollmentTokenCreate{Kind: &kind, RayGroupId: &group}})
		if err != nil {
			t.Fatal(err)
		}
		issued, ok := resp.(adminapi.CreateEnrollmentToken201JSONResponse)
		if !ok {
			t.Fatalf("create ray token: %T", resp)
		}
		tokenPins = nil
		if issued.Body.CaFingerprints != nil {
			tokenPins = *issued.Body.CaFingerprints
		}
		return issued.Body.Token
	}
	cpLeaf := func() *x509.Certificate {
		t.Helper()
		c, err := f.svc.ControlPlaneCertificate(ctx, "cp-0")
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	poolHas := func(pool *x509.CertPool, root pki.ComponentCA) bool {
		blk, _ := pem.Decode([]byte(root.CertificatePEM))
		c, err := x509.ParseCertificate(blk.Bytes)
		// A self-signed root verifies against a pool exactly when the pool
		// holds it.
		return err == nil && pool != nil && chainsTo(c, pool, x509.ExtKeyUsageAny)
	}

	// pinnedRay enrolls a ray with a new token and that token's
	// ca_fingerprints pinned.
	pinnedRay := func() *testRay {
		t.Helper()
		token := rayToken()
		return enrollTestRay(t, f.svc, token, tokenPins)
	}
	oldRoot := roots()[0]
	ray := pinnedRay()
	if !slices.Equal(tokenPins, []string{oldRoot.Fingerprint}) {
		t.Fatalf("ray token ca_fingerprints %v before the rotation", tokenPins)
	}
	// legacy never applies a root rotation (a ray built before ADR-0094).
	legacy := pinnedRay()
	// rayAnchors are the anchors of a ray that holds only the old root and
	// applies the signed root rotations of the trust bundle, as a ray of
	// ADR-0094 does with TrustUpdate, computed with raytrust directly; offline
	// misses the publish window.
	rayAnchors := anchorsOfRoot(t, oldRoot)
	offline := anchorsOfRoot(t, oldRoot)
	if !chainsTo(ray.leaf(), rootPool(t, oldRoot), x509.ExtKeyUsageClientAuth) {
		t.Fatal("ray certificate before the rotation does not chain to the root")
	}

	revision := func() uint64 {
		t.Helper()
		rev, err := store.CurrentRevision(ctx, f.pool)
		if err != nil {
			t.Fatal(err)
		}
		return rev
	}

	// Publish. The operator flags are required.
	if _, err := cli(rotateCACommand); err == nil || !strings.Contains(err.Error(), "-operator and -reason are required") {
		t.Fatalf("rotate-ca without operator: %v", err)
	}
	beforeRotate := revision()
	out, err := cli(rotateCACommand, "-operator", "ops@example.com", "-reason", "planned rotation test")
	if err != nil {
		t.Fatal(err)
	}
	if rev := revision(); rev <= beforeRotate {
		t.Fatalf("rotate-ca published no configuration revision (%d, was %d)", rev, beforeRotate)
	}
	cas := roots()
	if len(cas) != 2 || cas[0].Phase != pki.CAPhasePublished || cas[1].ID != oldRoot.ID || cas[1].Phase != pki.CAPhaseCurrent {
		t.Fatalf("roots after rotate-ca: %+v", cas)
	}
	newRoot := cas[0]
	if !strings.HasPrefix(out, newRoot.Fingerprint+"\n") || !strings.Contains(out, "joinCAFingerprint") {
		t.Fatalf("rotate-ca printed:\n%s", out)
	}
	status, err := cli(caStatusCommand)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{newRoot.ID.String() + "  published  " + newRoot.Fingerprint, oldRoot.ID.String() + "  current    " + oldRoot.Fingerprint} {
		if !strings.Contains(status, want) {
			t.Fatalf("ca-status lacks %q:\n%s", want, status)
		}
	}
	if out, err := cli(retireCACommand, newRoot.ID.String(), "-operator", "ops@example.com", "-reason", "test"); err == nil ||
		!strings.Contains(err.Error(), "(component_ca_in_use)") {
		t.Fatalf("retire-ca of the published root: %v %s", err, out)
	}
	// The data planes learn the new root at their next renewal while their
	// certificates still come from the old root; the ray renews on the old
	// root too.
	eventually(t, "both data planes to trust the new root", func() bool {
		return poolHas(f.dp0.CAPool(), newRoot) && poolHas(f.dp1.CAPool(), newRoot)
	})
	if time.Now().After(newRoot.SignFrom) {
		t.Fatal("the publish window passed before the data planes renewed; the test needs a longer window")
	}
	for i, dp := range []*edge.Identity{f.dp0, f.dp1} {
		if leaf := leafOf(t, dp); !chainsTo(leaf, rootPool(t, oldRoot), x509.ExtKeyUsageServerAuth) {
			t.Fatalf("data plane %d certificate during the publish window does not chain to the old root", i)
		}
	}
	if err := ray.renew(); err != nil {
		t.Fatalf("ray renewal during the publish window: %v", err)
	}
	// A ray enrolled again inside the publish window anchors on both roots
	// (the way through the rotation for rays built before ADR-0094).
	// Enrolled without a pin: trust on first use, as rays set up without
	// ZERORAY_ENROLLMENT_CA_FINGERPRINTS.
	rayAgain := enrollTestRay(t, f.svc, rayToken(), nil)
	rayAgainPins := tokenPins
	if !poolHas(rayAgain.state.CAPool(), oldRoot) || !poolHas(rayAgain.state.CAPool(), newRoot) {
		t.Fatal("ray enrolled inside the publish window does not anchor on both roots")
	}
	if !slices.Equal(rayAgainPins, []string{oldRoot.Fingerprint, newRoot.Fingerprint}) {
		t.Fatalf("ray token ca_fingerprints %v during the publish window", rayAgainPins)
	}
	// The ray enrolled before the rotation takes the PUBLISHED message
	// through its agent state (TrustUpdate).
	if changed, errs := ray.state.ApplyRootRotations(rotationsOf(t, f.svc), time.Now()); !changed || len(errs) > 0 {
		t.Fatalf("ray applying the PUBLISHED message: changed %v, errors %v", changed, errs)
	}
	if !poolHas(ray.state.CAPool(), newRoot) {
		t.Fatal("the PUBLISHED message did not add the new root to the ray's anchors")
	}
	rayAnchors = applyRotations(t, rayAnchors, rotationsOf(t, f.svc), time.Now(), tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED)
	if !rayAnchors.Has(newRoot.Fingerprint) {
		t.Fatal("the PUBLISHED message does not add the new root")
	}
	if !chainsTo(ray.leaf(), rootPool(t, oldRoot), x509.ExtKeyUsageClientAuth) {
		t.Fatal("ray renewal during the publish window does not chain to the old root")
	}

	// Switch.
	time.Sleep(time.Until(newRoot.SignFrom) + 100*time.Millisecond)
	if cas := roots(); cas[0].Phase != pki.CAPhaseCurrent || cas[1].Phase != pki.CAPhasePrevious || cas[1].RetireAfter == nil {
		t.Fatalf("roots after the switch: %+v", cas)
	}
	newPool := rootPool(t, newRoot)
	eventually(t, "data plane and control plane certificates on the new root", func() bool {
		return chainsTo(leafOf(t, f.dp0), newPool, x509.ExtKeyUsageServerAuth) &&
			chainsTo(leafOf(t, f.dp1), newPool, x509.ExtKeyUsageServerAuth) && chainsTo(cpLeaf(), newPool, x509.ExtKeyUsageClientAuth)
	})
	for _, dp := range []*edge.Identity{f.dp0, f.dp1} {
		serial := leafOf(t, dp).SerialNumber.String()
		eventually(t, "a link presenting a new-root data plane certificate", func() bool {
			if s := leafOf(t, dp).SerialNumber.String(); s != serial && chainsTo(leafOf(t, dp), newPool, x509.ExtKeyUsageServerAuth) {
				serial = s // renewed meanwhile; any new-root leaf will do
			}
			keptMu.Lock()
			defer keptMu.Unlock()
			return kept[serial]
		})
	}
	// The ray's old-root certificate still verifies for the data planes.
	if !chainsTo(ray.leaf(), bundleOf(t, f.svc), x509.ExtKeyUsageClientAuth) {
		t.Fatal("ray's old-root certificate refused by the trust bundle before retirement")
	}
	// The SWITCHED message, signed under the old root, brings the new root
	// to a ray that missed the publish window; the ray's new-root renewal
	// chains to the anchors that result.
	// The signer job signs the time-based switch and publishes a revision;
	// readers only serve what is stored.
	beforeSwitchJob := revision()
	if _, err := f.svc.RotateSignerIfDue(ctx); err != nil {
		t.Fatal(err)
	}
	if rev := revision(); rev <= beforeSwitchJob {
		t.Fatalf("the signer job published no revision for the switch (%d, was %d)", rev, beforeSwitchJob)
	}
	switched := rotationsOf(t, f.svc)
	rayAnchors = applyRotations(t, rayAnchors, switched, time.Now(), tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED)
	offline = applyRotations(t, offline, switched, time.Now(), tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED)
	if !offline.Has(newRoot.Fingerprint) || !rayAnchors.Has(newRoot.Fingerprint) {
		t.Fatal("the SWITCHED message does not bring the new root to a ray that missed the publish window")
	}
	// The ray applies the SWITCHED message (stale entries are only
	// repeats) and renews onto the new root without enrolling again.
	if _, errs := ray.state.ApplyRootRotations(switched, time.Now()); slices.ContainsFunc(errs, func(err error) bool { return !errors.Is(err, raytrust.ErrStale) }) {
		t.Fatalf("ray applying the SWITCHED message: %v", errs)
	}
	if err := ray.renew(); err != nil || !chainsTo(ray.leaf(), newPool, x509.ExtKeyUsageClientAuth) {
		t.Fatalf("renewal after the switch of a ray that applied the signed root rotations: %v", err)
	}
	// A ray that never applied them refuses the new-root renewal: a relayed
	// renewal moves no anchor (ADR-0015 decision 7, NFR-SEC-03).
	if err := legacy.renew(); !errors.Is(err, agent.ErrUntrustedCertificate) {
		t.Fatalf("renewal after the switch of a ray without the rotations: %v, want ErrUntrustedCertificate", err)
	}

	if err := rayAgain.renew(); err != nil || !chainsTo(rayAgain.leaf(), newPool, x509.ExtKeyUsageClientAuth) {
		t.Fatalf("renewal after the switch of a ray enrolled inside the publish window: %v", err)
	}
	// After the switch a token names the current root only; a ray pinned to
	// it keeps only that root of the bundle, which still holds both live
	// roots (ADR-0094 decision 1).
	ray2 := pinnedRay()
	if !slices.Equal(tokenPins, []string{newRoot.Fingerprint}) {
		t.Fatalf("ray token ca_fingerprints %v after the switch", tokenPins)
	}
	if leaf := ray2.leaf(); !chainsTo(leaf, newPool, x509.ExtKeyUsageClientAuth) || !chainsTo(leaf, ray2.state.CAPool(), x509.ExtKeyUsageClientAuth) {
		t.Fatal("ray enrolled after the switch is not on the new root")
	}
	if got := ray2.state.Anchors().Fingerprints(); !slices.Equal(got, []string{newRoot.Fingerprint}) {
		t.Fatalf("pinned ray enrolled after the switch anchors on %v, want the pinned new root only", got)
	}

	// Retire: refused before retire_after, a forced retirement needs the
	// fingerprint.
	retire := func(extra ...string) (string, error) {
		return cli(append([]string{retireCACommand, oldRoot.ID.String(), "-operator", "ops@example.com", "-reason", "rotation finished"}, extra...)...)
	}
	if _, err := retire(); err == nil || !strings.Contains(err.Error(), "(component_ca_retire_too_early)") {
		t.Fatalf("retire-ca before retire_after: %v", err)
	}
	if _, err := retire("-force"); err == nil || !strings.Contains(err.Error(), "-confirm-fingerprint") {
		t.Fatalf("forced retire-ca without confirmation: %v", err)
	}
	if _, err := retire("-force", "-confirm-fingerprint", newRoot.Fingerprint); err == nil || !strings.Contains(err.Error(), "(confirmation_required)") {
		t.Fatalf("forced retire-ca with the wrong fingerprint: %v", err)
	}
	if cas := roots(); cas[1].Phase != pki.CAPhasePrevious {
		t.Fatalf("a refused retirement changed the root: %+v", cas[1])
	}
	// The operator runs retire-ca once retire_after has passed (the longest
	// leaf lifetime after the switch, at least two signer rotations): a
	// second WS11 service, as the CLI process opens it, with its clock at
	// retire_after; the replica's service keeps real time.
	retireAt := *roots()[1].RetireAfter
	shift := time.Until(retireAt) + time.Second
	opsSvc = commandService(func() time.Time { return time.Now().Add(shift) })
	beforeRetire := revision()
	if out, err := retire(); err != nil || !strings.Contains(out, "retired; its key is destroyed") {
		t.Fatalf("retire-ca at retire_after: %v %s", err, out)
	}
	if rev := revision(); rev <= beforeRetire {
		t.Fatalf("retire-ca published no configuration revision (%d, was %d)", rev, beforeRetire)
	}
	if out, err := retire(); err != nil || !strings.Contains(out, "already retired; nothing changed") {
		t.Fatalf("retire-ca of a retired root: %v %s", err, out)
	}
	if cas := roots(); cas[1].Phase != pki.CAPhaseRetired {
		t.Fatalf("old root after retire-ca: %+v", cas[1])
	}
	// RETIRED verifies against the new root, so it is signed by the first
	// signer key whose certificate comes from it, at the next signer
	// rotation (pki TestRayRootRotationPlanned_NFR_SEC_03_FR_CRT_05). Until then the
	// replica keeps listing the SWITCHED message, which still applies.
	if _, err := f.svc.RotateSignerIfDue(ctx); err != nil {
		t.Fatal(err)
	}
	if ms := rotationsOf(t, f.svc); len(ms) != 1 || !proto.Equal(ms[0], switched[0]) && !isPhase(t, ms[0], tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED) {
		t.Fatalf("root rotations listed right after the retirement: %d", len(ms))
	}
	if slices.Contains(f.keys.Labels(), oldRoot.KeyLabel) {
		t.Fatal("the retired root's key was not destroyed")
	}
	bundle := bundleOf(t, f.svc)
	if poolHas(bundle, oldRoot) || !poolHas(bundle, newRoot) {
		t.Fatal("trust bundle after retirement")
	}
	if chainsTo(legacy.leaf(), bundle, x509.ExtKeyUsageClientAuth) || !chainsTo(ray.leaf(), bundle, x509.ExtKeyUsageClientAuth) ||
		!chainsTo(ray2.leaf(), bundle, x509.ExtKeyUsageClientAuth) || !chainsTo(rayAgain.leaf(), bundle, x509.ExtKeyUsageClientAuth) {
		t.Fatal("rays after retirement: the ray without the rotations must enroll again, the others keep working")
	}

	// The data planes keep renewing and their links keep being replaced
	// after the retirement, without a control plane restart.
	for _, dp := range []*edge.Identity{f.dp0, f.dp1} {
		serial := leafOf(t, dp).SerialNumber.String()
		eventually(t, "a renewal after the retirement", func() bool { return leafOf(t, dp).SerialNumber.String() != serial })
		newest := leafOf(t, dp).SerialNumber.String()
		eventually(t, "a link presenting the renewed certificate", func() bool {
			keptMu.Lock()
			defer keptMu.Unlock()
			return kept[newest] || leafOf(t, dp).SerialNumber.String() != newest && kept[leafOf(t, dp).SerialNumber.String()]
		})
	}
	w0.end()
	w1.end()
	for i, w := range []*linkWatch{w0, w1} {
		if at, _ := w.result(); !at.IsZero() {
			t.Fatalf("data plane %d had no edge link at %s", i, at.Format(time.StampMilli))
		}
	}

	// Audit: every step names the operator and the reason; no certificate
	// failure happened.
	audited := func(phase, fingerprint, reason string) int {
		t.Helper()
		var n int
		if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'key_rotate' AND outcome = 'success'
			AND actor_type = 'admin' AND actor_id = 'ops@example.com' AND event::jsonb->'details'->>'key' = 'component_ca'
			AND event::jsonb->'details'->>'phase' = $1 AND event::jsonb->'details'->>'fingerprint' = $2
			AND event::jsonb->'details'->>'reason' = $3`, phase, fingerprint, reason).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := audited("publish", newRoot.Fingerprint, "planned rotation test"); n != 1 {
		t.Fatalf("%d publish audit events naming the operator", n)
	}
	if n := audited("retire", oldRoot.Fingerprint, "rotation finished"); n != 1 {
		t.Fatalf("%d retire audit events naming the operator", n)
	}
	var failures int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'certificate_failure'`).Scan(&failures); err != nil {
		t.Fatal(err)
	}
	if failures != 0 {
		t.Fatalf("%d certificate_failure events during the rotation", failures)
	}
}

func anchorsOfRoot(t *testing.T, root pki.ComponentCA) *raytrust.Anchors {
	t.Helper()
	blk, _ := pem.Decode([]byte(root.CertificatePEM))
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return raytrust.NewAnchors([]*x509.Certificate{c})
}

func rotationsOf(t *testing.T, svc *pki.Service) []*commonv1.SignedMessage {
	t.Helper()
	tb, err := svc.TrustBundle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return tb.GetRayRootRotations()
}

// applyRotations applies signed root rotations as a ray does at now,
// requires exactly one listed message in phase want and fails on any error
// but a stale message already applied.
func applyRotations(t *testing.T, a *raytrust.Anchors, ms []*commonv1.SignedMessage, now time.Time, want tunnelv1.RootRotationPhase) *raytrust.Anchors {
	t.Helper()
	if len(ms) != 1 {
		t.Fatalf("%d root rotation messages listed, want one", len(ms))
	}
	rr := &tunnelv1.RootRotation{}
	if err := proto.Unmarshal(ms[0].GetPayload(), rr); err != nil || rr.GetPhase() != want {
		t.Fatalf("listed root rotation phase %v, want %v (%v)", rr.GetPhase(), want, err)
	}
	out, errs := a.ApplyRootRotations(ms, now)
	for _, err := range errs {
		if !errors.Is(err, raytrust.ErrStale) {
			t.Fatalf("listed root rotation refused: %v", err)
		}
	}
	return out
}

func isPhase(t *testing.T, m *commonv1.SignedMessage, want tunnelv1.RootRotationPhase) bool {
	t.Helper()
	rr := &tunnelv1.RootRotation{}
	return proto.Unmarshal(m.GetPayload(), rr) == nil && rr.GetPhase() == want
}
