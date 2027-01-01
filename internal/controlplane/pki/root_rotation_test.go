package pki

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// shortLifetimes shrinks lifetimes so a whole root rotation fits a test:
// rays 3 h (renew at 2 h), components 2 h, signer keys 1 h, publish
// window 3 h.
func shortLifetimes(c *Config, _ *Deps) {
	c.RayCertLifetime = 3 * time.Hour
	c.ComponentCertLifetime = 2 * time.Hour
	c.SignerRotation = time.Hour
	c.CAPublishWindow = 3 * time.Hour
}

var (
	operator      = CAOperatorAction{Operator: "ops@example.com", Reason: "test"}
	emergencyOpts = RotateCAOptions{CAOperatorAction: operator, Emergency: true}
)

func forceOpts(ca ComponentCA) RetireCAOptions {
	return RetireCAOptions{CAOperatorAction: operator, Force: true, ConfirmFingerprint: ca.Fingerprint}
}

// auditedBy reports whether a component_ca key_rotate event of phase for
// the root fingerprint names actor.
func auditedBy(e *env, phase, fingerprint, actor string) bool {
	for _, ev := range e.audit.find("key_rotate", "success") {
		d, _ := ev["details"].(map[string]any)
		a, _ := ev["actor"].(map[string]any)
		if d["key"] == "component_ca" && d["phase"] == phase && d["fingerprint"] == fingerprint && a["id"] == actor {
			return true
		}
	}
	return false
}

func bundlePool(t *testing.T, e *env) *x509.CertPool {
	t.Helper()
	tb, err := e.s.TrustBundle(e.ctx)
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

func poolOf(t *testing.T, ca ComponentCA) *x509.CertPool {
	t.Helper()
	return poolFromPEM(t, ca.CertificatePEM)
}

func caPhases(t *testing.T, e *env) []string {
	t.Helper()
	cas, err := e.s.ComponentCAs(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range cas {
		out = append(out, c.Phase)
	}
	return out
}

// verifies checks cert against pool at the test clock's time, as a peer
// would at that moment.
func verifies(e *env, cert *x509.Certificate, pool *x509.CertPool, usage x509.ExtKeyUsage) bool {
	_, err := cert.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: e.clock.Now(), KeyUsages: []x509.ExtKeyUsage{usage}})
	return err == nil
}

// TestComponentCARootRotation covers section 5.11 ("rotation is automatic")
// and #52 with ADR-0047: a ray and a data plane keep working through
// the publish, switch and retire phases; after the switch new certificates
// chain only to the new root; retirement waits for the old root's leaves,
// then removes it from the trust bundle and destroys its token key
// (FR-CRT-04).
func TestComponentCARootRotation_FR_CRT_04_FR_CRT_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	srv := e.s.EnrollmentServer()
	ks := e.keys.(*MemoryKeyStore)

	enrolled, k1 := enrollRay(t, e)
	conn := parsePEMCert(t, enrolled.GetCertificatePem())
	_, secret := mustToken(t, e, TokenKindDataPlane, nil, 24*time.Hour)
	joined, err := e.s.Join(e.ctx, joinRequest(secret, "dataplane-0", newRayKeys(t)), "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	dp := parsePEMCert(t, joined.CertificatePem)
	before, err := e.s.ComponentCAs(e.ctx)
	if err != nil || len(before) != 1 || before[0].Phase != CAPhaseCurrent {
		t.Fatalf("roots before %+v %v", before, err)
	}
	oldRoot := before[0]

	// Publish.
	newRoot, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if newRoot.Phase != CAPhasePublished || !newRoot.SignFrom.Equal(e.clock.Now().UTC().Truncate(time.Second).Add(3*time.Hour)) {
		t.Fatalf("new root %+v", newRoot)
	}
	if !slices.Contains(ks.Labels(), newRoot.KeyLabel) {
		t.Fatal("new root key not in the key store")
	}
	if tb, _ := e.s.TrustBundle(e.ctx); len(tb.GetComponentCaCertificates()) != 2 {
		t.Fatal("published root not in the trust bundle")
	}
	pubEvents := 0
	for _, ev := range e.audit.find("key_rotate", "success") {
		if d, _ := ev["details"].(map[string]any); d["key"] == "component_ca" && d["phase"] == "publish" && d["fingerprint"] == newRoot.Fingerprint {
			pubEvents++
		}
	}
	if pubEvents != 1 {
		t.Fatalf("publish audit events %d", pubEvents)
	}
	// Rays that hold only the old root learn the new one from the signed
	// PUBLISHED message (ADR-0094, NFR-SEC-03).
	rayAnchors := apply(t, e, anchorsOf(t, oldRoot), rayRotations(t, e))
	if !rayAnchors.Has(newRoot.Fingerprint) {
		t.Fatal("PUBLISHED message does not add the new root")
	}
	if _, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{}); problemCodeOf(err) != "component_ca_rotation_in_progress" {
		t.Fatalf("second rotation while published: %v", err)
	}
	if err := e.s.RetireComponentCA(e.ctx, newRoot.ID, forceOpts(newRoot)); problemCodeOf(err) != "component_ca_in_use" {
		t.Fatalf("retire a published root: %v", err)
	}
	// The old root still signs.
	joined2, err := e.s.Join(e.ctx, joinRequest(secret, "dataplane-1", newRayKeys(t)), "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	if dp1 := parsePEMCert(t, joined2.CertificatePem); !verifies(e, dp1, poolOf(t, oldRoot), x509.ExtKeyUsageServerAuth) {
		t.Fatal("certificate issued during the publish window does not chain to the old root")
	}

	// The ray renews at two thirds of its lifetime and learns the new
	// root while its certificate still comes from the old one.
	e.clock.Add(110 * time.Minute)
	k2 := newRayKeys(t)
	renewed, err := srv.RenewCertificate(e.ctx, renewRequest(t, conn, k1, k2))
	if err != nil {
		t.Fatal(err)
	}
	connBundle := poolFromPEM(t, renewed.GetCaBundlePem())
	conn = parsePEMCert(t, renewed.GetCertificatePem())
	if !verifies(e, conn, poolOf(t, oldRoot), x509.ExtKeyUsageClientAuth) {
		t.Fatal("renewal before the switch does not chain to the old root")
	}
	// A data plane renews its 2-hour certificate on the old root as well.
	dpRenewed, err := srv.RenewDataplaneCertificate(peerContext(e.ctx, dp), &edgev1.RenewDataplaneCertificateRequest{CsrPem: newRayKeys(t).csrPEM})
	if err == nil {
		dp = parsePEMCert(t, dpRenewed.GetCertificatePem())
	}
	if err != nil || !verifies(e, dp, poolOf(t, oldRoot), x509.ExtKeyUsageServerAuth) {
		t.Fatalf("data plane renewal before the switch: %v", err)
	}

	// Switch.
	e.clock.Add(70*time.Minute + time.Second)
	if got := caPhases(t, e); !slices.Equal(got, []string{CAPhaseCurrent, CAPhasePrevious}) {
		t.Fatalf("phases after the switch %v", got)
	}
	k3 := newRayKeys(t)
	renewed, err = srv.RenewCertificate(e.ctx, renewRequest(t, conn, k2, k3))
	if err != nil {
		t.Fatalf("renewal with an old-root certificate after the switch: %v", err)
	}
	conn = parsePEMCert(t, renewed.GetCertificatePem())
	if !verifies(e, conn, poolOf(t, newRoot), x509.ExtKeyUsageClientAuth) || verifies(e, conn, poolOf(t, oldRoot), x509.ExtKeyUsageClientAuth) {
		t.Fatal("renewal after the switch does not chain to the new root only")
	}
	dpRenewed, err = srv.RenewDataplaneCertificate(peerContext(e.ctx, dp), &edgev1.RenewDataplaneCertificateRequest{CsrPem: newRayKeys(t).csrPEM})
	if err != nil {
		t.Fatalf("data plane renewal with an old-root certificate after the switch: %v", err)
	}
	dp = parsePEMCert(t, dpRenewed.GetCertificatePem())
	if !verifies(e, dp, poolOf(t, newRoot), x509.ExtKeyUsageServerAuth) {
		t.Fatal("data plane renewal after the switch does not chain to the new root")
	}
	// Both peers still verify each other: the ray with the bundle it
	// got at its previous renewal, the data plane with its trust bundle.
	if !verifies(e, dp, connBundle, x509.ExtKeyUsageServerAuth) || !verifies(e, conn, bundlePool(t, e), x509.ExtKeyUsageClientAuth) {
		t.Fatal("peers do not verify each other after the switch")
	}
	if cp, err := e.s.ControlPlaneCertificate(e.ctx, "controlplane-0"); err != nil || !verifies(e, cp.Leaf, connBundle, x509.ExtKeyUsageServerAuth) {
		t.Fatalf("control plane certificate after the switch: %v", err)
	}
	if _, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{}); problemCodeOf(err) != "component_ca_retire_pending" {
		t.Fatalf("rotation before the previous root retired: %v", err)
	}
	// Old-root leaves are still valid: no early retirement.
	if err := e.s.RetireComponentCA(e.ctx, oldRoot.ID, RetireCAOptions{CAOperatorAction: operator}); problemCodeOf(err) != "component_ca_retire_too_early" {
		t.Fatalf("retire with valid leaves: %v", err)
	}
	cas, _ := e.s.ComponentCAs(e.ctx)
	if cas[1].RetireAfter == nil || cas[1].ValidLeaves == 0 {
		t.Fatalf("previous root status %+v", cas[1])
	}
	retireAt := *cas[1].RetireAfter
	if err := e.s.MaintainComponentCA(e.ctx); err != nil {
		t.Fatal(err)
	}
	if got := caPhases(t, e); got[1] != CAPhasePrevious {
		t.Fatalf("retired before its time: %v", got)
	}

	// Retire: every old-root leaf has expired. Signer keys rotate and the
	// ray renews meanwhile, as the signer job and the agent would.
	connKey := k3
	for e.clock.Now().Before(retireAt) {
		e.clock.Add(30 * time.Minute)
		if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
			t.Fatal(err)
		}
		if !e.clock.Now().Before(renewAfter(conn)) {
			next := newRayKeys(t)
			r, err := srv.RenewCertificate(e.ctx, renewRequest(t, conn, connKey, next))
			if err != nil {
				t.Fatalf("renewal on the new root: %v", err)
			}
			conn, connKey = parsePEMCert(t, r.GetCertificatePem()), next
		}
	}
	e.clock.Add(time.Second)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil { // runs MaintainComponentCA
		t.Fatal(err)
	}
	if got := caPhases(t, e); !slices.Equal(got, []string{CAPhaseCurrent, CAPhaseRetired}) {
		t.Fatalf("phases after retirement %v", got)
	}
	rayAnchors = apply(t, e, rayAnchors, rayRotations(t, e))
	if rayAnchors.Has(oldRoot.Fingerprint) || !rayAnchors.Has(newRoot.Fingerprint) {
		t.Fatalf("ray anchors after the RETIRED message %v", rayAnchors.Fingerprints())
	}
	if slices.Contains(ks.Labels(), oldRoot.KeyLabel) {
		t.Fatal("old root key not destroyed")
	}
	tb, err := e.s.TrustBundle(e.ctx)
	if err != nil || len(tb.GetComponentCaCertificates()) != 1 || rootFingerprint(tb.GetComponentCaCertificates()[0]) != newRoot.Fingerprint {
		t.Fatalf("trust bundle after retirement: %v", err)
	}
	retired := 0
	for _, ev := range e.audit.find("key_rotate", "success") {
		if d, _ := ev["details"].(map[string]any); d["key"] == "component_ca" && d["phase"] == "retire" && d["fingerprint"] == oldRoot.Fingerprint {
			retired++
		}
	}
	if retired != 1 {
		t.Fatalf("retire audit events %d", retired)
	}
	// The ray keeps renewing on the new root, and a new rotation may
	// start.
	if _, err := srv.RenewCertificate(e.ctx, renewRequest(t, conn, connKey, newRayKeys(t))); err != nil {
		t.Fatalf("renewal after retirement: %v", err)
	}
	if _, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{}); err != nil {
		t.Fatal(err)
	}
}

// TestComponentCAEmergencyRotation covers the compromise mode of ADR-0047:
// the new root signs at once, and once the operator retires the
// compromised root, certificates it issued are no longer accepted, so a
// ray that did not renew must enroll again.
func TestComponentCAEmergencyRotation_FR_CRT_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	srv := e.s.EnrollmentServer()
	enrolled, k1 := enrollRay(t, e)
	conn := parsePEMCert(t, enrolled.GetCertificatePem())
	cpBefore, err := e.s.ControlPlaneCertificate(e.ctx, "controlplane-0")
	if err != nil {
		t.Fatal(err)
	}
	old, _ := e.s.ComponentCAs(e.ctx)

	newRoot, err := e.s.RotateComponentCA(e.ctx, emergencyOpts)
	if err != nil {
		t.Fatal(err)
	}
	if newRoot.Phase != CAPhaseCurrent {
		t.Fatalf("emergency root phase %s", newRoot.Phase)
	}
	// The emergency root is listed as SWITCHED under the old root (ADR-0094).
	if rr, _, _ := rotationOf(t, onlyRotation(t, rayRotations(t, e), newRoot)); rr.GetPhase() != phaseSwitched || !rr.GetEmergency() {
		t.Fatalf("emergency root listed as %v", rr.GetPhase())
	}
	cp, err := e.s.ControlPlaneCertificate(e.ctx, "controlplane-0")
	if err != nil || cp == cpBefore || !verifies(e, cp.Leaf, poolOf(t, newRoot), x509.ExtKeyUsageServerAuth) {
		t.Fatalf("control plane certificate not re-issued from the new root: %v", err)
	}
	if err := e.s.RetireComponentCA(e.ctx, old[0].ID, RetireCAOptions{CAOperatorAction: operator}); problemCodeOf(err) != "component_ca_retire_too_early" {
		t.Fatalf("retire without force: %v", err)
	}
	// A forced retirement needs the fingerprint and a reason.
	bad := forceOpts(old[0])
	bad.ConfirmFingerprint = newRoot.Fingerprint
	if err := e.s.RetireComponentCA(e.ctx, old[0].ID, bad); problemCodeOf(err) != "confirmation_required" {
		t.Fatalf("forced retire with the wrong fingerprint: %v", err)
	}
	bad = forceOpts(old[0])
	bad.Reason = ""
	if err := e.s.RetireComponentCA(e.ctx, old[0].ID, bad); problemCodeOf(err) != "confirmation_required" {
		t.Fatalf("forced retire without a reason: %v", err)
	}
	if err := e.s.RetireComponentCA(e.ctx, old[0].ID, RetireCAOptions{Force: true, ConfirmFingerprint: old[0].Fingerprint}); problemCodeOf(err) != "operator_required" {
		t.Fatalf("forced retire without an operator: %v", err)
	}
	if err := e.s.RetireComponentCA(e.ctx, old[0].ID, forceOpts(old[0])); err != nil {
		t.Fatal(err)
	}
	if !auditedBy(e, "retire", old[0].Fingerprint, "ops@example.com") {
		t.Fatal("forced retirement not audited with the operator")
	}
	if verifies(e, conn, bundlePool(t, e), x509.ExtKeyUsageClientAuth) {
		t.Fatal("certificate of the compromised root still verifies")
	}
	if _, err := srv.RenewCertificate(e.ctx, renewRequest(t, conn, k1, newRayKeys(t))); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("renewal with a compromised-root certificate: %v, want Unauthenticated", err)
	}
	again, _ := enrollRay(t, e)
	if !verifies(e, parsePEMCert(t, again.GetCertificatePem()), poolOf(t, newRoot), x509.ExtKeyUsageClientAuth) {
		t.Fatal("re-enrolled ray does not chain to the new root")
	}
}

// TestComponentCAAutomaticRotation: the signer job starts a rotation when
// the current root expires within CARotateBefore (section 5.11, "rotation is
// automatic").
func TestComponentCAAutomaticRotation_FR_CRT_05(t *testing.T) {
	e := newEnv(t, shortLifetimes, func(c *Config, _ *Deps) {
		c.CALifetime = 30 * 24 * time.Hour
		c.CARotateBefore = 10 * 24 * time.Hour
	})
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	if got := caPhases(t, e); len(got) != 1 {
		t.Fatalf("rotated early: %v", got)
	}
	e.clock.Add(20*24*time.Hour + time.Minute)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	if got := caPhases(t, e); !slices.Equal(got, []string{CAPhasePublished, CAPhaseCurrent}) {
		t.Fatalf("phases after the automatic rotation %v", got)
	}
	// Repeated runs do not stack rotations.
	if err := e.s.MaintainComponentCA(e.ctx); err != nil {
		t.Fatal(err)
	}
	if got := caPhases(t, e); len(got) != 2 {
		t.Fatalf("phases %v", got)
	}
}

// TestComponentCARotationConfig_FR_CRT_05: automatic rotation can be turned
// off, and configurations whose rotations would overlap are refused.
func TestComponentCARotationConfig_FR_CRT_05(t *testing.T) {
	base := Config{CALifetime: 30 * 24 * time.Hour, CAPublishWindow: 3 * time.Hour, RayCertLifetime: 3 * time.Hour,
		ComponentCertLifetime: 2 * time.Hour, SignerRotation: time.Hour}
	for name, c := range map[string]Config{
		"rotate-before-shorter-than-cycle":  func() Config { c := base; c.CARotateBefore = 4 * time.Hour; return c }(),
		"rotate-before-plus-cycle-too-long": func() Config { c := base; c.CARotateBefore = 30*24*time.Hour - 5*time.Hour; return c }(),
		"negative-window": func() Config {
			c := base
			c.CARotateBefore = 10 * 24 * time.Hour
			c.CAPublishWindow = -time.Hour
			return c
		}(),
	} {
		if err := c.withDefaults().validateCARotation(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	off := base
	off.CARotateBefore = 4 * time.Hour
	off.DisableCAAutoRotate = true
	if err := off.withDefaults().validateCARotation(); err != nil {
		t.Errorf("disabled automatic rotation refused: %v", err)
	}

	e := newEnv(t, shortLifetimes, func(c *Config, _ *Deps) {
		c.CALifetime = 30 * 24 * time.Hour
		c.CARotateBefore = 10 * 24 * time.Hour
		c.DisableCAAutoRotate = true
	})
	e.clock.Add(25 * 24 * time.Hour)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	if got := caPhases(t, e); len(got) != 1 {
		t.Fatalf("rotated although automatic rotation is off: %v", got)
	}
}

// TestComponentCAEmergencySupersedesPublished_FR_CRT_04_FR_CRT_05: an emergency
// rotation during a planned one retires the published root, which would
// otherwise take over from the emergency root at its sign_from.
func TestComponentCAEmergencySupersedesPublished_FR_CRT_04_FR_CRT_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	ks := e.keys.(*MemoryKeyStore)
	planned, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{Emergency: true}); problemCodeOf(err) != "operator_required" {
		t.Fatalf("emergency rotation without operator: %v", err)
	}
	em, err := e.s.RotateComponentCA(e.ctx, emergencyOpts)
	if err != nil {
		t.Fatal(err)
	}
	if !auditedBy(e, "retire", planned.Fingerprint, "ops@example.com") || slices.Contains(ks.Labels(), planned.KeyLabel) {
		t.Fatal("published root not retired by the emergency rotation")
	}
	if rr, _, _ := rotationOf(t, onlyRotation(t, rayRotations(t, e), planned)); rr.GetPhase() != phaseWithdrawn {
		t.Fatalf("superseded root listed as %v, want WITHDRAWN (ADR-0094)", rr.GetPhase())
	}
	e.clock.Add(3*time.Hour + time.Second) // past the planned root's sign_from
	cas, err := e.s.ComponentCAs(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cas {
		if c.Phase == CAPhaseCurrent && c.Fingerprint != em.Fingerprint {
			t.Fatalf("current root %s, want the emergency root", c.Fingerprint)
		}
	}
}

// joinAccepts dials a data plane edge listener that has not joined and pins
// the root fingerprint pin (the real internal/dataplane/edge code), offering
// certs in turn as the WS1 edge link dialer does. It returns the index of
// the certificate the replica accepted, or -1.
func joinAccepts(t *testing.T, pin string, certs []*tls.Certificate) int {
	t.Helper()
	fp, err := hex.DecodeString(pin)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	id, err := edge.NewIdentity("dataplane-9", filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	ll := &edge.LinkListener{Identity: id, Join: edge.JoinConfig{Token: "join-token", CAFingerprint: fp}, Logger: slog.New(slog.DiscardHandler)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ll.Serve(ctx, ln) }()
	for i, c := range certs {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, //nolint:gosec // the replica's temporary join certificate is self-signed; the test checks the replica's pin
			NextProtos:           []string{edge.ALPNEdge, edge.ALPNJoin},
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return c, nil },
		})
		if err != nil {
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 4)
		_, err = io.ReadFull(conn, buf)
		_ = conn.Close()
		if err == nil && string(buf) == "POST" {
			return i // the replica verified the pin and sent its join request
		}
	}
	return -1
}

// TestComponentCAJoinPinAcrossRotation_FR_CRT_05 checks the data plane join
// pin through every phase with the real data plane verification
// (review of !180): the old pin works until the old root retires, a new pin
// works from the publish phase on, and after retirement only the new pin
// works. The test clock runs two hours behind real time so the data plane's
// wall-clock verification accepts the certificates.
func TestComponentCAJoinPinAcrossRotation_FR_CRT_05(t *testing.T) {
	// The clock is moved back before Bootstrap creates the first root.
	clk := &clock{t: time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)}
	e := newEnv(t, func(c *Config, d *Deps) { c.CAPublishWindow = time.Hour; d.Now = clk.Now })
	e.clock = clk
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	old, err := e.s.ComponentCAs(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	oldPin := old[0].Fingerprint
	certs := func() []*tls.Certificate {
		c, err := e.s.ControlPlaneJoinCertificates(e.ctx, "controlplane-0")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if got := joinAccepts(t, oldPin, certs()); got != 0 {
		t.Fatalf("before the rotation: old pin accepted certificate %d", got)
	}

	newRoot, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	newPin := newRoot.Fingerprint
	c := certs()
	if len(c) != 2 {
		t.Fatalf("%d join certificates during publish", len(c))
	}
	if got := joinAccepts(t, oldPin, c); got != 0 {
		t.Fatalf("publish: old pin accepted %d", got)
	}
	if got := joinAccepts(t, newPin, c); got != 1 {
		t.Fatalf("publish: new pin accepted %d", got)
	}

	e.clock.Add(time.Hour + time.Second)
	c = certs()
	if got := joinAccepts(t, newPin, c); got != 0 {
		t.Fatalf("switch: new pin accepted %d", got)
	}
	if got := joinAccepts(t, oldPin, c); got != 1 {
		t.Fatalf("switch: old pin accepted %d", got)
	}

	if err := e.s.RetireComponentCA(e.ctx, old[0].ID, forceOpts(old[0])); err != nil {
		t.Fatal(err)
	}
	c = certs()
	if got := joinAccepts(t, oldPin, c); got != -1 {
		t.Fatalf("retired: old pin accepted %d", got)
	}
	if got := joinAccepts(t, newPin, c); got != 0 {
		t.Fatalf("retired: new pin accepted %d", got)
	}
}
