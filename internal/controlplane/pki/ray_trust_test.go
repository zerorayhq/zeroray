package pki

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

const (
	phasePublished = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED
	phaseSwitched  = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED
	phaseRetired   = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED
	phaseWithdrawn = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_WITHDRAWN
)

func rootCert(t *testing.T, ca ComponentCA) *x509.Certificate {
	t.Helper()
	return parsePEMCert(t, ca.CertificatePEM)
}

// rayRotations returns TrustBundle.ray_root_rotations.
func rayRotations(t *testing.T, e *env) []*commonv1.SignedMessage {
	t.Helper()
	tb, err := e.s.TrustBundle(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return tb.GetRayRootRotations()
}

// rotationOf decodes a listed message and checks what the control plane
// promises about every one (ADR-0094 decision 3.1, signed.proto): expires_at
// at most 48 hours after issued_at and not after the signer certificate,
// and a signer certificate of the grant or the endorsement identity.
func rotationOf(t *testing.T, m *commonv1.SignedMessage) (*tunnelv1.RootRotation, *x509.Certificate, mtls.ID) {
	t.Helper()
	if m.GetPayloadType() != raytrust.RootRotationType || len(m.GetSignerCertificateChain()) != 1 {
		t.Fatalf("root rotation envelope: type %q, chain %d", m.GetPayloadType(), len(m.GetSignerCertificateChain()))
	}
	rr := &tunnelv1.RootRotation{}
	if err := proto.Unmarshal(m.GetPayload(), rr); err != nil {
		t.Fatal(err)
	}
	signer, err := x509.ParseCertificate(m.GetSignerCertificateChain()[0])
	if err != nil {
		t.Fatal(err)
	}
	id, err := mtls.IDFromCert(signer)
	if err != nil {
		t.Fatal(err)
	}
	issued, expires := rr.GetIssuedAt().AsTime(), rr.GetExpiresAt().AsTime()
	if expires.Sub(issued) > raytrust.MaxRootRotationValidity || !expires.After(issued) || expires.After(signer.NotAfter) {
		t.Fatalf("root rotation valid %s to %s, signer certificate until %s", issued, expires, signer.NotAfter)
	}
	if id != mtls.SignerID && id != mtls.RootEndorsementID {
		t.Fatalf("root rotation signed by %s", id)
	}
	return rr, signer, id
}

// onlyRotation returns the single listed message for the new root next.
func onlyRotation(t *testing.T, ms []*commonv1.SignedMessage, next ComponentCA) *commonv1.SignedMessage {
	t.Helper()
	var out *commonv1.SignedMessage
	for _, m := range ms {
		rr, _, _ := rotationOf(t, m)
		if raytrust.Fingerprint(rr.GetRootCertificate()) == next.Fingerprint {
			if out != nil {
				t.Fatal("two messages for one rotation")
			}
			out = m
		}
	}
	if out == nil {
		t.Fatalf("no message for root %s among %d", next.Fingerprint, len(ms))
	}
	return out
}

// apply applies the listed messages as a ray does at the test clock's time
// and fails on any error but a stale message already applied.
func apply(t *testing.T, e *env, a *raytrust.Anchors, ms []*commonv1.SignedMessage) *raytrust.Anchors {
	t.Helper()
	out, errs := a.ApplyRootRotations(ms, e.clock.Now())
	for _, err := range errs {
		if !errors.Is(err, raytrust.ErrStale) {
			t.Fatalf("ray refuses a listed root rotation: %v", err)
		}
	}
	return out
}

func anchorsOf(t *testing.T, roots ...ComponentCA) *raytrust.Anchors {
	t.Helper()
	var certs []*x509.Certificate
	for _, r := range roots {
		certs = append(certs, rootCert(t, r))
	}
	return raytrust.NewAnchors(certs)
}

// TestEnrollmentTokenCAFingerprints_NFR_SEC_03 covers ADR-0094 decision 1
// (FR-CON-02): a token records the current root, and during a publish
// window the published root after it; the Admin API returns them on
// create, get and list; a ray that pins them verifies its enrollment
// response with raytrust.VerifyEnrollment; a data plane token's first
// fingerprint is the join pin.
func TestEnrollmentTokenCAFingerprints_NFR_SEC_03(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	h := e.s.AdminHandlers()
	cas, err := e.s.ComponentCAs(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	oldRoot := cas[0]
	dpTok, _ := mustToken(t, e, TokenKindDataPlane, nil, 24*time.Hour)
	if !slices.Equal(dpTok.CAFingerprints, []string{oldRoot.Fingerprint}) {
		t.Fatalf("data plane token fingerprints %v, want the join pin %s", dpTok.CAFingerprints, oldRoot.Fingerprint)
	}

	newRoot, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	group := newGroup(t)
	kind := adminapi.EnrollmentTokenCreateKindRay
	resp, err := h.CreateEnrollmentToken(e.ctx, adminapi.CreateEnrollmentTokenRequestObject{Body: &adminapi.EnrollmentTokenCreate{Kind: &kind, RayGroupId: group}})
	if err != nil {
		t.Fatal(err)
	}
	issued, ok := resp.(adminapi.CreateEnrollmentToken201JSONResponse)
	if !ok {
		t.Fatalf("create: %T", resp)
	}
	want := []string{oldRoot.Fingerprint, newRoot.Fingerprint}
	if issued.Body.CaFingerprints == nil || !slices.Equal(*issued.Body.CaFingerprints, want) {
		t.Fatalf("created token ca_fingerprints %v, want %v", issued.Body.CaFingerprints, want)
	}
	got, err := h.GetEnrollmentToken(e.ctx, adminapi.GetEnrollmentTokenRequestObject{Id: *issued.Body.Id})
	if err != nil {
		t.Fatal(err)
	}
	if fps := got.(adminapi.GetEnrollmentToken200JSONResponse).CaFingerprints; fps == nil || !slices.Equal(*fps, want) {
		t.Fatalf("get ca_fingerprints %v", fps)
	}
	list, err := h.ListEnrollmentTokens(e.ctx, adminapi.ListEnrollmentTokensRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, it := range list.(adminapi.ListEnrollmentTokens200JSONResponse).Items {
		if it.CaFingerprints == nil {
			t.Fatalf("listed token %s without ca_fingerprints", it.Id)
		}
		if *it.Id == *issued.Body.Id && slices.Equal(*it.CaFingerprints, want) {
			seen++
		}
	}
	if seen != 1 {
		t.Fatal("list does not return the token's ca_fingerprints")
	}
	// A token created before ADR-0094 has none, and the API leaves the
	// property out.
	if _, err := e.db.Exec(e.ctx, `UPDATE enrollment_tokens SET ca_fingerprints = NULL WHERE id = $1`, dpTok.ID); err != nil {
		t.Fatal(err)
	}
	old, err := h.GetEnrollmentToken(e.ctx, adminapi.GetEnrollmentTokenRequestObject{Id: dpTok.ID})
	if err != nil || old.(adminapi.GetEnrollmentToken200JSONResponse).CaFingerprints != nil {
		t.Fatalf("legacy token: %v", err)
	}

	// The ray pins the fingerprints it got with the token.
	k := newRayKeys(t)
	enrolled, err := e.s.EnrollmentServer().Enroll(e.ctx, enrollRequest(t, issued.Body.Token, k))
	if err != nil {
		t.Fatal(err)
	}
	bundle := certsFromPEM(t, enrolled.GetCaBundlePem())
	chain := []*x509.Certificate{parsePEMCert(t, enrolled.GetCertificatePem())}
	anchors, err := raytrust.VerifyEnrollment(bundle, want, enrolled.GetRootRotations(), chain, e.clock.Now())
	if err != nil {
		t.Fatalf("pinned enrollment refused: %v", err)
	}
	if !anchors.Has(oldRoot.Fingerprint) || !anchors.Has(newRoot.Fingerprint) {
		t.Fatalf("pinned ray anchors %v", anchors.Fingerprints())
	}
	if len(enrolled.GetRootRotations()) != 1 {
		t.Fatalf("enrollment response carries %d root rotations, want the PUBLISHED one", len(enrolled.GetRootRotations()))
	}
	// A pin on a root that the bundle does not hold is refused.
	other := hex.EncodeToString(make([]byte, 32))
	if _, err := raytrust.VerifyEnrollment(bundle, []string{other}, enrolled.GetRootRotations(), chain, e.clock.Now()); !errors.Is(err, raytrust.ErrNoPinnedRoot) {
		t.Fatalf("enrollment with a foreign pin: %v", err)
	}
}

func certsFromPEM(t *testing.T, s string) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	rest := []byte(s)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return out
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
}

// TestEnrollmentAfterEmergencyRotation_NFR_SEC_03_FR_CRT_05 covers ADR-0094 decision
// 1.3: a ray token created before an emergency rotation pins only the old
// root; the enrollment response carries the emergency SWITCHED message,
// signed under the old root, so the pinned ray accepts a certificate from
// the emergency root.
func TestEnrollmentAfterEmergencyRotation_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	cas, _ := e.s.ComponentCAs(e.ctx)
	tok, secret := mustToken(t, e, TokenKindRay, newGroup(t), time.Hour)
	if !slices.Equal(tok.CAFingerprints, []string{cas[0].Fingerprint}) {
		t.Fatalf("token fingerprints %v", tok.CAFingerprints)
	}
	em, err := e.s.RotateComponentCA(e.ctx, emergencyOpts)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := e.s.EnrollmentServer().Enroll(e.ctx, enrollRequest(t, secret, newRayKeys(t)))
	if err != nil {
		t.Fatal(err)
	}
	chain := []*x509.Certificate{parsePEMCert(t, enrolled.GetCertificatePem())}
	m := onlyRotation(t, enrolled.GetRootRotations(), em)
	rr, _, _ := rotationOf(t, m)
	if rr.GetPhase() != phaseSwitched || !rr.GetEmergency() {
		t.Fatalf("emergency message phase %v emergency %v", rr.GetPhase(), rr.GetEmergency())
	}
	anchors, err := raytrust.VerifyEnrollment(certsFromPEM(t, enrolled.GetCaBundlePem()), tok.CAFingerprints, enrolled.GetRootRotations(), chain, e.clock.Now())
	if err != nil {
		t.Fatalf("pinned ray refuses the enrollment after an emergency rotation: %v", err)
	}
	if !anchors.Has(em.Fingerprint) {
		t.Fatal("pinned ray did not learn the emergency root")
	}
	// Without the signed rotation the pinned ray refuses (an old data plane
	// that drops root_rotations).
	if _, err := raytrust.VerifyEnrollment(certsFromPEM(t, enrolled.GetCaBundlePem()), tok.CAFingerprints, nil, chain, e.clock.Now()); !errors.Is(err, raytrust.ErrUnknownRoot) {
		t.Fatalf("pinned enrollment without root rotations: %v", err)
	}
}

// TestSignedRayRevocation_FR_CON_05 covers ADR-0094 decision 2: a revoked
// ray's RayRevocation is signed when it is revoked, verifies for that ray
// only, keeps verifying after its signer certificate expired (validated at
// issued_at), and never changes. A revocation that the control plane did
// not sign yet is signed on its first replay, with issued_at then.
func TestSignedRayRevocation_FR_CON_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	enrolled, _ := enrollRay(t, e)
	rayID := enrolled.GetRayId()
	anchors := certsFromPEM(t, enrolled.GetCaBundlePem())
	revokedAt := e.clock.Now()
	if err := e.s.RevokeRay(e.ctx, rayID, "compromised"); err != nil {
		t.Fatal(err)
	}
	var stored int
	if err := e.db.QueryRow(e.ctx, `SELECT count(*) FROM ray_revocation_messages WHERE ray_id = $1`, rayID).Scan(&stored); err != nil || stored != 1 {
		t.Fatalf("revocation not signed at revoke: %d %v", stored, err)
	}
	e.clock.Add(10 * time.Minute)
	m, err := e.s.SignedRayRevocation(e.ctx, rayID, e.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	rev, err := raytrust.VerifyRayRevocation(m, rayID, anchors, e.clock.Now())
	if err != nil {
		t.Fatalf("ray refuses its signed revocation: %v", err)
	}
	if !rev.GetIssuedAt().AsTime().Equal(revokedAt) || !rev.GetRevokedAt().AsTime().Equal(revokedAt) {
		t.Fatalf("revocation issued %s revoked %s, want both %s", rev.GetIssuedAt().AsTime(), rev.GetRevokedAt().AsTime(), revokedAt)
	}
	if _, err := raytrust.VerifyRayRevocation(m, uuid.NewString(), anchors, e.clock.Now()); !errors.Is(err, raytrust.ErrWrongRay) {
		t.Fatalf("revocation for another ray: %v", err)
	}
	// Signed with the grant signer certificate, never an endorsement.
	signer, _ := x509.ParseCertificate(m.GetSignerCertificateChain()[0])
	if id, _ := mtls.IDFromCert(signer); id != mtls.SignerID {
		t.Fatalf("ray revocation signed by %s", id)
	}

	// Days later the signer key has rotated and its certificate expired;
	// the stored message is replayed unchanged and still verifies.
	for range 3 * 24 {
		e.clock.Add(time.Hour)
		if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
			t.Fatal(err)
		}
	}
	if !e.clock.Now().After(signer.NotAfter) {
		t.Fatal("test clock not past the signer certificate")
	}
	fresh, err := New(e.s.cfg, Deps{DB: e.db, Keys: e.keys, Audit: e.audit, Now: e.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	again, err := fresh.SignedRayRevocation(e.ctx, rayID, e.clock.Now())
	if err != nil || !proto.Equal(again, m) {
		t.Fatalf("replayed revocation changed: %v", err)
	}
	if _, err := raytrust.VerifyRayRevocation(again, rayID, anchors, e.clock.Now()); err != nil {
		t.Fatalf("ray refuses an old revocation after the signer certificate expired: %v", err)
	}

	// A revocation recorded before signing existed: signed on first replay.
	legacy := uuid.NewString()
	before := e.clock.Now().Add(-48 * time.Hour)
	first, err := e.s.SignedRayRevocation(e.ctx, legacy, before)
	if err != nil {
		t.Fatal(err)
	}
	rev, err = raytrust.VerifyRayRevocation(first, legacy, anchors, e.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !rev.GetIssuedAt().AsTime().Equal(e.clock.Now()) || !rev.GetRevokedAt().AsTime().Equal(before) {
		t.Fatalf("replayed legacy revocation issued %s revoked %s", rev.GetIssuedAt().AsTime(), rev.GetRevokedAt().AsTime())
	}
	e.clock.Add(time.Minute)
	if second, err := fresh.SignedRayRevocation(e.ctx, legacy, e.clock.Now()); err != nil || !proto.Equal(second, first) {
		t.Fatalf("second replay signed again: %v", err)
	}
}

// TestRayRootRotationPlanned_NFR_SEC_03_FR_CRT_05 covers ADR-0094 decision 3 through
// a planned rotation: PUBLISHED under the old root, SWITCHED under an
// endorsement certificate from the old root once the signer key's own
// certificate comes from the new root, RETIRED under the new root with the
// live roots, re-signed at every signer key rotation, listed until 30 days
// after the retirement. A ray that holds only the old root and missed the
// publish window catches up after the switch; the endorsement certificates
// expire by retire_after and do not hold the old root back.
func TestRayRootRotationPlanned_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	cas, _ := e.s.ComponentCAs(e.ctx)
	oldRoot := cas[0]
	if ms := rayRotations(t, e); len(ms) != 0 {
		t.Fatalf("%d root rotations listed without a rotation", len(ms))
	}
	rayOld := anchorsOf(t, oldRoot)     // applies every update
	rayOffline := anchorsOf(t, oldRoot) // misses the publish window

	notified := e.notify.count()
	newRoot, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if e.notify.count() == notified {
		t.Fatal("rotation published no revision")
	}
	m := onlyRotation(t, rayRotations(t, e), newRoot)
	rr, _, id := rotationOf(t, m)
	if rr.GetPhase() != phasePublished || id != mtls.SignerID || rr.GetEmergency() ||
		!rr.GetSignFrom().AsTime().Equal(newRoot.SignFrom) || hex.EncodeToString(rr.GetPreviousRootSha256()) != oldRoot.Fingerprint {
		t.Fatalf("published message %v signer %s", rr, id)
	}
	// Stable while nothing changes: configuration builds compare it.
	if again := rayRotations(t, e); len(again) != 1 || !proto.Equal(again[0], m) {
		t.Fatal("listed message changed without a reason")
	}
	rayOld = apply(t, e, rayOld, rayRotations(t, e))
	if !rayOld.Has(newRoot.Fingerprint) {
		t.Fatal("PUBLISHED did not add the new root")
	}

	// Switch. The first signer key after it has a certificate from the new
	// root; the message then needs an endorsement certificate.
	e.clock.Add(3*time.Hour + time.Second)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	m = onlyRotation(t, rayRotations(t, e), newRoot)
	if rr, _, _ = rotationOf(t, m); rr.GetPhase() != phaseSwitched {
		t.Fatalf("phase after the switch %v", rr.GetPhase())
	}
	rayOld = apply(t, e, rayOld, []*commonv1.SignedMessage{m})
	rayOffline = apply(t, e, rayOffline, []*commonv1.SignedMessage{m})
	if !rayOffline.Has(newRoot.Fingerprint) {
		t.Fatal("a ray that missed PUBLISHED does not learn the root from SWITCHED")
	}
	// The signer key that signs after the switch has its certificate from
	// the new root, so the message carries an endorsement certificate from
	// the old root for the same key.
	_, signer1, id1 := rotationOf(t, m)
	if id1 != mtls.RootEndorsementID || signer1.CheckSignatureFrom(rootCert(t, oldRoot)) != nil {
		t.Fatalf("SWITCHED signed by %s", id1)
	}
	// The next signer key rotation re-signs it with the new key and
	// publishes a revision.
	e.clock.Add(time.Hour)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(2 * time.Minute) // past the new key's propagation delay
	notified = e.notify.count()
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	m2 := onlyRotation(t, rayRotations(t, e), newRoot)
	rr2, signer2, id2 := rotationOf(t, m2)
	if rr2.GetPhase() != phaseSwitched || id2 != mtls.RootEndorsementID || signer2.CheckSignatureFrom(rootCert(t, oldRoot)) != nil {
		t.Fatalf("SWITCHED after the signer rotation: phase %v signer %s", rr2.GetPhase(), id2)
	}
	if m2.GetKeyId() == m.GetKeyId() || e.notify.count() == notified {
		t.Fatal("SWITCHED not re-signed with the new signer key, or no revision published")
	}
	// A ray that holds only the old root verifies it.
	fresh := apply(t, e, anchorsOf(t, oldRoot), []*commonv1.SignedMessage{m2})
	if !fresh.Has(newRoot.Fingerprint) {
		t.Fatal("endorsed SWITCHED does not verify against the old root")
	}
	rayOld = apply(t, e, rayOld, []*commonv1.SignedMessage{m2})

	// Walk to retire_after with the signer job, checking each endorsement.
	cas, _ = e.s.ComponentCAs(e.ctx)
	retireAt := *cas[1].RetireAfter
	for e.clock.Now().Before(retireAt) {
		e.clock.Add(30 * time.Minute)
		if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
			t.Fatal(err)
		}
		for _, m := range rayRotations(t, e) {
			rotationOf(t, m)
		}
	}
	rows, err := e.db.Query(e.ctx, `SELECT not_after FROM ca_root_endorsements`)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	for rows.Next() {
		var na time.Time
		if err := rows.Scan(&na); err != nil {
			t.Fatal(err)
		}
		n++
		if na.After(retireAt) {
			t.Fatalf("endorsement certificate valid until %s, after retire_after %s", na, retireAt)
		}
	}
	if rows.Err() != nil || n < 2 {
		t.Fatalf("%d endorsement certificates, want one per signer key after the switch (%v)", n, rows.Err())
	}
	if c, _ := e.s.ComponentCAs(e.ctx); c[1].ValidLeaves != 0 {
		t.Fatalf("endorsement certificates counted as valid leaves: %d", c[1].ValidLeaves)
	}

	// Retire (the signer job retires at retire_after).
	e.clock.Add(time.Second)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	if got := caPhases(t, e); !slices.Equal(got, []string{CAPhaseCurrent, CAPhaseRetired}) {
		t.Fatalf("phases %v", got)
	}
	m = onlyRotation(t, rayRotations(t, e), newRoot)
	rr, signer, id := rotationOf(t, m)
	if rr.GetPhase() != phaseRetired || id != mtls.SignerID || signer.CheckSignatureFrom(rootCert(t, newRoot)) != nil {
		t.Fatalf("RETIRED phase %v signer %s", rr.GetPhase(), id)
	}
	if len(rr.GetTrustedRootSha256()) != 1 || hex.EncodeToString(rr.GetTrustedRootSha256()[0]) != newRoot.Fingerprint {
		t.Fatalf("RETIRED trusted set %x", rr.GetTrustedRootSha256())
	}
	rayOld = apply(t, e, rayOld, []*commonv1.SignedMessage{m})
	if rayOld.Has(oldRoot.Fingerprint) || !rayOld.Has(newRoot.Fingerprint) {
		t.Fatalf("anchors after RETIRED %v", rayOld.Fingerprints())
	}

	// A next rotation publishes while the RETIRED message of the first is
	// still listed; re-signing RETIRED then lists both live roots.
	third, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Add(time.Hour + time.Minute)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(2 * time.Minute)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	ms := rayRotations(t, e)
	if len(ms) != 2 {
		t.Fatalf("%d messages listed, want RETIRED and PUBLISHED", len(ms))
	}
	rr, _, _ = rotationOf(t, onlyRotation(t, ms, newRoot))
	var trusted []string
	for _, h := range rr.GetTrustedRootSha256() {
		trusted = append(trusted, hex.EncodeToString(h))
	}
	if rr.GetPhase() != phaseRetired || !slices.Contains(trusted, third.Fingerprint) || !slices.Contains(trusted, newRoot.Fingerprint) || len(trusted) != 2 {
		t.Fatalf("re-signed RETIRED trusted %v", trusted)
	}
	rayOld = apply(t, e, rayOld, ms)
	if !rayOld.Has(third.Fingerprint) || !rayOld.Has(newRoot.Fingerprint) {
		t.Fatalf("anchors with two rotations %v", rayOld.Fingerprints())
	}

	// 30 days after the retirement the first rotation leaves the list.
	for end := retireAt.Add(raytrust.ListAfterEnd + time.Hour); e.clock.Now().Before(end); {
		e.clock.Add(12 * time.Hour)
		if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range rayRotations(t, e) {
		if rr, _, _ := rotationOf(t, m); raytrust.Fingerprint(rr.GetRootCertificate()) == newRoot.Fingerprint {
			t.Fatal("rotation still listed 30 days after it ended")
		}
	}
}

// TestRayRootRotationEmergency_NFR_SEC_03_FR_CRT_05 covers ADR-0094 decisions 3.2 and
// 3.3 with ADR-0047 decision 7: an emergency rotation that supersedes a
// published root lists the emergency root as SWITCHED (emergency) and the
// published root as WITHDRAWN, both under the old root; the forced
// retirement lists RETIRED under the emergency root once a signer key has a
// certificate from it, and WITHDRAWN stops when no key can sign it. The
// forced retirement is not blocked by endorsement certificates.
func TestRayRootRotationEmergency_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	cas, _ := e.s.ComponentCAs(e.ctx)
	oldRoot := cas[0]
	planned, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ray := apply(t, e, anchorsOf(t, oldRoot), rayRotations(t, e))
	if !ray.Has(planned.Fingerprint) {
		t.Fatal("PUBLISHED not applied")
	}
	e.clock.Add(time.Minute)
	em, err := e.s.RotateComponentCA(e.ctx, emergencyOpts)
	if err != nil {
		t.Fatal(err)
	}
	ms := rayRotations(t, e)
	if len(ms) != 2 {
		t.Fatalf("%d messages, want SWITCHED and WITHDRAWN", len(ms))
	}
	sw, _, _ := rotationOf(t, onlyRotation(t, ms, em))
	wd, _, _ := rotationOf(t, onlyRotation(t, ms, planned))
	if sw.GetPhase() != phaseSwitched || !sw.GetEmergency() || hex.EncodeToString(sw.GetPreviousRootSha256()) != oldRoot.Fingerprint {
		t.Fatalf("emergency message %v", sw)
	}
	if wd.GetPhase() != phaseWithdrawn || hex.EncodeToString(wd.GetPreviousRootSha256()) != oldRoot.Fingerprint {
		t.Fatalf("superseded message %v", wd)
	}
	e.clock.Add(time.Second)
	ray = apply(t, e, ray, ms)
	if ray.Has(planned.Fingerprint) || !ray.Has(em.Fingerprint) || !ray.Has(oldRoot.Fingerprint) {
		t.Fatalf("anchors after the emergency rotation %v", ray.Fingerprints())
	}
	// The next signer key gets an endorsement from the compromised root, so
	// rays that did not re-enroll yet still catch up.
	e.clock.Add(time.Hour)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(2 * time.Minute)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, id := rotationOf(t, onlyRotation(t, rayRotations(t, e), em)); id != mtls.RootEndorsementID {
		t.Fatalf("emergency SWITCHED after the signer rotation signed by %s", id)
	}
	late := apply(t, e, anchorsOf(t, oldRoot), rayRotations(t, e))
	if !late.Has(em.Fingerprint) || late.Has(planned.Fingerprint) {
		t.Fatalf("late ray anchors %v", late.Fingerprints())
	}

	if err := e.s.RetireComponentCA(e.ctx, oldRoot.ID, forceOpts(oldRoot)); err != nil {
		t.Fatalf("forced retirement with endorsement certificates: %v", err)
	}
	// The WITHDRAWN message can no longer be signed (its endorsing root is
	// gone) and stays listed only until it expires.
	ms = rayRotations(t, e)
	if len(ms) != 2 {
		t.Fatalf("%d messages after the forced retirement", len(ms))
	}
	if rr, _, _ := rotationOf(t, onlyRotation(t, ms, planned)); rr.GetPhase() != phaseWithdrawn {
		t.Fatalf("superseded root listed as %v", rr.GetPhase())
	}
	rr, signer, _ := rotationOf(t, onlyRotation(t, ms, em))
	if rr.GetPhase() != phaseRetired || raytrust.Fingerprint(rr.GetRootCertificate()) != em.Fingerprint || signer.CheckSignatureFrom(rootCert(t, em)) != nil {
		t.Fatalf("after the forced retirement: phase %v", rr.GetPhase())
	}
	ray = apply(t, e, ray, []*commonv1.SignedMessage{onlyRotation(t, ms, em)})
	if ray.Has(oldRoot.Fingerprint) || !ray.Has(em.Fingerprint) || len(ray.Roots) != 1 {
		t.Fatalf("anchors after RETIRED %v", ray.Fingerprints())
	}
	// Once it expired, the WITHDRAWN message leaves the list.
	e.clock.Add(raytrust.MaxRootRotationValidity)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	if ms := rayRotations(t, e); len(ms) != 1 {
		t.Fatalf("%d messages after the WITHDRAWN message expired", len(ms))
	}
}

// TestRayRootRotationForcedRetireBeforeSignerRotation_NFR_SEC_03_FR_CRT_05: a forced
// retirement right after an emergency rotation lists RETIRED only once a
// signer key has a certificate from the emergency root (the next signer
// rotation); endorsement certificates come only from a previous root
// (ADR-0094 decision 3.2).
func TestRayRootRotationForcedRetireBeforeSignerRotation_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	cas, _ := e.s.ComponentCAs(e.ctx)
	em, err := e.s.RotateComponentCA(e.ctx, emergencyOpts)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.RetireComponentCA(e.ctx, cas[0].ID, forceOpts(cas[0])); err != nil {
		t.Fatal(err)
	}
	if ms := rayRotations(t, e); len(ms) != 1 {
		t.Fatalf("%d messages right after the forced retirement, want the stored SWITCHED", len(ms))
	} else if rr, _, _ := rotationOf(t, ms[0]); rr.GetPhase() != phaseSwitched {
		t.Fatalf("listed %v before a signer key of the emergency root exists", rr.GetPhase())
	}
	e.clock.Add(time.Hour)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(2 * time.Minute)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	ms := rayRotations(t, e)
	if len(ms) != 1 {
		t.Fatalf("%d messages", len(ms))
	}
	if rr, _, _ := rotationOf(t, onlyRotation(t, ms, em)); rr.GetPhase() != phaseRetired {
		t.Fatalf("phase %v after the signer rotation", rr.GetPhase())
	}
}

// TestRayRootRotationFailureIsolated_NFR_SEC_03_FR_CRT_05: a rotation whose message
// cannot be signed (its endorsing root's token key is gone) keeps its stored
// message listed, and the other rotations are still signed.
func TestRayRootRotationFailureIsolated_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	cas, _ := e.s.ComponentCAs(e.ctx)
	a := cas[0]
	b, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Add(3*time.Hour + time.Second)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	c, err := e.s.RotateComponentCA(e.ctx, emergencyOpts)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.keys.Destroy(e.ctx, a.KeyLabel); err != nil {
		t.Fatal(err)
	}
	// The next signer key has its certificate from c and needs
	// endorsements from a (fails) and from b once it is active.
	e.clock.Add(time.Hour)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	before := onlyRotation(t, rayRotations(t, e), b)
	e.clock.Add(2 * time.Minute)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	ms := rayRotations(t, e)
	if got := onlyRotation(t, ms, b); !proto.Equal(got, before) {
		t.Fatal("the failing rotation's stored message was not kept")
	}
	m := onlyRotation(t, ms, c)
	_, signer, id := rotationOf(t, m)
	if id != mtls.RootEndorsementID || signer.CheckSignatureFrom(rootCert(t, b)) != nil {
		t.Fatalf("the other rotation was not signed with an endorsement from its previous root: %s", id)
	}
	if late := apply(t, e, anchorsOf(t, b), []*commonv1.SignedMessage{m}); !late.Has(c.Fingerprint) {
		t.Fatal("the other rotation does not verify")
	}
}

// TestRayRootRotationReadsDoNotSign_NFR_SEC_03_FR_CRT_05 covers the distribution rule
// behind ADR-0094 decision 3.6: the trust bundle, the enrollment response
// and every other reader only read the stored messages; a time-based change
// (here the switch at sign_from) is signed by the signer job, which then
// publishes a revision, even when the trust bundle was read first.
func TestRayRootRotationReadsDoNotSign_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	newRoot, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// The signer job keeps PUBLISHED fresh through the publish window.
	for e.clock.Now().Before(newRoot.SignFrom.Add(-30 * time.Minute)) {
		e.clock.Add(30 * time.Minute)
		if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
			t.Fatal(err)
		}
	}
	published := onlyRotation(t, rayRotations(t, e), newRoot)
	e.clock.Add(newRoot.SignFrom.Sub(e.clock.Now()) + time.Second)
	// Readers first: they serve the stored PUBLISHED message.
	if got := rayRotations(t, e); len(got) != 1 || !proto.Equal(got[0], published) {
		t.Fatal("a reader changed the listed messages")
	}
	enrolled, _ := enrollRay(t, e)
	if len(enrolled.GetRootRotations()) != 1 || !proto.Equal(enrolled.GetRootRotations()[0], published) {
		t.Fatal("the enrollment response changed the listed messages")
	}
	notified := len(e.notify.reasonsCopy())
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	if reasons := e.notify.reasonsCopy(); len(reasons) == notified {
		t.Fatal("the switch published no revision")
	}
	if rr, _, _ := rotationOf(t, onlyRotation(t, rayRotations(t, e), newRoot)); rr.GetPhase() != phaseSwitched {
		t.Fatalf("phase %v after the signer job", rr.GetPhase())
	}
	// A signer key created at that run activates after its propagation
	// delay and re-signs; after that nothing is due, and a run publishes
	// nothing.
	e.clock.Add(2 * time.Minute)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	notified = len(e.notify.reasonsCopy())
	e.clock.Add(time.Minute)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	if len(e.notify.reasonsCopy()) != notified {
		t.Fatalf("a run without a change published a revision: %v", e.notify.reasonsCopy()[notified:])
	}
	// Re-signing at half of the validity publishes again.
	e.clock.Add(25 * time.Minute) // the signer certificate (2 h) caps the message
	notified = len(e.notify.reasonsCopy())
	before := onlyRotation(t, rayRotations(t, e), newRoot)
	for range 60 {
		e.clock.Add(time.Minute)
		if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(onlyRotation(t, rayRotations(t, e), newRoot), before) {
			break
		}
	}
	if proto.Equal(onlyRotation(t, rayRotations(t, e), newRoot), before) || len(e.notify.reasonsCopy()) == notified {
		t.Fatal("no re-signing with a revision within an hour")
	}
}

// TestRayRootRotationIssuedAtMonotonic_NFR_SEC_03_FR_CRT_05: a message signed again
// never has an issued_at at or before the stored one, even when the stored
// one came from a replica whose clock ran ahead (ADR-0094 decision 3.4).
func TestRayRootRotationIssuedAtMonotonic_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	newRoot, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ahead := e.clock.Now().Add(4 * time.Hour).UTC().Truncate(time.Second)
	if _, err := e.db.Exec(e.ctx, `UPDATE ca_root_rotation_messages SET issued_at = $1, expires_at = $2`, ahead, ahead.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(3*time.Hour + time.Second) // switch: the phase change re-signs
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	rr, _, _ := rotationOf(t, onlyRotation(t, rayRotations(t, e), newRoot))
	if rr.GetPhase() != phaseSwitched || !rr.GetIssuedAt().AsTime().Equal(ahead.Add(time.Second)) {
		t.Fatalf("re-signed %v at %s, want issued_at %s", rr.GetPhase(), rr.GetIssuedAt().AsTime(), ahead.Add(time.Second))
	}
}

// TestRayRootRotationConcurrentReplicas_NFR_SEC_03_FR_CRT_05: two control plane
// replicas refresh at once on one database; the lock lets one sign, both
// end with the same message, and the signer key gets one endorsement.
func TestRayRootRotationConcurrentReplicas_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	other, err := New(e.s.cfg, Deps{DB: e.db, Keys: e.keys, Audit: e.audit, Notifier: e.notify, Now: e.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	newRoot, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Add(3*time.Hour + time.Second)
	// Both replicas run the signer job at once: one rotates the signer key
	// (its certificate from the new root, so SWITCHED needs an
	// endorsement), and both refresh the messages under the lock.
	var wg sync.WaitGroup
	results := make([][]*commonv1.SignedMessage, 2)
	errs := make([]error, 2)
	for i, svc := range []*Service{e.s, other} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = svc.RotateSignerIfDue(e.ctx)
		}()
	}
	wg.Wait()
	for i, svc := range []*Service{e.s, other} {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if results[i], errs[i] = svc.RayRootRotations(e.ctx); errs[i] != nil {
			t.Fatal(errs[i])
		}
	}
	if len(results[0]) != 1 || len(results[1]) != 1 || !proto.Equal(results[0][0], results[1][0]) {
		t.Fatal("replicas list different messages")
	}
	if rr, _, id := rotationOf(t, onlyRotation(t, results[0], newRoot)); rr.GetPhase() != phaseSwitched || id != mtls.RootEndorsementID {
		t.Fatalf("SWITCHED %v signed by %s", rr.GetPhase(), id)
	}
	var n, signers int
	if err := e.db.QueryRow(e.ctx, `SELECT count(*), count(DISTINCT signer_id) FROM ca_root_endorsements`).Scan(&n, &signers); err != nil {
		t.Fatal(err)
	}
	if n != 1 || signers != 1 {
		t.Fatalf("%d endorsement certificates for %d signer keys, want one", n, signers)
	}
}

// TestRootEndorsementWindow_NFR_SEC_03_FR_CRT_05 covers the limits of ADR-0094
// decision 3.2: no endorsement certificate before the switch, only for the
// active signer key, and none from the rotation's retire_after on.
func TestRootEndorsementWindow_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	if _, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{}); err != nil {
		t.Fatal(err)
	}
	endorsements := func() int {
		t.Helper()
		var n int
		if err := e.db.QueryRow(e.ctx, `SELECT count(*) FROM ca_root_endorsements`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Publish window, signer keys rotating on time: no endorsement.
	for range 5 {
		e.clock.Add(30 * time.Minute)
		if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := endorsements(); n != 0 {
		t.Fatalf("%d endorsement certificates before the switch", n)
	}
	// After the switch every endorsement belongs to a key that was active
	// when it was issued (issued at the key's activation at the latest).
	var retireAt time.Time
	for range 12 {
		e.clock.Add(30 * time.Minute)
		if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
			t.Fatal(err)
		}
		if cas, _ := e.s.ComponentCAs(e.ctx); len(cas) > 1 && cas[1].RetireAfter != nil {
			retireAt = *cas[1].RetireAfter
		}
		var inactive int
		if err := e.db.QueryRow(e.ctx, `SELECT count(*) FROM ca_root_endorsements x JOIN ca_state k ON k.id = x.signer_id
			WHERE k.sign_from > $1`, e.clock.Now()).Scan(&inactive); err != nil {
			t.Fatal(err)
		}
		if inactive != 0 {
			t.Fatalf("%d endorsement certificates for keys that do not sign yet", inactive)
		}
	}
	if n := endorsements(); n == 0 || retireAt.IsZero() {
		t.Fatalf("%d endorsement certificates after the switch", n)
	}
	// At and after retire_after none is issued.
	roots, err := e.s.loadRoots(e.ctx, e.db)
	if err != nil {
		t.Fatal(err)
	}
	var prev caRow
	for _, r := range roots {
		if r.previous == nil {
			prev = r
		}
	}
	prev.destroyed = nil // the window, not the retirement, is under test
	if _, ok := e.s.endorsementUntil(prev, roots, retireAt.Add(-time.Minute)); !ok {
		t.Fatal("no endorsement allowed before retire_after")
	}
	for _, at := range []time.Time{retireAt, retireAt.Add(time.Hour)} {
		if _, ok := e.s.endorsementUntil(prev, roots, at); ok {
			t.Fatalf("endorsement allowed at %s, retire_after %s", at, retireAt)
		}
	}
	for _, r := range roots {
		if r.previous != nil {
			if _, ok := e.s.endorsementUntil(r, roots, e.clock.Now()); ok {
				t.Fatal("endorsement allowed from the current root")
			}
		}
	}
}

// TestRayRootRotationInfersMissingLink_NFR_SEC_03_FR_CRT_05: a root written without
// a rotation link (by a replica of the previous release during a rolling
// upgrade) gets its previous root by the rule of migration 0038, and its
// rotation is listed.
func TestRayRootRotationInfersMissingLink_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	cas, _ := e.s.ComponentCAs(e.ctx)
	e.clock.Add(time.Minute)
	newRoot, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Exec(e.ctx, `UPDATE ca_state SET previous_id = NULL`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Exec(e.ctx, `DELETE FROM ca_root_rotation_messages`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	rr, _, _ := rotationOf(t, onlyRotation(t, rayRotations(t, e), newRoot))
	if rr.GetPhase() != phasePublished || hex.EncodeToString(rr.GetPreviousRootSha256()) != cas[0].Fingerprint {
		t.Fatalf("inferred rotation %v from %x", rr.GetPhase(), rr.GetPreviousRootSha256())
	}
	var stored *uuid.UUID
	if err := e.db.QueryRow(e.ctx, `SELECT previous_id FROM ca_state WHERE id = $1`, newRoot.ID).Scan(&stored); err != nil || stored == nil || *stored != cas[0].ID {
		t.Fatalf("inferred link not stored: %v %v", stored, err)
	}
	var first *uuid.UUID
	if err := e.db.QueryRow(e.ctx, `SELECT previous_id FROM ca_state WHERE id = $1`, cas[0].ID).Scan(&first); err != nil || first != nil {
		t.Fatalf("the first root got a previous root: %v %v", first, err)
	}
}

// TestPendingRayRevocationsSigned_FR_CON_05: the signer job signs the
// revocations of rays revoked before the control plane signed them, so
// revocation streams find them signed.
func TestPendingRayRevocationsSigned_FR_CON_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	enrolled, _ := enrollRay(t, e)
	rayID := enrolled.GetRayId()
	if err := e.s.RevokeRay(e.ctx, rayID, "compromised"); err != nil {
		t.Fatal(err)
	}
	// As if revoked before the upgrade.
	if _, err := e.db.Exec(e.ctx, `DELETE FROM ray_revocation_messages`); err != nil {
		t.Fatal(err)
	}
	e.s.rayRevs = rayRevocationCache{}
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	m, err := e.s.storedRayRevocation(e.ctx, rayID)
	if err != nil || m == nil {
		t.Fatalf("pending revocation not signed by the signer job: %v", err)
	}
	if _, err := raytrust.VerifyRayRevocation(m, rayID, certsFromPEM(t, enrolled.GetCaBundlePem()), e.clock.Now()); err != nil {
		t.Fatal(err)
	}
}

func (n *notifyRecorder) reasonsCopy() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.reasons...)
}

// hungKeys is a key store whose signer keys block in Sign, ignoring any
// context, until release is closed: a token that stopped answering.
type hungKeys struct {
	KeyStore
	release chan struct{}
	entered chan struct{}
}

func (h *hungKeys) Signer(ctx context.Context, label string) (crypto.Signer, error) {
	sg, err := h.KeyStore.Signer(ctx, label)
	if err != nil || !strings.HasPrefix(label, "zeroray-signer-") {
		return sg, err
	}
	return hungSigner{Signer: sg, h: h}, nil
}

type hungSigner struct {
	crypto.Signer
	h *hungKeys
}

func (s hungSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	select {
	case s.h.entered <- struct{}{}:
	default:
	}
	<-s.h.release
	return s.Signer.Sign(r, digest, opts)
}

// TestSignedRayRevocationHungToken_FR_CON_05: a signature that the token
// never answers returns at the caller's deadline, later callers do not pile
// up on the token beyond the bound, and the abandoned signature stores
// nothing when it finishes.
func TestSignedRayRevocationHungToken_FR_CON_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	hung := &hungKeys{KeyStore: e.keys, release: make(chan struct{}), entered: make(chan struct{}, 16)}
	e.s.keys = hung
	e.s.signers.invalidate()
	var released bool
	release := func() {
		if !released {
			close(hung.release)
			released = true
		}
	}
	t.Cleanup(release)
	for i := range maxRayRevocationSigning + 3 {
		ctx, cancel := context.WithTimeout(e.ctx, 100*time.Millisecond)
		start := time.Now()
		_, err := e.s.SignedRayRevocation(ctx, uuid.NewString(), time.Time{})
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("call %d: %v, want the deadline", i, err)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("call %d returned after %v", i, d)
		}
	}
	if n := len(hung.entered); n > maxRayRevocationSigning {
		t.Fatalf("%d signatures reached the hung token, at most %d may", n, maxRayRevocationSigning)
	}
	release()
	// The abandoned signatures finish and free their slots; none is stored.
	deadline := time.Now().Add(5 * time.Second)
	for len(e.s.rayRevSlots) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(e.s.rayRevSlots) != 0 {
		t.Fatal("abandoned signatures did not free their slots")
	}
	var n int
	if err := e.db.QueryRow(e.ctx, `SELECT count(*) FROM ray_revocation_messages`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d revocations stored by abandoned signatures (%v)", n, err)
	}
	// The token answers again.
	rayID := uuid.NewString()
	m, err := e.s.SignedRayRevocation(e.ctx, rayID, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	cas, _ := e.s.ComponentCAs(e.ctx)
	if _, err := raytrust.VerifyRayRevocation(m, rayID, []*x509.Certificate{rootCert(t, cas[0])}, e.clock.Now()); err != nil {
		t.Fatal(err)
	}
}

// countingKeys counts signatures by signer keys.
type countingKeys struct {
	KeyStore
	mu sync.Mutex
	n  int
}

func (c *countingKeys) Signer(ctx context.Context, label string) (crypto.Signer, error) {
	sg, err := c.KeyStore.Signer(ctx, label)
	if err != nil || !strings.HasPrefix(label, "zeroray-signer-") {
		return sg, err
	}
	return countingSigner{Signer: sg, c: c}, nil
}

type countingSigner struct {
	crypto.Signer
	c *countingKeys
}

func (s countingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.c.mu.Lock()
	s.c.n++
	s.c.mu.Unlock()
	return s.Signer.Sign(r, digest, opts)
}

// TestPendingRayRevocationsOnce_FR_CON_05: replicas that run the backlog at
// the same time sign each pending revocation once.
func TestPendingRayRevocationsOnce_FR_CON_05(t *testing.T) {
	e := newEnv(t, shortLifetimes)
	const rays = 5
	for range rays {
		enrolled, _ := enrollRay(t, e)
		if err := e.s.RevokeRay(e.ctx, enrolled.GetRayId(), "compromised"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.db.Exec(e.ctx, `DELETE FROM ray_revocation_messages`); err != nil {
		t.Fatal(err)
	}
	counter := &countingKeys{KeyStore: e.keys}
	var svcs []*Service
	for range 3 {
		svc, err := New(e.s.cfg, Deps{DB: e.db, Keys: counter, Audit: e.audit, Now: e.clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		svcs = append(svcs, svc)
	}
	var wg sync.WaitGroup
	for _, svc := range svcs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := svc.signPendingRayRevocations(e.ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	// A replica that skipped while another held the lock finds nothing
	// left on its next run.
	for _, svc := range svcs {
		if _, err := svc.signPendingRayRevocations(e.ctx); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := e.db.QueryRow(e.ctx, `SELECT count(*) FROM ray_revocation_messages`).Scan(&n); err != nil || n != rays {
		t.Fatalf("%d signed revocations stored, want %d (%v)", n, rays, err)
	}
	if counter.n != rays {
		t.Fatalf("the token signed %d ray revocations for %d pending ones", counter.n, rays)
	}
}
