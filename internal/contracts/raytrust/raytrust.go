// Package raytrust implements the shared rules for a ray's component CA
// trust anchors (ADR-0094, issue #26): CA fingerprints pinned at enrollment
// (IF-1 `EnrollmentToken.ca_fingerprints`, IF-4), the control-plane-signed
// ray revocation (IF-3 `RayRevocation`) and the control-plane-signed root
// rotation (IF-3 `RootRotation`). It is the reference for the checks that
// api/proto/zeroray/tunnel/v1/signed.proto describes. The ray (WS5) applies
// it, and the control plane (WS11, WS1) uses the same constants and the
// signing input when it builds the messages, so the rules cannot drift
// apart. contracttest.RunRayTrust checks an implementation against it.
package raytrust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

const (
	// Capability is the IF-3 Hello capability of a ray that accepts
	// TrustUpdate. The data plane sends TrustUpdate only to rays that
	// announce it.
	Capability = "trust.root-rotation"
	// RayRevocationType is the SignedMessage payload type of RayRevocation.
	RayRevocationType = "zeroray.tunnel.v1.RayRevocation"
	// RootRotationType is the SignedMessage payload type of RootRotation.
	RootRotationType = "zeroray.tunnel.v1.RootRotation"
	// SignedContext is the domain separator of every SignedMessage
	// signature (ADR-0003 decision 5).
	SignedContext = "zeroray.signed.v1"
	// Skew is the clock skew allowed on issued_at and expires_at.
	Skew = 30 * time.Second
	// MaxRootRotationValidity is the longest span from issued_at to
	// expires_at of a RootRotation.
	MaxRootRotationValidity = 48 * time.Hour
	// ListAfterEnd is how long the control plane keeps listing a rotation
	// after the previous root retired or the new root was withdrawn: the
	// longest ray certificate lifetime.
	ListAfterEnd = 30 * 24 * time.Hour
	// MaxFingerprints is the largest number of CA fingerprints a token
	// carries and a ray accepts as its pin.
	MaxFingerprints = 2
)

// Errors returned by the checks. Callers log them; none of them closes a
// tunnel.
var (
	// ErrNoPinnedRoot means the CA bundle holds no root whose fingerprint
	// is pinned.
	ErrNoPinnedRoot = errors.New("raytrust: the CA bundle holds no pinned root")
	// ErrUnknownRoot means the root a message must verify against is not
	// among the anchors.
	ErrUnknownRoot = errors.New("raytrust: the endorsing root is not a trust anchor")
	// ErrStale means the message is older than, or not allowed after, the
	// one already applied for the same root.
	ErrStale = errors.New("raytrust: root rotation is stale or not allowed after the applied phase")
	// ErrTime means the ray's clock is outside the message's validity.
	ErrTime = errors.New("raytrust: message outside its validity")
	// ErrInvalid means the payload is malformed or inconsistent.
	ErrInvalid = errors.New("raytrust: invalid message")
	// ErrWrongRay means a RayRevocation names another ray.
	ErrWrongRay = errors.New("raytrust: ray revocation for another ray")
)

// Fingerprint returns the lower-case hex SHA-256 of a certificate's DER,
// the form of IF-1 `ca_fingerprints` and of the data plane join pin.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// ParseFingerprints parses the ray setting ZERORAY_ENROLLMENT_CA_FINGERPRINTS:
// one to MaxFingerprints hex SHA-256 values separated by commas or white
// space. Upper-case hex is accepted and returned in lower case. An empty
// string returns no pin.
func ParseFingerprints(s string) ([]string, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.ToLower(f)
		if b, err := hex.DecodeString(f); err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("%w: CA fingerprint %q is not a hex SHA-256", ErrInvalid, f)
		}
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	if len(out) > MaxFingerprints {
		return nil, fmt.Errorf("%w: %d CA fingerprints, at most %d", ErrInvalid, len(out), MaxFingerprints)
	}
	return out, nil
}

// PinRoots returns the roots of an enrollment CA bundle whose fingerprint is
// pinned, in bundle order (IF-4 "Trust anchors of a ray"). Without pins it
// returns the whole bundle (trust on first use). It fails when pins are given
// and no root matches.
func PinRoots(bundle []*x509.Certificate, pins []string) ([]*x509.Certificate, error) {
	if len(pins) == 0 {
		return slices.Clone(bundle), nil
	}
	var out []*x509.Certificate
	for _, c := range bundle {
		if slices.Contains(pins, Fingerprint(c.Raw)) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil, ErrNoPinnedRoot
	}
	return out, nil
}

// SigningInput returns the bytes a SignedMessage signature covers:
// "zeroray.signed.v1" || 0x00 || payload_type || 0x00 || payload.
func SigningInput(payloadType string, payload []byte) []byte {
	out := make([]byte, 0, len(SignedContext)+len(payloadType)+len(payload)+2)
	out = append(out, SignedContext...)
	out = append(out, 0)
	out = append(out, payloadType...)
	out = append(out, 0)
	return append(out, payload...)
}

// KeyID returns the key ID of an Ed25519 public key: base64url without
// padding of the first 16 bytes of its SHA-256 (common.v1 GrantKey.key_id).
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// VerifyEnvelope checks a SignedMessage in the order of ADR-0003 decision 5
// against the given roots, with the signer certificates validated at the
// given time (zero means now), and returns the payload.
func VerifyEnvelope(m *commonv1.SignedMessage, payloadType string, roots []*x509.Certificate, at time.Time) ([]byte, error) {
	return verifyEnvelope(m, payloadType, roots, at, mtls.SignerID)
}

// verifyEnvelope is VerifyEnvelope accepting a signer leaf with any of the
// given identities.
func verifyEnvelope(m *commonv1.SignedMessage, payloadType string, roots []*x509.Certificate, at time.Time, ids ...mtls.ID) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: signed message missing", ErrInvalid)
	}
	if len(roots) == 0 {
		return nil, ErrUnknownRoot
	}
	pool := x509.NewCertPool()
	for _, r := range roots {
		pool.AddCert(r)
	}
	chain := make([]*x509.Certificate, 0, len(m.GetSignerCertificateChain()))
	for _, der := range m.GetSignerCertificateChain() {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: signer certificate: %w", ErrInvalid, err)
		}
		chain = append(chain, c)
	}
	var pub ed25519.PublicKey
	var err error
	for _, id := range ids {
		if pub, err = mtls.VerifySignerIdentity(chain, pool, at, id); err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	if KeyID(pub) != m.GetKeyId() {
		return nil, fmt.Errorf("%w: key_id does not match the signer certificate", ErrInvalid)
	}
	if m.GetPayloadType() != payloadType {
		return nil, fmt.Errorf("%w: payload type %q, want %q", ErrInvalid, m.GetPayloadType(), payloadType)
	}
	if len(m.GetSignature()) != ed25519.SignatureSize || !ed25519.Verify(pub, SigningInput(m.GetPayloadType(), m.GetPayload()), m.GetSignature()) {
		return nil, fmt.Errorf("%w: signature invalid", ErrInvalid)
	}
	return m.GetPayload(), nil
}

// VerifyRayRevocation checks a signed RayRevocation for the ray rayID
// against the ray's trust anchors: the signer chain validated at the
// message's issued_at, issued_at not later than now plus Skew, and the ray
// ID. A ray that gets a nil error writes its persistent revoked marker.
func VerifyRayRevocation(m *commonv1.SignedMessage, rayID string, anchors []*x509.Certificate, now time.Time) (*tunnelv1.RayRevocation, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: no signed ray revocation", ErrInvalid)
	}
	if m.GetPayloadType() != RayRevocationType {
		return nil, fmt.Errorf("%w: payload type %q, want %q", ErrInvalid, m.GetPayloadType(), RayRevocationType)
	}
	rev := &tunnelv1.RayRevocation{}
	if err := proto.Unmarshal(m.GetPayload(), rev); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if rev.GetIssuedAt() == nil {
		return nil, fmt.Errorf("%w: issued_at missing", ErrInvalid)
	}
	issued := rev.GetIssuedAt().AsTime()
	if issued.After(now.Add(Skew)) {
		return nil, fmt.Errorf("%w: issued_at %s is in the future", ErrTime, issued.Format(time.RFC3339))
	}
	if _, err := VerifyEnvelope(m, RayRevocationType, anchors, issued); err != nil {
		return nil, err
	}
	if rev.GetRayId() != rayID {
		return nil, fmt.Errorf("%w: %q", ErrWrongRay, rev.GetRayId())
	}
	return rev, nil
}

// Applied is what a ray records per new root after applying a RootRotation.
type Applied struct {
	// Phase is the phase applied last.
	Phase tunnelv1.RootRotationPhase `json:"phase"`
	// IssuedAt is the issued_at of that message.
	IssuedAt time.Time `json:"issued_at"`
}

// Anchors are a ray's component CA trust anchors and the root rotations it
// has applied. The zero value holds no anchor. A ray persists Anchors (the
// JSON form is stable) before it uses a changed value.
type Anchors struct {
	// Roots are the DER root certificates, in the order they were added.
	Roots [][]byte `json:"roots"`
	// Applied is keyed by the fingerprint of the rotation's new root.
	Applied map[string]Applied `json:"applied,omitempty"`
}

// NewAnchors returns anchors holding the given roots, for example the
// result of PinRoots at enrollment.
func NewAnchors(roots []*x509.Certificate) *Anchors {
	a := &Anchors{}
	for _, r := range roots {
		if !a.Has(Fingerprint(r.Raw)) {
			a.Roots = append(a.Roots, slices.Clone(r.Raw))
		}
	}
	return a
}

// Has reports whether a root with this fingerprint is an anchor.
func (a *Anchors) Has(fingerprint string) bool {
	return a.find(fingerprint) != nil
}

func (a *Anchors) find(fingerprint string) []byte {
	for _, der := range a.Roots {
		if Fingerprint(der) == fingerprint {
			return der
		}
	}
	return nil
}

// Fingerprints returns the fingerprints of the anchors in order.
func (a *Anchors) Fingerprints() []string {
	out := make([]string, 0, len(a.Roots))
	for _, der := range a.Roots {
		out = append(out, Fingerprint(der))
	}
	return out
}

// Certificates parses the anchors.
func (a *Anchors) Certificates() ([]*x509.Certificate, error) {
	out := make([]*x509.Certificate, 0, len(a.Roots))
	for _, der := range a.Roots {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// Pool returns the anchors as a certificate pool.
func (a *Anchors) Pool() (*x509.CertPool, error) {
	certs, err := a.Certificates()
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p, nil
}

// Clone returns a deep copy.
func (a *Anchors) Clone() *Anchors {
	out := &Anchors{Roots: make([][]byte, 0, len(a.Roots))}
	for _, der := range a.Roots {
		out.Roots = append(out.Roots, slices.Clone(der))
	}
	if a.Applied != nil {
		out.Applied = make(map[string]Applied, len(a.Applied))
		for k, v := range a.Applied {
			out.Applied[k] = v
		}
	}
	return out
}

// allowedAfter reports whether phase next may follow the applied phase
// prev for the same new root (signed.proto RootRotation).
func allowedAfter(prev, next tunnelv1.RootRotationPhase) bool {
	const (
		published = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED
		switched  = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED
		retired   = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED
		withdrawn = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_WITHDRAWN
	)
	switch prev {
	case published:
		return true
	case switched:
		return next == switched || next == retired
	case retired, withdrawn:
		return next == prev
	}
	return false
}

// ApplyRootRotation checks a signed RootRotation against the anchors at the
// ray's time now and returns the new anchors; a and the message are not
// changed. On error the ray keeps a unchanged. The checks and their order
// are those of signed.proto RootRotation.
func (a *Anchors) ApplyRootRotation(m *commonv1.SignedMessage, now time.Time) (*Anchors, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: no signed root rotation", ErrInvalid)
	}
	if m.GetPayloadType() != RootRotationType {
		return nil, fmt.Errorf("%w: payload type %q, want %q", ErrInvalid, m.GetPayloadType(), RootRotationType)
	}
	rr := &tunnelv1.RootRotation{}
	if err := proto.Unmarshal(m.GetPayload(), rr); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	phase := rr.GetPhase()
	switch phase {
	case tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED,
		tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_WITHDRAWN:
	default:
		return nil, fmt.Errorf("%w: phase %v", ErrInvalid, phase)
	}
	newFP := Fingerprint(rr.GetRootCertificate())
	if len(rr.GetPreviousRootSha256()) != sha256.Size {
		return nil, fmt.Errorf("%w: previous_root_sha256 is not 32 bytes", ErrInvalid)
	}
	prevFP := hex.EncodeToString(rr.GetPreviousRootSha256())
	if prevFP == newFP {
		return nil, fmt.Errorf("%w: the new root equals the previous root", ErrInvalid)
	}
	retired := phase == tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED
	var trusted []string
	for _, h := range rr.GetTrustedRootSha256() {
		if len(h) != sha256.Size {
			return nil, fmt.Errorf("%w: trusted_root_sha256 entry is not 32 bytes", ErrInvalid)
		}
		trusted = append(trusted, hex.EncodeToString(h))
	}
	if retired != (len(trusted) > 0) {
		return nil, fmt.Errorf("%w: trusted_root_sha256 must be set exactly for RETIRED", ErrInvalid)
	}
	if retired && !slices.Contains(trusted, newFP) {
		return nil, fmt.Errorf("%w: trusted_root_sha256 lacks the new root", ErrInvalid)
	}
	if err := checkRoot(rr.GetRootCertificate(), now); err != nil {
		return nil, err
	}
	if rr.GetIssuedAt() == nil || rr.GetExpiresAt() == nil {
		return nil, fmt.Errorf("%w: issued_at and expires_at are required", ErrInvalid)
	}
	issued, expires := rr.GetIssuedAt().AsTime(), rr.GetExpiresAt().AsTime()
	if expires.Before(issued) || expires.Sub(issued) > MaxRootRotationValidity {
		return nil, fmt.Errorf("%w: expires_at must lie within %s after issued_at", ErrInvalid, MaxRootRotationValidity)
	}
	if now.Before(issued.Add(-Skew)) || now.After(expires.Add(Skew)) {
		return nil, fmt.Errorf("%w: valid from %s to %s", ErrTime, issued.Format(time.RFC3339), expires.Format(time.RFC3339))
	}
	if prev, ok := a.Applied[newFP]; ok {
		if !issued.After(prev.IssuedAt) || !allowedAfter(prev.Phase, phase) {
			return nil, fmt.Errorf("%w: applied %v at %s, got %v at %s", ErrStale, prev.Phase, prev.IssuedAt.Format(time.RFC3339), phase, issued.Format(time.RFC3339))
		}
	}
	endorsing := prevFP
	if retired {
		endorsing = newFP
	}
	der := a.find(endorsing)
	if der == nil {
		return nil, fmt.Errorf("%w: %s", ErrUnknownRoot, endorsing)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	// Only this check accepts an endorsement signer certificate
	// (mtls.RootEndorsementID, ADR-0094).
	if _, err := verifyEnvelope(m, RootRotationType, []*x509.Certificate{root}, now, mtls.SignerID, mtls.RootEndorsementID); err != nil {
		return nil, err
	}

	out := a.Clone()
	switch phase {
	case tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED:
		if !out.Has(newFP) {
			out.Roots = append(out.Roots, slices.Clone(rr.GetRootCertificate()))
		}
	case tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED:
		// A root added by a message signed after this RETIRED stays: the
		// trusted set was computed before that root was live.
		out.Roots = slices.DeleteFunc(out.Roots, func(d []byte) bool {
			fp := Fingerprint(d)
			if slices.Contains(trusted, fp) {
				return false
			}
			if ap, ok := out.Applied[fp]; ok && ap.IssuedAt.After(issued) {
				return false
			}
			return true
		})
	case tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_WITHDRAWN:
		out.Roots = slices.DeleteFunc(out.Roots, func(d []byte) bool { return bytes.Equal(d, rr.GetRootCertificate()) })
	}
	if out.Applied == nil {
		out.Applied = map[string]Applied{}
	}
	out.Applied[newFP] = Applied{Phase: phase, IssuedAt: issued}
	return out, nil
}

// checkRoot checks that der is a self-signed CA certificate valid at now.
func checkRoot(der []byte, now time.Time) error {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("%w: root_certificate: %w", ErrInvalid, err)
	}
	if !c.BasicConstraintsValid || !c.IsCA {
		return fmt.Errorf("%w: root_certificate is not a CA certificate", ErrInvalid)
	}
	if err := c.CheckSignatureFrom(c); err != nil {
		return fmt.Errorf("%w: root_certificate is not self-signed: %w", ErrInvalid, err)
	}
	if now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return fmt.Errorf("%w: root_certificate is not valid now", ErrTime)
	}
	return nil
}

// ApplyRootRotations applies a list of signed RootRotation messages, as a
// ray does with a TrustUpdate or IF-4 EnrollResponse.root_rotations: in
// ascending issued_at order, whatever order they arrived in (an entry whose
// payload does not parse comes first and fails). An entry that fails its
// checks is skipped and its error returned; the others are still applied. It
// returns the resulting anchors, which equal a when nothing applied.
func (a *Anchors) ApplyRootRotations(ms []*commonv1.SignedMessage, now time.Time) (*Anchors, []error) {
	type entry struct {
		m      *commonv1.SignedMessage
		issued time.Time
	}
	entries := make([]entry, 0, len(ms))
	for _, m := range ms {
		rr := &tunnelv1.RootRotation{}
		var issued time.Time
		if m != nil && proto.Unmarshal(m.GetPayload(), rr) == nil && rr.GetIssuedAt() != nil {
			issued = rr.GetIssuedAt().AsTime()
		}
		entries = append(entries, entry{m, issued})
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].issued.Before(entries[j].issued) })
	out := a
	var errs []error
	for _, e := range entries {
		next, err := out.ApplyRootRotation(e.m, now)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = next
	}
	return out, errs
}

// VerifyEnrollment checks an IF-4 enrollment response as a ray does (IF-4
// "Trust anchors of a ray"): it keeps the pinned roots of the CA bundle (all
// of them without pins), applies the signed root rotations of the response
// in ascending issued_at order, skipping entries that fail, and requires the
// issued certificate chain (leaf first) to chain to the result for client
// authentication at now. It returns the anchors the ray persists.
func VerifyEnrollment(bundle []*x509.Certificate, pins []string, rotations []*commonv1.SignedMessage, chain []*x509.Certificate, now time.Time) (*Anchors, error) {
	roots, err := PinRoots(bundle, pins)
	if err != nil {
		return nil, err
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("%w: the CA bundle holds no root", ErrInvalid)
	}
	anchors, _ := NewAnchors(roots).ApplyRootRotations(rotations, now)
	if len(chain) == 0 {
		return nil, fmt.Errorf("%w: no issued certificate", ErrInvalid)
	}
	pool, err := anchors.Pool()
	if err != nil {
		return nil, err
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, fmt.Errorf("%w: the issued certificate does not chain to the trust anchors: %w", ErrUnknownRoot, err)
	}
	return anchors, nil
}
