package fakes

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net/url"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// ComponentCA is a fake internal component CA root with a control plane
// signer, for tests of the signed ray trust messages of ADR-0094 (IF-3
// RayRevocation, RootRotation and TrustUpdate). It builds the messages the
// control plane sends, signed the way the contract says, so the ray (WS5)
// and the data plane relay (WS4) can test against them before WS11 signs
// real ones. Never use it outside tests.
type ComponentCA struct {
	// Root is the self-signed root certificate (pathlen 0, like the real
	// component CA).
	Root *x509.Certificate
	// Signer signs with a key whose certificate this root issued.
	Signer Signer

	t   testing.TB
	key *ecdsa.PrivateKey
}

// Signer is an Ed25519 signing key with its signer certificate chain (leaf
// first, without the root), as in common.v1 SignedMessage.
type Signer struct {
	Key   ed25519.PrivateKey
	Chain [][]byte
}

// NewComponentCA creates a root valid from an hour ago for 30 days and a
// signer certificate valid from an hour ago for 48 hours.
func NewComponentCA(t testing.TB, name string) *ComponentCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          fakeSerial(t),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	ca := &ComponentCA{Root: root, t: t, key: key}
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca.Signer = Signer{Key: signerKey, Chain: ca.IssueSigner(signerKey, now.Add(-time.Hour), now.Add(48*time.Hour))}
	return ca
}

// Fingerprint returns the root's fingerprint (IF-1 ca_fingerprints).
func (ca *ComponentCA) Fingerprint() string { return raytrust.Fingerprint(ca.Root.Raw) }

// SHA256 returns the SHA-256 of the root's DER (RootRotation
// previous_root_sha256 and trusted_root_sha256).
func (ca *ComponentCA) SHA256() []byte {
	sum := sha256.Sum256(ca.Root.Raw)
	return sum[:]
}

// IssueSigner issues a signer certificate (spiffe://zeroray/signer/grant,
// id-kp-documentSigning only) for key from this root with the given
// validity.
func (ca *ComponentCA) IssueSigner(key ed25519.PrivateKey, notBefore, notAfter time.Time) [][]byte {
	ca.t.Helper()
	return ca.issueSigning(key, notBefore, notAfter, mtls.SignerID)
}

// IssueEndorsement issues the endorsement signer certificate of ADR-0094
// (spiffe://zeroray/signer/root-endorsement, id-kp-documentSigning only) for
// key from this root: issued from the previous root for the current signing
// key, it verifies RootRotation messages only.
func (ca *ComponentCA) IssueEndorsement(key ed25519.PrivateKey, notBefore, notAfter time.Time) [][]byte {
	ca.t.Helper()
	return ca.issueSigning(key, notBefore, notAfter, mtls.RootEndorsementID)
}

// Endorse returns next's signing key with an endorsement certificate from
// this root, valid from an hour ago for 48 hours: the signer the control
// plane uses for RootRotation messages after the switch to next.
func (ca *ComponentCA) Endorse(next *ComponentCA) Signer {
	ca.t.Helper()
	now := time.Now()
	return Signer{Key: next.Signer.Key, Chain: ca.IssueEndorsement(next.Signer.Key, now.Add(-time.Hour), now.Add(48*time.Hour))}
}

func (ca *ComponentCA) issueSigning(key ed25519.PrivateKey, notBefore, notAfter time.Time, id mtls.ID) [][]byte {
	ca.t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:       fakeSerial(ca.t),
		Subject:            pkix.Name{CommonName: "signer"},
		NotBefore:          notBefore,
		NotAfter:           notAfter,
		KeyUsage:           x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{mtls.OIDExtKeyUsageSigning},
		URIs:               []*url.URL{id.URL()},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Root, key.Public(), ca.key)
	if err != nil {
		ca.t.Fatal(err)
	}
	return [][]byte{der}
}

// IssueRayCertificate issues a ray client certificate
// (spiffe://zeroray/ray/<rayID>, clientAuth) from this root, valid from an
// hour ago for 30 days, as the IF-4 enrollment response carries it.
func (ca *ComponentCA) IssueRayCertificate(rayID string) *x509.Certificate {
	ca.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		ca.t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: fakeSerial(ca.t),
		Subject:      pkix.Name{CommonName: rayID},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{mtls.ID{Role: mtls.RoleRay, Name: rayID}.URL()},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Root, &key.PublicKey, ca.key)
	if err != nil {
		ca.t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		ca.t.Fatal(err)
	}
	return c
}

// Sign returns m serialized and signed by s as a SignedMessage with the
// given payload type.
func (s Signer) Sign(t testing.TB, payloadType string, m proto.Message) *commonv1.SignedMessage {
	t.Helper()
	payload, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.SignedMessage{
		PayloadType:            payloadType,
		Payload:                payload,
		KeyId:                  raytrust.KeyID(s.Key.Public().(ed25519.PublicKey)),
		Signature:              ed25519.Sign(s.Key, raytrust.SigningInput(payloadType, payload)),
		SignerCertificateChain: s.Chain,
	}
}

// RayRevocation returns a RayRevocation for rayID signed by this CA's
// signer, issued at issuedAt.
func (ca *ComponentCA) RayRevocation(rayID string, issuedAt time.Time) *commonv1.SignedMessage {
	ca.t.Helper()
	return ca.Signer.Sign(ca.t, raytrust.RayRevocationType, &tunnelv1.RayRevocation{
		RayId: rayID, RevokedAt: timestamppb.New(issuedAt.Add(-time.Second)), IssuedAt: timestamppb.New(issuedAt),
	})
}

// RootRotation returns a RootRotation from ca (the previous root) to next in
// the given phase, issued at issuedAt and valid for 24 hours. It is signed
// as the contract says: by ca's signer for PUBLISHED, SWITCHED and
// WITHDRAWN, and by next's signer for RETIRED, whose trusted_root_sha256
// then holds next only. RootRotationWith sets the signer and the trusted
// set explicitly.
func (ca *ComponentCA) RootRotation(next *ComponentCA, phase tunnelv1.RootRotationPhase, issuedAt time.Time) *commonv1.SignedMessage {
	ca.t.Helper()
	signer := ca.Signer
	var trusted [][]byte
	if phase == tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED {
		trusted = [][]byte{next.SHA256()}
		signer = next.Signer
	}
	return ca.RootRotationWith(next, phase, issuedAt, signer, trusted)
}

// RootRotationWith is RootRotation with the signer and, for RETIRED, the
// trusted set (the SHA-256 of every live root at signing time, including
// published and switched roots of other rotations) given by the caller.
func (ca *ComponentCA) RootRotationWith(next *ComponentCA, phase tunnelv1.RootRotationPhase, issuedAt time.Time, signer Signer, trusted [][]byte) *commonv1.SignedMessage {
	ca.t.Helper()
	rr := &tunnelv1.RootRotation{
		RootCertificate:    next.Root.Raw,
		PreviousRootSha256: ca.SHA256(),
		Phase:              phase,
		SignFrom:           timestamppb.New(issuedAt.Add(time.Hour)),
		RetireAfter:        timestamppb.New(issuedAt.Add(31 * 24 * time.Hour)),
		IssuedAt:           timestamppb.New(issuedAt),
		ExpiresAt:          timestamppb.New(issuedAt.Add(24 * time.Hour)),
		TrustedRootSha256:  trusted,
	}
	return signer.Sign(ca.t, raytrust.RootRotationType, rr)
}

func fakeSerial(t testing.TB) *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		t.Fatal(err)
	}
	return n
}
