// Package agenttest provides test fixtures for the ray and the tunnel
// server: a throwaway internal CA with a signer certificate, signed
// ray configurations, access grants, and a fake IF-4 enrollment
// endpoint. Never use it outside tests.
package agenttest

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
	"github.com/zerorayhq/zeroray/internal/ray/agent"
)

// PKI is a test internal CA with a grant/config signer.
type PKI struct {
	CA          *mtlstest.CA
	SignerKey   ed25519.PrivateKey
	SignerChain [][]byte
	GrantKey    *commonv1.GrantKey
	// NotBeforeAhead, when set, puts the NotBefore of the ray
	// certificates this PKI issues that far ahead of the local clock, as
	// a CA whose clock runs ahead of the ray's. Set it before use.
	NotBeforeAhead time.Duration
}

// NewPKI creates a CA and a signer certificate (spiffe://zeroray/signer/grant,
// document signing usage only) whose key also signs grants (ADR-0003).
func NewPKI(t testing.TB) *PKI {
	t.Helper()
	ca := mtlstest.NewCA(t, "zeroray test component CA")
	signer := ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.SignerID.URL()}, ExtraEKUs: []asn1.ObjectIdentifier{mtls.OIDExtKeyUsageSigning}, Ed25519: true})
	priv := signer.PrivateKey.(ed25519.PrivateKey)
	pub := priv.Public().(ed25519.PublicKey)
	now := time.Now()
	return &PKI{
		CA: ca, SignerKey: priv, SignerChain: signer.Certificate,
		GrantKey: &commonv1.GrantKey{
			KeyId: agent.GrantKeyID(pub), PublicKey: pub,
			NotBefore: timestamppb.New(now.Add(-time.Hour)), NotAfter: timestamppb.New(now.Add(47 * time.Hour)),
		},
	}
}

// CAPEM returns the CA certificate as PEM.
func (p *PKI) CAPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.CA.Cert.Raw})
}

// Config returns a ray configuration for the group with the given
// applications (all HTTP) and this PKI's grant key.
func (p *PKI) Config(revision uint64, groupID string, apps ...*tunnelv1.RayApplication) *tunnelv1.RayConfig {
	return &tunnelv1.RayConfig{
		Revision: revision, RayGroupId: groupID, IssuedAt: timestamppb.Now(),
		Applications: apps, GrantKeys: []*commonv1.GrantKey{p.GrantKey},
		DrainTimeout: durationpb.New(5 * time.Second),
	}
}

// Sign signs a ray configuration.
func (p *PKI) Sign(t testing.TB, cfg *tunnelv1.RayConfig) *commonv1.SignedMessage {
	t.Helper()
	raw, err := proto.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return agent.SignMessage(p.SignerKey, p.SignerChain, agent.RayConfigType, raw)
}

// RayRevocation returns the control-plane-signed RayRevocation of a ray
// (IF-3 Revoke.ray_revocation and Close.ray_revocation, ADR-0094), signed by
// this PKI's signer and issued at issuedAt.
func (p *PKI) RayRevocation(t testing.TB, rayID string, issuedAt time.Time) *commonv1.SignedMessage {
	t.Helper()
	raw, err := proto.Marshal(&tunnelv1.RayRevocation{
		RayId: rayID, RevokedAt: timestamppb.New(issuedAt.Add(-time.Second)), IssuedAt: timestamppb.New(issuedAt),
	})
	if err != nil {
		t.Fatal(err)
	}
	return agent.SignMessage(p.SignerKey, p.SignerChain, raytrust.RayRevocationType, raw)
}

// RootRotation returns a RootRotation from this PKI's root (the previous
// root) to next's root in the given phase, issued at issuedAt, valid for 24
// hours, signed by signer (PUBLISHED, SWITCHED and WITHDRAWN verify against
// the previous root, RETIRED against the new one, ADR-0094 decision 3.2).
// trusted is RETIRED's trusted_root_sha256.
func (p *PKI) RootRotation(t testing.TB, next *PKI, phase tunnelv1.RootRotationPhase, issuedAt time.Time, signer *PKI, trusted ...[]byte) *commonv1.SignedMessage {
	t.Helper()
	return p.rootRotation(t, next, phase, issuedAt, signer, false, trusted)
}

// EmergencySwitch returns the SWITCHED message of an emergency rotation
// (emergency set, ADR-0047 decision 7) from this PKI's root to next's,
// signed by signer.
func (p *PKI) EmergencySwitch(t testing.TB, next *PKI, issuedAt time.Time, signer *PKI) *commonv1.SignedMessage {
	t.Helper()
	return p.rootRotation(t, next, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED, issuedAt, signer, true, nil)
}

func (p *PKI) rootRotation(t testing.TB, next *PKI, phase tunnelv1.RootRotationPhase, issuedAt time.Time, signer *PKI, emergency bool, trusted [][]byte) *commonv1.SignedMessage {
	t.Helper()
	prev := sha256.Sum256(p.CA.Cert.Raw)
	raw, err := proto.Marshal(&tunnelv1.RootRotation{
		RootCertificate: next.CA.Cert.Raw, PreviousRootSha256: prev[:], Phase: phase,
		SignFrom: timestamppb.New(issuedAt), RetireAfter: timestamppb.New(issuedAt.Add(31 * 24 * time.Hour)),
		IssuedAt: timestamppb.New(issuedAt), ExpiresAt: timestamppb.New(issuedAt.Add(24 * time.Hour)),
		Emergency: emergency, TrustedRootSha256: trusted,
	})
	if err != nil {
		t.Fatal(err)
	}
	return agent.SignMessage(signer.SignerKey, signer.SignerChain, raytrust.RootRotationType, raw)
}

// Fingerprint returns the fingerprint of this PKI's root (IF-1
// ca_fingerprints).
func (p *PKI) Fingerprint() string { return raytrust.Fingerprint(p.CA.Cert.Raw) }

// GrantSpec describes a grant to sign. Zero fields get defaults.
type GrantSpec struct {
	JTI, SID, Sub, App, CG string
	IAT                    time.Time
	Lifetime               time.Duration
	// Key signs instead of the PKI's signer key, for forged grants; the
	// footer still names KID (or the PKI key when empty).
	Key ed25519.PrivateKey
	KID string
	// DGR, when positive, is written as the degraded grace claim in seconds
	// (IF-5 section 2.3, ADR-0042).
	DGR int
	// RawDGR, when set, is the dgr claim's raw JSON literal (for invalid
	// values) and takes precedence over DGR.
	RawDGR string
	// Ctx is the context binding claim (IF-5 section 2.1); empty writes
	// 32 zero bytes, which matches no client.
	Ctx string
}

// Grant signs an IF-5 access grant.
func (p *PKI) Grant(t testing.TB, g GrantSpec) string {
	t.Helper()
	newID := func() string { u, _ := uuid.NewV7(); return u.String() }
	if g.JTI == "" {
		g.JTI = newID()
	}
	if g.SID == "" {
		g.SID = newID()
	}
	if g.Sub == "" {
		g.Sub = newID()
	}
	if g.IAT.IsZero() {
		g.IAT = time.Now().Truncate(time.Second)
	}
	if g.Lifetime == 0 {
		g.Lifetime = 300 * time.Second
	}
	key := g.Key
	if key == nil {
		key = p.SignerKey
	}
	kid := g.KID
	if kid == "" {
		kid = p.GrantKey.GetKeyId()
	}
	ctx := g.Ctx
	if ctx == "" {
		ctx = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	}
	claims := map[string]any{
		"jti": g.JTI, "sid": g.SID, "sub": g.Sub, "app": g.App, "cg": g.CG,
		"iat": g.IAT.UTC().Format(time.RFC3339), "exp": g.IAT.Add(g.Lifetime).UTC().Format(time.RFC3339),
		"ctx":   ctx,
		"flags": map[string]bool{"clipboard": false, "file_transfer": false},
	}
	switch {
	case g.RawDGR != "":
		claims["dgr"] = json.RawMessage(g.RawDGR)
	case g.DGR > 0:
		claims["dgr"] = g.DGR
	}
	payload, _ := json.Marshal(claims)
	footer := []byte(`{"kid":"` + kid + `"}`)
	sig := ed25519.Sign(key, pae([]byte("v4.public."), payload, footer, []byte("zeroray/access-grant/v1")))
	return "v4.public." + base64.RawURLEncoding.EncodeToString(append(payload, sig...)) + "." + base64.RawURLEncoding.EncodeToString(footer)
}

func pae(pieces ...[]byte) []byte {
	le := func(n uint64) []byte {
		return binary.LittleEndian.AppendUint64(nil, n)
	}
	out := le(uint64(len(pieces)))
	for _, p := range pieces {
		out = append(out, le(uint64(len(p)))...)
		out = append(out, p...)
	}
	return out
}

// IssueRay issues a ray client certificate for pub.
func (p *PKI) IssueRay(t testing.TB, pub crypto.PublicKey, rayID string, lifetime time.Duration) *x509.Certificate {
	t.Helper()
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	notBefore := time.Now().Add(-time.Minute)
	if p.NotBeforeAhead != 0 {
		notBefore = time.Now().Add(p.NotBeforeAhead)
	}
	tmpl := &x509.Certificate{
		SerialNumber: n,
		Subject:      pkix.Name{CommonName: "ray"},
		NotBefore:    notBefore,
		NotAfter:     time.Now().Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{(mtls.ID{Role: mtls.RoleRay, Name: rayID}).URL()},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.CA.Cert, pub, p.CA.Key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// Enroll is a fake IF-4 endpoint (the data plane relay plus the issuing
// control plane in one): single-use tokens, proof checks, issuance.
type Enroll struct {
	t         testing.TB
	pki       *PKI
	GroupID   string
	Endpoints []string
	Lifetime  time.Duration

	mu         sync.Mutex
	tokens     map[string]bool // token -> unused
	newest     map[string]*big.Int
	CredKeys   map[string][]byte // ray ID -> current credential public key
	Enrolls    int
	Renewals   int
	RevokedIDs map[string]bool
	rogue      *PKI          // issues renewals instead of pki, see SetRogueIssuer
	renewAfter time.Duration // see SetEnrollRenewAfter
	switched   *PKI          // issues renewals instead of pki, see SetSwitchedIssuer
	// enrollment response overrides, see SetEnrollResponse
	enrollIssuer    *PKI
	enrollBundle    []byte
	enrollRotations []*commonv1.SignedMessage
}

// SetEnrollResponse changes what enrollments return: certificates issued by
// issuer (nil keeps the fake's PKI), ca_bundle_pem set to bundlePEM (nil
// keeps the issuer's CA) and root_rotations with the given signed messages,
// encoded as IF-4 says (ADR-0094). It models a control plane after a root
// switch and a relaying data plane that is honest or not.
func (e *Enroll) SetEnrollResponse(issuer *PKI, bundlePEM []byte, rotations []*commonv1.SignedMessage) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.enrollIssuer, e.enrollBundle, e.enrollRotations = issuer, bundlePEM, rotations
}

// AddToken adds another valid one-time token.
func (e *Enroll) AddToken(token string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.tokens[token] = true
}

// SetSwitchedIssuer makes the fake issue renewals from p as a control
// plane after a root switch does: the issued certificate becomes the ray's
// newest and supersedes the previous one, so a renewal with that one is
// refused afterwards, also when the ray refused the new certificate.
// Renewals still authenticate against the fake's PKI pool, so add p's root
// to it.
func (e *Enroll) SetSwitchedIssuer(p *PKI) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.switched = p
}

// SetEnrollRenewAfter makes every later enrollment response set
// renew_after d from now (d may be negative); renewal responses keep two
// thirds of the lifetime. Zero restores that for enrollments too.
func (e *Enroll) SetEnrollRenewAfter(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.renewAfter = d
}

func (e *Enroll) renewAfterOf(cert *x509.Certificate, enrollment bool) time.Time {
	if enrollment && e.renewAfter != 0 {
		return time.Now().Add(e.renewAfter)
	}
	return cert.NotBefore.Add(cert.NotAfter.Sub(cert.NotBefore) * 2 / 3)
}

// SetRogueIssuer makes the fake answer renewals with certificates and a CA
// bundle from another PKI, as a compromised data plane relaying IF-4 could.
func (e *Enroll) SetRogueIssuer(p *PKI) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rogue = p
}

// NewEnroll returns the fake with one valid token.
func NewEnroll(t testing.TB, pki *PKI, groupID, token string, endpoints []string) *Enroll {
	return &Enroll{
		t: t, pki: pki, GroupID: groupID, Endpoints: endpoints, Lifetime: 30 * 24 * time.Hour,
		tokens: map[string]bool{token: true}, newest: map[string]*big.Int{},
		CredKeys: map[string][]byte{}, RevokedIDs: map[string]bool{},
	}
}

func problem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "urn:zeroray:problem:" + code, "title": code, "status": status, "code": code})
}

// ServeHTTP implements POST /enroll/v1/enroll and /enroll/v1/renew.
func (e *Enroll) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token               string `json:"token"`
		CSRPEM              string `json:"csr_pem"`
		CredentialPublicKey string `json:"credential_public_key"`
		CredentialKeyProof  string `json:"credential_key_proof"`
	}
	if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&body) != nil {
		problem(w, 400, "bad_request")
		return
	}
	blk, _ := pem.Decode([]byte(body.CSRPEM))
	if blk == nil {
		problem(w, 400, "bad_csr")
		return
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		problem(w, 400, "bad_csr")
		return
	}
	credPub, err1 := base64.RawURLEncoding.DecodeString(body.CredentialPublicKey)
	proof, err2 := base64.RawURLEncoding.DecodeString(body.CredentialKeyProof)
	if err1 != nil || err2 != nil {
		problem(w, 400, "bad_request")
		return
	}
	if _, err := ecdh.P256().NewPublicKey(credPub); err != nil {
		problem(w, 400, "bad_credential_key")
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var rayID string
	status := http.StatusOK
	switch r.URL.Path {
	case "/enroll/v1/enroll":
		if !e.tokens[body.Token] {
			problem(w, 401, "invalid_token")
			return
		}
		if !agent.VerifyCredentialKeyProof(csr.PublicKey.(*ecdsa.PublicKey), false, credPub, blk.Bytes, nil, proof) {
			problem(w, 400, "bad_proof")
			return
		}
		e.tokens[body.Token] = false
		id, _ := uuid.NewV7()
		rayID = id.String()
		e.Enrolls++
		status = http.StatusCreated
	case "/enroll/v1/renew":
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			problem(w, 401, "certificate_required")
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		pid, err := mtls.VerifyPeer(r.TLS.PeerCertificates, e.pki.CA.Pool, x509.ExtKeyUsageClientAuth)
		if err != nil || pid.Role != mtls.RoleRay {
			problem(w, 401, "certificate_required")
			return
		}
		rayID = pid.Name
		if e.RevokedIDs[rayID] || e.newest[rayID] == nil || e.newest[rayID].Cmp(leaf.SerialNumber) != 0 {
			problem(w, 403, "revoked")
			return
		}
		if !agent.VerifyCredentialKeyProof(leaf.PublicKey.(*ecdsa.PublicKey), true, credPub, blk.Bytes, leaf.SerialNumber.Bytes(), proof) {
			problem(w, 401, "bad_proof")
			return
		}
		e.Renewals++
	default:
		problem(w, 404, "not_found")
		return
	}
	issuer := e.pki
	if e.rogue != nil && status != http.StatusCreated {
		issuer = e.rogue
	}
	if e.enrollIssuer != nil && status == http.StatusCreated {
		issuer = e.enrollIssuer
	}
	if e.switched != nil && status != http.StatusCreated {
		issuer = e.switched
	}
	cert := issuer.IssueRay(e.t, csr.PublicKey, rayID, e.Lifetime)
	if issuer == e.pki || issuer == e.switched {
		e.newest[rayID] = cert.SerialNumber
		e.CredKeys[rayID] = credPub
	}
	bundle := issuer.CAPEM()
	if e.enrollBundle != nil && status == http.StatusCreated {
		bundle = e.enrollBundle
	}
	resp := map[string]any{
		"certificate_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
		"ca_bundle_pem":   string(bundle),
		"not_after":       cert.NotAfter.UTC().Format(time.RFC3339),
		"renew_after":     e.renewAfterOf(cert, status == http.StatusCreated).UTC().Format(time.RFC3339),
	}
	if status == http.StatusCreated {
		resp["ray_id"] = rayID
		resp["ray_group_id"] = e.GroupID
		resp["tunnel_endpoints"] = e.Endpoints
		if len(e.enrollRotations) > 0 {
			var rr []string
			for _, m := range e.enrollRotations {
				raw, err := proto.Marshal(m)
				if err != nil {
					e.t.Error(err)
					continue
				}
				rr = append(rr, base64.RawURLEncoding.EncodeToString(raw))
			}
			resp["root_rotations"] = rr
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

// RenewCount returns the number of renewals answered.
func (e *Enroll) RenewCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.Renewals
}

// EnrollCount returns the number of successful enrollments.
func (e *Enroll) EnrollCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.Enrolls
}

// RayIDs returns the enrolled ray IDs.
func (e *Enroll) RayIDs() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, 0, len(e.CredKeys))
	for id := range e.CredKeys {
		out = append(out, id)
	}
	return out
}

// CredentialKey returns the current credential public key of a ray.
func (e *Enroll) CredentialKey(id string) []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.CredKeys[id]
}

// KeyID returns the IF-4 key ID of a credential public key.
func KeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}
