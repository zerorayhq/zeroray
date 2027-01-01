package agent

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
)

// State is the ray's state directory, a mounted volume (section 5.5).
// It holds the TLS key and certificate, the component CA trust anchors, the
// credential keys and the last accepted configuration. Files are written
// atomically with mode 0600.
//
//	identity.json     ray ID, group, tunnel endpoints, lifetimes, credential key index
//	tls.pem           current certificate chain, leaf first, and its ECDSA P-256 key (PKCS#8), one file
//	anchors.json      component CA trust anchors and the root rotations applied (raytrust.Anchors, ADR-0094)
//	ca.pem            the trust anchors as PEM, a copy for operators and for rays built before ADR-0094
//	credkey-<kid>.key credential private keys (PKCS#8 PEM), kept until their certificate expires
//	config.pb         last accepted RayConfig payload
//	root-switch.json  a root switch that left the certificate on another root, until the next renewal (FR-CRT-05)
//	renewal-pending.json a renewal issued from a root not held yet, with its keys, until a rotation adds the root
//
// anchors.json is authoritative. A state written by a ray built before
// ADR-0094 has only ca.pem; its certificates become the anchors on load.
type State struct {
	Dir string

	mu      sync.RWMutex
	id      *Identity
	cert    *tls.Certificate
	anchors *raytrust.Anchors
	ca      *x509.CertPool // anchors as a pool
	cred    map[string]*ecdh.PrivateKey

	// SwitchDelay draws the delay of the early renewal after a root
	// switch (FR-CRT-05); nil means none. Set it before Load.
	SwitchDelay func() time.Duration

	// switchRec is the pending root switch (root-switch.json), nil
	// without one; switchGen the last generation handed out. pending is
	// a renewal waiting for its root (renewal-pending.json). trustCh is
	// woken when the anchors change or a switch is recorded. notes are
	// what Load set aside.
	switchRec *RootSwitch
	switchGen uint64
	pending   *Issued
	trustCh   chan struct{}
	notes     []string

	// trustMu serializes changes of the anchors by root rotations: check,
	// persist, set.
	trustMu sync.Mutex
}

// Identity is the non-secret part of the state.
type Identity struct {
	RayID           string          `json:"ray_id"`
	RayGroupID      string          `json:"ray_group_id"`
	TunnelEndpoints []string        `json:"tunnel_endpoints"`
	NotAfter        time.Time       `json:"not_after"`
	RenewAfter      time.Time       `json:"renew_after"`
	CredentialKeys  []CredentialKey `json:"credential_keys"`
}

// CredentialKey indexes one credential private key by the expiry of the
// certificate it was enrolled with (IF-4: kept until that certificate has
// expired).
type CredentialKey struct {
	KeyID    string    `json:"key_id"`
	NotAfter time.Time `json:"not_after"`
}

const (
	identityFile = "identity.json"
	tlsFile      = "tls.pem"
	anchorsFile  = "anchors.json"
	caFile       = "ca.pem"
	configFile   = "config.pb"
)

// ErrNotEnrolled is returned by Load when the state holds no identity.
var ErrNotEnrolled = errors.New("agent: ray is not enrolled")

// OpenState opens the state directory, creating it with mode 0700.
func OpenState(dir string) (*State, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("agent: state directory: %w", err)
	}
	return &State{Dir: dir, cred: map[string]*ecdh.PrivateKey{}, trustCh: make(chan struct{}, 1)}, nil
}

// ConfigPath is where the accepted ray configuration is stored.
func (s *State) ConfigPath() string { return filepath.Join(s.Dir, configFile) }

// Load reads the identity, key, certificate, CA bundle and credential keys.
// It returns ErrNotEnrolled when the directory has no identity yet.
func (s *State) Load() error {
	raw, err := os.ReadFile(filepath.Join(s.Dir, identityFile))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotEnrolled
	}
	if err != nil {
		return fmt.Errorf("agent: read identity: %w", err)
	}
	id := &Identity{}
	if err := json.Unmarshal(raw, id); err != nil {
		return fmt.Errorf("agent: identity: %w", err)
	}
	pair, err := os.ReadFile(filepath.Join(s.Dir, tlsFile))
	if err != nil {
		return fmt.Errorf("agent: certificate: %w", err)
	}
	cert, err := tls.X509KeyPair(pair, pair)
	if err != nil {
		return fmt.Errorf("agent: certificate: %w", err)
	}
	anchors, err := s.loadAnchors()
	if err != nil {
		return err
	}
	pool, err := anchors.Pool()
	if err != nil {
		return fmt.Errorf("agent: trust anchors: %w", err)
	}
	var notes []string
	switchRec, note := s.loadRootSwitch(time.Now())
	if note != "" {
		notes = append(notes, note)
	}
	pending, note := s.loadPending()
	if note != "" {
		notes = append(notes, note)
	}
	cred := map[string]*ecdh.PrivateKey{}
	for _, k := range id.CredentialKeys {
		key, err := readCredentialKey(filepath.Join(s.Dir, credentialKeyFile(k.KeyID)))
		if err != nil {
			return err
		}
		cred[k.KeyID] = key
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.id, s.cert, s.anchors, s.ca, s.cred = id, &cert, anchors, pool, cred
	s.switchRec, s.pending, s.notes = switchRec, pending, notes
	if switchRec != nil {
		s.switchGen = max(s.switchGen, switchRec.Gen)
	}
	return nil
}

// loadAnchors reads anchors.json, or derives the anchors from ca.pem for a
// state written before ADR-0094 (every certificate of the enrollment bundle
// was an anchor then).
func (s *State) loadAnchors() (*raytrust.Anchors, error) {
	raw, err := os.ReadFile(filepath.Join(s.Dir, anchorsFile))
	if err == nil {
		a := &raytrust.Anchors{}
		if err := json.Unmarshal(raw, a); err != nil {
			return nil, fmt.Errorf("agent: trust anchors: %w", err)
		}
		if len(a.Roots) == 0 {
			return nil, errors.New("agent: trust anchors hold no root")
		}
		if _, err := a.Certificates(); err != nil {
			return nil, fmt.Errorf("agent: trust anchors: %w", err)
		}
		return a, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("agent: trust anchors: %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(s.Dir, caFile))
	if err != nil {
		return nil, fmt.Errorf("agent: CA bundle: %w", err)
	}
	certs, err := parsePEMCerts(caPEM)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("agent: CA bundle holds no certificate")
	}
	return raytrust.NewAnchors(certs), nil
}

// writeAnchors persists the anchors: anchors.json first, which is
// authoritative, then the PEM copy in ca.pem. Callers use the anchors only
// after this returned nil (ADR-0094: persisted before use).
func (s *State) writeAnchors(a *raytrust.Anchors) error {
	raw, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(s.Dir, anchorsFile), raw); err != nil {
		return err
	}
	var pemOut []byte
	for _, der := range a.Roots {
		pemOut = append(pemOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return writeFileAtomic(filepath.Join(s.Dir, caFile), pemOut)
}

// Anchors returns a copy of the trust anchors, nil before enrollment.
func (s *State) Anchors() *raytrust.Anchors {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.anchors == nil {
		return nil
	}
	return s.anchors.Clone()
}

// ApplyRootRotations applies signed root rotations from a TrustUpdate to
// the trust anchors (ADR-0094 decision 3): in ascending issued_at order,
// each verified against the anchors, entries that fail skipped and their
// errors returned. Changed anchors are persisted before they are used. It
// reports whether the anchors changed. A root switch that leaves the
// ray's certificate on another root is recorded (RootSwitch, FR-CRT-05).
func (s *State) ApplyRootRotations(ms []*commonv1.SignedMessage, now time.Time) (bool, []error) {
	s.trustMu.Lock()
	defer s.trustMu.Unlock()
	s.mu.RLock()
	cur := s.anchors
	s.mu.RUnlock()
	if cur == nil {
		return false, []error{ErrNotEnrolled}
	}
	next, errs := cur.ApplyRootRotations(ms, now)
	if next == cur {
		return false, errs
	}
	pool, err := next.Pool()
	if err != nil {
		return false, append(errs, err)
	}
	if err := s.writeAnchors(next); err != nil {
		return false, append(errs, err)
	}
	s.mu.Lock()
	s.anchors, s.ca = next, pool
	s.mu.Unlock()
	if err := s.noteRootSwitch(cur, next, now); err != nil {
		errs = append(errs, err)
	}
	s.wakeTrust()
	return true, errs
}

// Issued is a certificate issued at enrollment or renewal, with the keys
// generated for it.
type Issued struct {
	Key           *ecdsa.PrivateKey
	CredentialKey *ecdh.PrivateKey
	CertPEM       []byte
	CAPEM         []byte
	NotAfter      time.Time
	RenewAfter    time.Time
	// Pins are the CA fingerprints the ray was given for its enrollment
	// (ZERORAY_ENROLLMENT_CA_FINGERPRINTS); empty trusts the bundle on
	// first use. Enrollment only.
	Pins []string
	// RootRotations are the signed root rotations of the IF-4 enrollment
	// response (ADR-0094 decision 1.3). Enrollment only.
	RootRotations []*commonv1.SignedMessage
}

// Store writes a newly issued certificate with its keys and makes it
// current. Credential keys of certificates that have expired are removed;
// the previous credential key stays until its certificate expires, so
// credentials sealed to it before the renewal still open (ADR-0003). base is
// the identity to update; nil keeps the current one.
func (s *State) Store(base *Identity, iss *Issued, now time.Time) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(iss.Key)
	if err != nil {
		return err
	}
	cert, err := tls.X509KeyPair(iss.CertPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		return fmt.Errorf("%w: it does not match its key: %w", ErrUntrustedCertificate, err)
	}
	anchors, pool, err := s.trustAfterIssue(base != nil, iss, &cert, now)
	if base == nil && errors.Is(err, errNotChained) {
		// Issued from a root the ray does not hold yet, typically right
		// after a switch it has not applied: the previous certificate is
		// superseded now, so keep this one for its root (ADR-0095).
		if perr := s.keepPending(iss); perr != nil {
			// Kept in memory only: still adoptable by this process.
			return fmt.Errorf("%w: %w: %w: %w", ErrRenewalPending, ErrPendingNotPersisted, err, perr)
		}
		return fmt.Errorf("%w: %w", ErrRenewalPending, err)
	}
	if err != nil {
		return err
	}
	s.mu.RLock()
	id := s.id
	if base != nil {
		id = base
	}
	if id == nil {
		s.mu.RUnlock()
		return ErrNotEnrolled
	}
	next := *id
	cred := make(map[string]*ecdh.PrivateKey, len(s.cred)+1)
	for k, v := range s.cred {
		cred[k] = v
	}
	s.mu.RUnlock()

	credKID := CredentialKeyID(iss.CredentialKey.PublicKey())
	credDER, err := x509.MarshalPKCS8PrivateKey(iss.CredentialKey)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(s.Dir, credentialKeyFile(credKID)), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: credDER})); err != nil {
		return err
	}
	cred[credKID] = iss.CredentialKey
	keys := []CredentialKey{{KeyID: credKID, NotAfter: iss.NotAfter}}
	var drop []string
	for _, k := range next.CredentialKeys {
		if k.KeyID == credKID {
			continue
		}
		if now.After(k.NotAfter) {
			drop = append(drop, k.KeyID)
			continue
		}
		keys = append(keys, k)
	}
	sort.SliceStable(keys, func(i, j int) bool { return keys[i].NotAfter.After(keys[j].NotAfter) })
	next.CredentialKeys = keys
	next.NotAfter, next.RenewAfter = iss.NotAfter, iss.RenewAfter

	// The anchors first (they are used only after they are persisted);
	// certificate and key share one file so that they are replaced
	// together; the identity goes last. A renewal keeps the anchors, so
	// there is nothing to write for them.
	if base != nil {
		if err := s.writeAnchors(anchors); err != nil {
			return err
		}
	}
	pair := append(append([]byte{}, iss.CertPEM...), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	if err := writeFileAtomic(filepath.Join(s.Dir, tlsFile), pair); err != nil {
		return err
	}
	idJSON, err := json.MarshalIndent(&next, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(s.Dir, identityFile), idJSON); err != nil {
		return err
	}
	for _, kid := range drop {
		delete(cred, kid)
		_ = os.Remove(filepath.Join(s.Dir, credentialKeyFile(kid)))
	}
	// A stored certificate supersedes a pending one.
	_ = os.Remove(filepath.Join(s.Dir, pendingRenewalFile))
	if base != nil {
		// A new enrollment issues from the current root: a switch
		// recorded for an earlier identity is moot.
		_ = os.Remove(filepath.Join(s.Dir, rootSwitchFile))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.id, s.cert, s.cred, s.pending = &next, &cert, cred, nil
	if base != nil {
		s.anchors, s.ca, s.switchRec = anchors, pool, nil
	}
	return nil
}

// trustAfterIssue returns the trust anchors to keep after an issuance and
// checks that the issued certificate chains to them.
//
// At enrollment the anchors come from the response through
// raytrust.VerifyEnrollment (IF-4 "Trust anchors of a ray", ADR-0094
// decision 1): with CA fingerprints pinned only the pinned roots of the
// bundle, otherwise the whole bundle (trust on first use), then the signed
// root rotations of the response applied against them; the issued
// certificate must chain to the result. At renewal the response is relayed
// by the data plane and must not move the anchors (NFR-SEC-03): the new
// certificate has to chain to the anchors already held, which only signed
// root rotations on the tunnel change (ADR-0094 decision 3). It returns the
// anchors unchanged then.
func (s *State) trustAfterIssue(enroll bool, iss *Issued, cert *tls.Certificate, now time.Time) (*raytrust.Anchors, *x509.CertPool, error) {
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return nil, nil, err
		}
	}
	chain := []*x509.Certificate{leaf}
	inter := x509.NewCertPool()
	for _, der := range cert.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, err
		}
		inter.AddCert(c)
		chain = append(chain, c)
	}
	at := issueVerifyTime(leaf, now)
	if enroll {
		bundle, err := parsePEMCerts(iss.CAPEM)
		if err != nil {
			return nil, nil, err
		}
		if len(bundle) == 0 {
			return nil, nil, fmt.Errorf("%w: the CA bundle holds no certificate", ErrUntrustedCertificate)
		}
		anchors, err := raytrust.VerifyEnrollment(bundle, iss.Pins, iss.RootRotations, chain, at)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: enrollment response refused: %w", ErrUntrustedCertificate, err)
		}
		pool, err := anchors.Pool()
		if err != nil {
			return nil, nil, err
		}
		return anchors, pool, nil
	}
	s.mu.RLock()
	anchors, pool := s.anchors, s.ca
	s.mu.RUnlock()
	if anchors == nil || pool == nil {
		return nil, nil, errors.New("agent: no trust anchors held to verify the renewed certificate")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		// Only a certificate from a root the ray does not hold yet can
		// become trusted later; every other failure is refused.
		var unknown x509.UnknownAuthorityError
		if errors.As(err, &unknown) {
			return nil, nil, fmt.Errorf("%w: %w: %w", errNotChained, ErrUntrustedCertificate, err)
		}
		return nil, nil, fmt.Errorf("%w: %w", ErrUntrustedCertificate, err)
	}
	// Nothing from a relayed response becomes an anchor; intermediates
	// arrive with each certificate chain.
	return anchors, pool, nil
}

// issueSkew is how far a certificate's NotBefore may lie ahead of the
// ray clock.
const issueSkew = 5 * time.Minute

// issueVerifyTime is the time at which a newly issued certificate is
// verified: now, or its NotBefore when that is at most issueSkew ahead, so
// that a ray clock lagging a CA that does not backdate NotBefore is
// tolerated.
func issueVerifyTime(leaf *x509.Certificate, now time.Time) time.Time {
	if leaf.NotBefore.After(now) && leaf.NotBefore.Sub(now) <= issueSkew {
		return leaf.NotBefore
	}
	return now
}

// ErrUntrustedCertificate is returned by Enroll and Renew when the issued
// certificate does not chain to the trusted CA. Retrying cannot help and
// would only mint more certificates.
var ErrUntrustedCertificate = errors.New("agent: issued certificate is not trusted")

func parsePEMCerts(raw []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, raw = pem.Decode(raw)
		if b == nil {
			return out, nil
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("agent: CA bundle: %w", err)
		}
		out = append(out, c)
	}
}

// Identity returns a copy of the identity, nil before enrollment.
func (s *State) Identity() *Identity {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.id == nil {
		return nil
	}
	c := *s.id
	return &c
}

// Certificate returns the current client certificate. Renewal swaps it, and
// only new TLS connections use the new one, so established tunnels and
// their streams continue (FR-CON-02).
func (s *State) Certificate() *tls.Certificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cert
}

// CAPool returns the trust anchors as a pool: the roots signer chains of
// signed messages are verified against.
func (s *State) CAPool() *x509.CertPool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ca
}

// CredentialKey returns a held credential private key by key ID.
func (s *State) CredentialKey(kid string) (*ecdh.PrivateKey, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	k, ok := s.cred[kid]
	return k, ok
}

// CredentialKeyID is base64url without padding of the first 16 bytes of
// SHA-256 over the 65-byte uncompressed P-256 public key (IF-4).
func CredentialKeyID(pub *ecdh.PublicKey) string {
	sum := sha256.Sum256(pub.Bytes())
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func credentialKeyFile(kid string) string { return "credkey-" + kid + ".key" }

func readCredentialKey(path string) (*ecdh.PrivateKey, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- path inside the ray's own state directory.
	if err != nil {
		return nil, fmt.Errorf("agent: credential key: %w", err)
	}
	return parseCredKey(raw)
}

// parseECKey parses a PKCS#8 PEM ECDSA key.
func parseECKey(raw []byte) (*ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, errors.New("agent: key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("agent: key: %w", err)
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("agent: key is not ECDSA")
	}
	return key, nil
}

func parseCredKey(raw []byte) (*ecdh.PrivateKey, error) {
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, errors.New("agent: credential key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("agent: credential key: %w", err)
	}
	switch key := k.(type) {
	case *ecdh.PrivateKey:
		return key, nil
	case *ecdsa.PrivateKey:
		return key.ECDH()
	default:
		return nil, errors.New("agent: credential key is not P-256")
	}
}
