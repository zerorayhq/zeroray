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
)

// State is the ray's state directory, a mounted volume (section 5.5).
// It holds the TLS key and certificate, the internal CA bundle, the
// credential keys and the last accepted configuration. Files are written
// atomically with mode 0600.
//
//	identity.json     ray ID, group, tunnel endpoints, lifetimes, credential key index
//	tls.pem           current certificate chain, leaf first, and its ECDSA P-256 key (PKCS#8), one file
//	ca.pem            internal component CA bundle from enrollment (PEM)
//	credkey-<kid>.key credential private keys (PKCS#8 PEM), kept until their certificate expires
//	config.pb         last accepted RayConfig payload
type State struct {
	Dir string

	mu    sync.RWMutex
	id    *Identity
	cert  *tls.Certificate
	ca    *x509.CertPool
	caPEM []byte
	cred  map[string]*ecdh.PrivateKey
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
	return &State{Dir: dir, cred: map[string]*ecdh.PrivateKey{}}, nil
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
	caPEM, err := os.ReadFile(filepath.Join(s.Dir, caFile))
	if err != nil {
		return fmt.Errorf("agent: CA bundle: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("agent: CA bundle holds no certificate")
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
	s.id, s.cert, s.ca, s.caPEM, s.cred = id, &cert, pool, caPEM, cred
	return nil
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
	caPEM, pool, err := s.trustAfterIssue(base != nil, iss.CAPEM, &cert, now)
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

	// Certificate and key share one file so that they are replaced together;
	// the identity goes last.
	if err := writeFileAtomic(filepath.Join(s.Dir, caFile), caPEM); err != nil {
		return err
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
	s.mu.Lock()
	defer s.mu.Unlock()
	s.id, s.cert, s.ca, s.caPEM, s.cred = &next, &cert, pool, caPEM, cred
	return nil
}

// trustAfterIssue returns the CA bundle to keep after an issuance and checks
// that the issued certificate chains to it.
//
// At enrollment the bundle in the response becomes the trust anchor
// (ADR-0003 decision 5). At renewal the response is relayed by the data
// plane and must not move the anchor (NFR-SEC-03): the new certificate has
// to chain to the anchors already held, and of the returned bundle only
// certificates that themselves chain to those anchors are added. Replacing
// the root itself needs re-enrollment (ADR-0015 decision 7).
func (s *State) trustAfterIssue(enroll bool, bundlePEM []byte, cert *tls.Certificate, now time.Time) ([]byte, *x509.CertPool, error) {
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return nil, nil, err
		}
	}
	inter := x509.NewCertPool()
	for _, der := range cert.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, err
		}
		inter.AddCert(c)
	}
	bundle, err := parsePEMCerts(bundlePEM)
	if err != nil {
		return nil, nil, err
	}
	if len(bundle) == 0 {
		return nil, nil, fmt.Errorf("%w: the CA bundle holds no certificate", ErrUntrustedCertificate)
	}
	// Allow the ray clock to lag a CA that does not backdate
	// NotBefore (bounded by issueSkew).
	at := now
	if leaf.NotBefore.After(now) && leaf.NotBefore.Sub(now) <= issueSkew {
		at = leaf.NotBefore
	}
	verify := func(c *x509.Certificate, roots *x509.CertPool) error {
		_, err := c.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		if err != nil {
			return fmt.Errorf("%w: %w", ErrUntrustedCertificate, err)
		}
		return nil
	}
	if enroll {
		pool := x509.NewCertPool()
		for _, c := range bundle {
			pool.AddCert(c)
		}
		if err := verify(leaf, pool); err != nil {
			return nil, nil, fmt.Errorf("agent: issued certificate does not chain to the returned CA bundle: %w", err)
		}
		return bundlePEM, pool, nil
	}
	s.mu.RLock()
	curPEM := s.caPEM
	s.mu.RUnlock()
	cur, err := parsePEMCerts(curPEM)
	if err != nil || len(cur) == 0 {
		return nil, nil, errors.New("agent: no CA bundle held to verify the renewed certificate")
	}
	anchors := x509.NewCertPool()
	for _, c := range cur {
		anchors.AddCert(c)
	}
	if err := verify(leaf, anchors); err != nil {
		return nil, nil, fmt.Errorf("agent: renewed certificate does not chain to the enrollment CA: %w", err)
	}
	// The held bundle stays as it is: intermediates arrive with each
	// certificate chain, and nothing from a relayed response becomes a root.
	return curPEM, anchors, nil
}

// issueSkew is how far a certificate's NotBefore may lie ahead of the
// ray clock.
const issueSkew = 5 * time.Minute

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

// CAPool returns the internal component CA bundle.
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
