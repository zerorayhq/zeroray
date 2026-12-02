package edge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// Identity is the replica's own mutual TLS identity
// (spiffe://zeroray/dataplane/<replica>) from the internal CA, with the CA
// bundle that verifies the control plane and rays (section 5.14). It
// lives in three PEM files: the data plane join writes them (ADR-0003
// decision 3) and certificate renewal replaces them.
type Identity struct {
	Replica                   string
	certFile, keyFile, caFile string
	cur                       atomic.Pointer[identityState]
}

type identityState struct {
	cert *tls.Certificate
	pool *x509.CertPool
}

// NewIdentity returns the identity stored in the files, loading them if they
// exist. Joined reports whether they did.
func NewIdentity(replica, certFile, keyFile, caFile string) (*Identity, error) {
	if err := (mtls.ID{Role: mtls.RoleDataPlane, Name: replica}).Validate(); err != nil {
		return nil, fmt.Errorf("edge: replica name: %w", err)
	}
	if certFile == "" || keyFile == "" || caFile == "" {
		return nil, errors.New("edge: identity cert_file, key_file and client_ca_file are required")
	}
	id := &Identity{Replica: replica, certFile: certFile, keyFile: keyFile, caFile: caFile}
	if _, err := os.Stat(certFile); errors.Is(err, os.ErrNotExist) {
		return id, nil
	}
	if err := id.load(); err != nil {
		return nil, err
	}
	return id, nil
}

// ID is the replica's SPIFFE identity.
func (id *Identity) ID() mtls.ID { return mtls.ID{Role: mtls.RoleDataPlane, Name: id.Replica} }

// Joined reports whether the replica holds a certificate.
func (id *Identity) Joined() bool { return id.cur.Load() != nil }

// Certificate returns the current certificate, or nil before the join.
func (id *Identity) Certificate() *tls.Certificate {
	if s := id.cur.Load(); s != nil {
		return s.cert
	}
	return nil
}

// CAPool returns the internal CA pool, or nil before the join.
func (id *Identity) CAPool() *x509.CertPool {
	if s := id.cur.Load(); s != nil {
		return s.pool
	}
	return nil
}

func (id *Identity) load() error {
	cert, err := tls.LoadX509KeyPair(id.certFile, id.keyFile)
	if err != nil {
		return fmt.Errorf("edge: load identity: %w", err)
	}
	if err := id.checkLeaf(cert.Leaf); err != nil {
		return err
	}
	pool, err := mtls.LoadCertPool(id.caFile)
	if err != nil {
		return err
	}
	id.cur.Store(&identityState{cert: &cert, pool: pool})
	return nil
}

func (id *Identity) checkLeaf(leaf *x509.Certificate) error {
	got, err := mtls.IDFromCert(leaf)
	if err != nil {
		return fmt.Errorf("edge: identity certificate: %w", err)
	}
	if got != id.ID() {
		return fmt.Errorf("edge: identity certificate is for %s, want %s", got, id.ID())
	}
	return nil
}

// Store verifies and writes a new certificate chain (PEM, leaf first), its
// private key and the CA bundle, then switches to them. The chain must
// verify against the bundle, carry this replica's identity and match key.
func (id *Identity) Store(certPEM string, key *ecdsa.PrivateKey, caPEM string) error {
	chain, err := parseCertsPEM([]byte(certPEM))
	if err != nil || len(chain) == 0 {
		return fmt.Errorf("edge: issued certificate: %w", errors.Join(err, errors.New("no certificate")))
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return errors.New("edge: CA bundle contains no certificates")
	}
	leaf := chain[0]
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return errors.New("edge: issued certificate does not match the key")
	}
	if err := id.checkLeaf(leaf); err != nil {
		return err
	}
	if _, err := mtls.VerifyPeer(chain, pool, x509.ExtKeyUsageServerAuth); err != nil {
		return fmt.Errorf("edge: issued certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(id.keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
		return err
	}
	if err := writeFileAtomic(id.certFile, []byte(certPEM)); err != nil {
		return err
	}
	if err := writeFileAtomic(id.caFile, []byte(caPEM)); err != nil {
		return err
	}
	return id.load()
}

// NewKeyAndCSR returns a fresh ECDSA P-256 key and a PEM CSR carrying the
// replica's identity (section 8.2).
func (id *Identity) NewKeyAndCSR() (*ecdsa.PrivateKey, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: id.Replica},
		URIs:    []*url.URL{id.ID().URL()},
	}, key)
	if err != nil {
		return nil, "", err
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// RenewAt returns two thirds of the current certificate's lifetime
// (section 8.2), or the zero time before the join.
func (id *Identity) RenewAt() time.Time {
	c := id.Certificate()
	if c == nil || c.Leaf == nil {
		return time.Time{}
	}
	life := c.Leaf.NotAfter.Sub(c.Leaf.NotBefore)
	return c.Leaf.NotBefore.Add(life * 2 / 3)
}

func parseCertsPEM(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			return out, nil
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
