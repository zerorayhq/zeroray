package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
)

// KeyAlgorithm is the algorithm of a key in the KeyStore.
type KeyAlgorithm int

// Key algorithms (section 8.2): ECDSA P-256 for the component CA, Ed25519
// for the signer key (access grants, SignedMessage, audit checkpoints).
const (
	AlgECDSAP256 KeyAlgorithm = iota + 1
	AlgEd25519
)

func (a KeyAlgorithm) String() string {
	switch a {
	case AlgECDSAP256:
		return "ECDSA-P256"
	case AlgEd25519:
		return "Ed25519"
	default:
		return fmt.Sprintf("KeyAlgorithm(%d)", int(a))
	}
}

// ErrKeyNotFound is returned when no key carries the requested label.
var ErrKeyNotFound = errors.New("pki: key not found in key store")

// KeyStore holds the private keys of the CA and the signer. Keys are named
// by label; a label is unique in the store. The returned crypto.Signer never
// exposes the private key: for the PKCS#11 store the key stays in the token
// (FR-CRT-04).
type KeyStore interface {
	// Generate creates a new key labeled label. It fails when the label is
	// already in use.
	Generate(ctx context.Context, label string, alg KeyAlgorithm) (crypto.Signer, error)
	// Signer returns the key labeled label, or ErrKeyNotFound.
	Signer(ctx context.Context, label string) (crypto.Signer, error)
	// Destroy deletes the key labeled label. Deleting a missing key is not
	// an error.
	Destroy(ctx context.Context, label string) error
	// Hardware reports whether keys live in a PKCS#11 token. The control
	// plane refuses a store for which it is false (FR-CRT-04).
	Hardware() bool
}

// MemoryKeyStore keeps keys in process memory. It exists only for tests:
// it lets the default test run (without SoftHSM2) exercise every code path
// above the key store. The control plane never accepts it.
type MemoryKeyStore struct {
	mu   sync.Mutex
	keys map[string]crypto.Signer
}

// NewMemoryKeyStore returns an empty in-memory key store for tests.
func NewMemoryKeyStore() *MemoryKeyStore {
	return &MemoryKeyStore{keys: map[string]crypto.Signer{}}
}

// Generate implements KeyStore.
func (m *MemoryKeyStore) Generate(_ context.Context, label string, alg KeyAlgorithm) (crypto.Signer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.keys[label]; ok {
		return nil, fmt.Errorf("pki: key label %q already in use", label)
	}
	var (
		k   crypto.Signer
		err error
	)
	switch alg {
	case AlgECDSAP256:
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case AlgEd25519:
		_, k, err = ed25519.GenerateKey(rand.Reader)
	default:
		err = fmt.Errorf("pki: unsupported key algorithm %v", alg)
	}
	if err != nil {
		return nil, err
	}
	m.keys[label] = k
	return opaqueSigner{k}, nil
}

// Signer implements KeyStore.
func (m *MemoryKeyStore) Signer(_ context.Context, label string) (crypto.Signer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[label]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrKeyNotFound, label)
	}
	return opaqueSigner{k}, nil
}

// Destroy implements KeyStore.
func (m *MemoryKeyStore) Destroy(_ context.Context, label string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.keys, label)
	return nil
}

// Hardware implements KeyStore; the memory store is not a token.
func (m *MemoryKeyStore) Hardware() bool { return false }

// Labels returns the labels in the store, for tests.
func (m *MemoryKeyStore) Labels() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.keys))
	for l := range m.keys {
		out = append(out, l)
	}
	return out
}

// PrivateKeyBytes returns the raw private key material of label so that
// tests can scan storage for it (the database scan of the WS11 acceptance
// criteria). It exists only on the test store.
func (m *MemoryKeyStore) PrivateKeyBytes(label string) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch k := m.keys[label].(type) {
	case *ecdsa.PrivateKey:
		b, _ := k.Bytes()
		return b
	case ed25519.PrivateKey:
		return k.Seed()
	}
	return nil
}

// opaqueSigner hides the concrete private key type, so code above the key
// store cannot type-assert its way to key bytes in tests either.
type opaqueSigner struct{ s crypto.Signer }

func (o opaqueSigner) Public() crypto.PublicKey { return o.s.Public() }
func (o opaqueSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return o.s.Sign(r, digest, opts)
}
