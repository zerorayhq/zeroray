//go:build !pkcs11

package pki

import (
	"context"
	"crypto"

	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// PKCS11Available reports whether this binary was built with PKCS#11
// support.
const PKCS11Available = false

// PKCS11KeyStore is unavailable without the "pkcs11" build tag.
type PKCS11KeyStore struct{}

// NewPKCS11KeyStore fails in binaries built without the "pkcs11" tag.
func NewPKCS11KeyStore(envelope.PKCS11Config) (*PKCS11KeyStore, error) {
	return nil, envelope.ErrPKCS11NotBuilt
}

// PKCS11Options tunes a token key store.
type PKCS11Options struct {
	// Sessions is the most PKCS#11 sessions the store holds open at once.
	Sessions int
}

// NewPKCS11KeyStoreWithOptions fails in binaries built without the "pkcs11"
// tag.
func NewPKCS11KeyStoreWithOptions(envelope.PKCS11Config, PKCS11Options) (*PKCS11KeyStore, error) {
	return nil, envelope.ErrPKCS11NotBuilt
}

// Generate implements KeyStore.
func (*PKCS11KeyStore) Generate(context.Context, string, KeyAlgorithm) (crypto.Signer, error) {
	return nil, envelope.ErrPKCS11NotBuilt
}

// Signer implements KeyStore.
func (*PKCS11KeyStore) Signer(context.Context, string) (crypto.Signer, error) {
	return nil, envelope.ErrPKCS11NotBuilt
}

// Destroy implements KeyStore.
func (*PKCS11KeyStore) Destroy(context.Context, string) error { return envelope.ErrPKCS11NotBuilt }

// Hardware implements KeyStore.
func (*PKCS11KeyStore) Hardware() bool { return true }

// Close implements io.Closer.
func (*PKCS11KeyStore) Close() error { return nil }
