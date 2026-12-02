//go:build !pkcs11

package pki

import "github.com/zerorayhq/zeroray/internal/platform/envelope"

// OpenMasterKey fails in binaries built without the "pkcs11" tag.
func OpenMasterKey(envelope.PKCS11Config) (*envelope.Envelope, envelope.ClosableKeyProvider, error) {
	return nil, nil, envelope.ErrPKCS11NotBuilt
}
