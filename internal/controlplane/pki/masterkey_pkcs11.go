//go:build pkcs11

package pki

import "github.com/zerorayhq/zeroray/internal/platform/envelope"

// OpenMasterKey opens the master key that wraps the data keys of envelope
// encryption (NFR-SEC-04, section 7.1), creating it in the token at first
// installation. The key is AES-256, sensitive and non-extractable
// (FR-CRT-04). WS1 and WS2 use the returned envelope for their secret
// columns, WS11 for server certificate keys. Close the provider at shutdown,
// after the key store (both share the process-wide PKCS#11 module state).
func OpenMasterKey(cfg envelope.PKCS11Config) (*envelope.Envelope, envelope.ClosableKeyProvider, error) {
	p, err := envelope.OpenPKCS11(cfg, true)
	if err != nil {
		return nil, nil, err
	}
	env, err := envelope.New(p)
	if err != nil {
		_ = p.Close()
		return nil, nil, err
	}
	return env, p, nil
}
