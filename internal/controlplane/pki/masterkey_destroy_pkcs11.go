//go:build pkcs11

package pki

import (
	"context"
	"errors"
	"fmt"

	"github.com/miekg/pkcs11"
)

// DestroyMasterKey implements MasterKeyDestroyer: it deletes the AES secret
// key labeled label from the token (RetireMasterKey, ADR-0046). A key that
// is already gone is not an error, so a retire step can be repeated.
func (s *PKCS11KeyStore) DestroyMasterKey(_ context.Context, label string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil {
		return errors.New("pki: key store closed")
	}
	objs, err := s.findLocked(pkcs11.CKO_SECRET_KEY, label)
	if err != nil {
		return err
	}
	for _, o := range objs {
		if err := s.ctx.DestroyObject(s.session, o); err != nil {
			return fmt.Errorf("pki: destroy master key %q: %w", label, err)
		}
	}
	return nil
}
