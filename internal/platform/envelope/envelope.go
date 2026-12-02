// Package envelope encrypts secrets at rest (NFR-SEC-04, section 8.2).
//
// Each value is encrypted with AES-256-GCM under a fresh 256-bit data key. The
// data key is wrapped by a KeyProvider whose master key lives outside the
// database: in a PKCS#11 token in production (FR-CRT-04, provider built with
// the "pkcs11" tag) or in memory for tests (SoftwareProvider).
//
// Sealed format, version 1 (all integers big-endian):
//
//	0x01 | len(keyID) uint8 | keyID | len(wrapped) uint16 | wrapped | nonce (12) | ciphertext+tag
//
// Everything before the nonce is authenticated as additional data together
// with the caller's associated data, so a value cannot be moved to another
// row or column (callers pass, for example, "applications/<id>/credentials")
// and the key ID cannot be swapped.
package envelope

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

// KeyProvider wraps and unwraps data keys with a master key it never reveals.
type KeyProvider interface {
	// KeyID names the current master key. It is informational: a rotation
	// can change it at any time, so callers that store a key ID take it from
	// Wrap. At most 255 bytes.
	KeyID() string
	// Wrap encrypts a data key under the current master key and returns the
	// ID of the master key it actually used, together with the wrapped key.
	// The ID is stored with every sealed value so that values sealed under an
	// older master key remain readable after rotation; returning it from the
	// same call keeps it correct when a rotation runs concurrently.
	Wrap(ctx context.Context, dataKey []byte) (keyID string, wrapped []byte, err error)
	// Unwrap decrypts a data key wrapped under the master key keyID.
	Unwrap(ctx context.Context, keyID string, wrapped []byte) ([]byte, error)
}

const (
	formatV1   = 0x01
	dataKeyLen = 32
	nonceLen   = 12
)

// ErrUnknownKey is returned, wrapped, when a value names a master key the
// provider does not have (SoftwareProvider: no key with that ID; PKCS#11: no
// AES key with that label in the token). For master key rotation it is a
// per-value failure like ErrDecrypt, not a reason to retry the whole call
// (FR-CRT-04, contracts.SealedRewrapper).
var ErrUnknownKey = errors.New("envelope: unknown master key")

// currentKeyError reports that the provider's own current master key is
// missing or unusable. That is a provider fault, not a property of the value
// being sealed, so the result matches ErrKeyProvider and never ErrUnknownKey
// (the cause is formatted, not wrapped).
func currentKeyError(id string, err error) error {
	return fmt.Errorf("%w: current master key %q is not available: %v", ErrKeyProvider, id, err) //nolint:errorlint // cause deliberately not wrapped, see above
}

// ErrDecrypt is returned when a sealed value cannot be opened: it is
// malformed, was tampered with, or the associated data does not match.
var ErrDecrypt = errors.New("envelope: cannot decrypt value")

// ErrKeyProvider is returned, wrapped, when the key provider itself fails:
// a PKCS#11 session, slot, device or token error, or a session that is no
// longer logged in. It says nothing about the value, so callers retry or
// abort instead of counting the value as unreadable (master key rotation,
// contracts.SealedRewrapper, #133). It never matches ErrDecrypt or
// ErrUnknownKey.
var ErrKeyProvider = errors.New("envelope: key provider failure")

// Envelope seals and opens values with a KeyProvider.
type Envelope struct {
	kp KeyProvider
}

// New returns an Envelope using kp.
func New(kp KeyProvider) (*Envelope, error) {
	if kp == nil {
		return nil, errors.New("envelope: key provider is required")
	}
	if n := len(kp.KeyID()); n == 0 || n > 255 {
		return nil, fmt.Errorf("envelope: key ID length %d out of range 1..255", n)
	}
	return &Envelope{kp: kp}, nil
}

// DataKey is a plaintext data key and its wrapped form. Recording keys
// (section 5.12) are handed out this way: the wrapped form is stored, the
// plaintext is used and then discarded.
type DataKey struct {
	Plaintext []byte
	Wrapped   []byte
	KeyID     string
}

// NewDataKey generates and wraps a fresh AES-256 data key.
func (e *Envelope) NewDataKey(ctx context.Context) (DataKey, error) {
	dk := make([]byte, dataKeyLen)
	if _, err := rand.Read(dk); err != nil {
		return DataKey{}, fmt.Errorf("envelope: generate data key: %w", err)
	}
	keyID, wrapped, err := e.kp.Wrap(ctx, dk)
	if err != nil {
		return DataKey{}, fmt.Errorf("envelope: wrap data key: %w", err)
	}
	if len(wrapped) > 0xffff {
		return DataKey{}, errors.New("envelope: wrapped data key too long")
	}
	if len(keyID) == 0 || len(keyID) > 255 {
		return DataKey{}, fmt.Errorf("envelope: key ID length %d out of range 1..255", len(keyID))
	}
	return DataKey{Plaintext: dk, Wrapped: wrapped, KeyID: keyID}, nil
}

// OpenDataKey unwraps a data key produced by NewDataKey.
func (e *Envelope) OpenDataKey(ctx context.Context, keyID string, wrapped []byte) ([]byte, error) {
	dk, err := e.kp.Unwrap(ctx, keyID, wrapped)
	if err != nil {
		return nil, fmt.Errorf("envelope: unwrap data key: %w", err)
	}
	if len(dk) != dataKeyLen {
		return nil, ErrDecrypt
	}
	return dk, nil
}

// ErrNotTargetKey is returned by RewrapDataKey and Reseal when the
// provider's current master key is not the rotation's target key yet (this
// replica has not switched), so nothing is re-wrapped. The caller retries
// once the provider has switched; it is not a per-value failure.
var ErrNotTargetKey = errors.New("envelope: current master key is not the rotation target")

// RewrapDataKey re-wraps a data key wrapped under the master key keyID
// under the master key target, for master key rotation (FR-CRT-04, #131):
// owners of stored wrapped data keys (recording keys, section 5.12) store
// the returned key ID and wrapped key in place of the old ones. The data key
// itself does not change, so data encrypted with it stays readable. A key
// already under target is returned unchanged, which makes repeated passes
// idempotent. When the provider's current key is not target it returns
// ErrNotTargetKey. A key that cannot be unwrapped returns ErrDecrypt (a
// malformed or tampered key) or ErrUnknownKey (keyID is not in the provider),
// both value failures for a SealedRewrapper; any other error is a provider
// fault. The plaintext data key never
// leaves this call.
func (e *Envelope) RewrapDataKey(ctx context.Context, keyID string, wrapped []byte, target string) (newKeyID string, newWrapped []byte, err error) {
	if keyID == target {
		return keyID, wrapped, nil
	}
	if e.kp.KeyID() != target {
		return "", nil, ErrNotTargetKey
	}
	dk, err := e.OpenDataKey(ctx, keyID, wrapped)
	if err != nil {
		return "", nil, err
	}
	defer clear(dk)
	newKeyID, newWrapped, err = e.kp.Wrap(ctx, dk)
	if err != nil {
		return "", nil, fmt.Errorf("envelope: wrap data key: %w", err)
	}
	if newKeyID != target {
		// A rotation ran between the check and Wrap.
		return "", nil, ErrNotTargetKey
	}
	if len(newWrapped) > 0xffff {
		return "", nil, errors.New("envelope: wrapped data key too long")
	}
	return newKeyID, newWrapped, nil
}

// Reseal opens a sealed value and seals the same plaintext again with the
// same associated data under the master key target, for master key rotation
// (FR-CRT-04, #131). A value already under target is returned unchanged
// (changed is false), so a SealedRewrapper can call it on every row of a
// pass. When the provider's current key is not target it returns
// ErrNotTargetKey. A value that cannot be opened returns ErrDecrypt (tampered,
// malformed or wrong associated data) or ErrUnknownKey (its master key is not
// in the provider), both value failures for a SealedRewrapper; any other
// error is a provider fault. The plaintext never leaves this call.
func (e *Envelope) Reseal(ctx context.Context, sealed, associatedData []byte, target string) (out []byte, changed bool, err error) {
	keyID, err := KeyIDOf(sealed)
	if err != nil {
		return nil, false, err
	}
	if keyID == target {
		return sealed, false, nil
	}
	if e.kp.KeyID() != target {
		return nil, false, ErrNotTargetKey
	}
	pt, err := e.Open(ctx, sealed, associatedData)
	if err != nil {
		return nil, false, err
	}
	defer clear(pt)
	out, err = e.Seal(ctx, pt, associatedData)
	if err != nil {
		return nil, false, err
	}
	if k, _ := KeyIDOf(out); k != target {
		return nil, false, ErrNotTargetKey
	}
	return out, true, nil
}

// Seal encrypts plaintext bound to associatedData.
func (e *Envelope) Seal(ctx context.Context, plaintext, associatedData []byte) ([]byte, error) {
	dk, err := e.NewDataKey(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(dk.Plaintext)

	header := make([]byte, 0, 4+len(dk.KeyID)+len(dk.Wrapped))
	header = append(header, formatV1, byte(len(dk.KeyID))) // #nosec G115 -- length checked in NewDataKey.
	header = append(header, dk.KeyID...)
	header = binary.BigEndian.AppendUint16(header, uint16(len(dk.Wrapped))) // #nosec G115 -- length checked in NewDataKey.
	header = append(header, dk.Wrapped...)

	aead, err := newGCM(dk.Plaintext)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("envelope: nonce: %w", err)
	}
	out := append(header, nonce...)
	return aead.Seal(out, nonce, plaintext, aad(header, associatedData)), nil
}

// Open decrypts a value produced by Seal with the same associatedData.
func (e *Envelope) Open(ctx context.Context, sealed, associatedData []byte) ([]byte, error) {
	keyID, wrapped, header, rest, err := parse(sealed)
	if err != nil {
		return nil, err
	}
	dk, err := e.OpenDataKey(ctx, keyID, wrapped)
	if err != nil {
		return nil, err
	}
	defer clear(dk)
	aead, err := newGCM(dk)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, rest[:nonceLen], rest[nonceLen:], aad(header, associatedData))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// KeyIDOf returns the master key ID a sealed value was wrapped under, so a
// rotation job can find values still sealed under an old key.
func KeyIDOf(sealed []byte) (string, error) {
	keyID, _, _, _, err := parse(sealed)
	return keyID, err
}

func parse(b []byte) (keyID string, wrapped, header, rest []byte, err error) {
	if len(b) < 2 || b[0] != formatV1 {
		return "", nil, nil, nil, ErrDecrypt
	}
	kl := int(b[1])
	if len(b) < 2+kl+2 {
		return "", nil, nil, nil, ErrDecrypt
	}
	keyID = string(b[2 : 2+kl])
	wl := int(binary.BigEndian.Uint16(b[2+kl:]))
	end := 2 + kl + 2 + wl
	if len(b) < end+nonceLen+16 {
		return "", nil, nil, nil, ErrDecrypt
	}
	return keyID, b[2+kl+2 : end], b[:end], b[end:], nil
}

func aad(header, associatedData []byte) []byte {
	out := make([]byte, 0, len(header)+len(associatedData))
	return append(append(out, header...), associatedData...)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("envelope: %w", err)
	}
	return cipher.NewGCM(block)
}
