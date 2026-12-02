package envelope

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
)

// SoftwareProvider keeps master keys in process memory. It exists for tests
// and for the data plane, which never holds a master key itself. Production
// control planes use the PKCS#11 provider (FR-CRT-04).
type SoftwareProvider struct {
	mu      sync.RWMutex
	current string
	keys    map[string][]byte
}

// NewSoftwareProvider returns a provider whose current master key is key
// (32 bytes) named keyID.
func NewSoftwareProvider(keyID string, key []byte) (*SoftwareProvider, error) {
	p := &SoftwareProvider{keys: map[string][]byte{}}
	if err := p.AddKey(keyID, key); err != nil {
		return nil, err
	}
	p.current = keyID
	return p, nil
}

// NewRandomSoftwareProvider returns a provider with a random master key.
func NewRandomSoftwareProvider(keyID string) (*SoftwareProvider, error) {
	key := make([]byte, dataKeyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return NewSoftwareProvider(keyID, key)
}

// AddKey adds an older master key so values wrapped under it can be opened.
func (p *SoftwareProvider) AddKey(keyID string, key []byte) error {
	if len(key) != dataKeyLen {
		return fmt.Errorf("envelope: master key must be %d bytes, got %d", dataKeyLen, len(key))
	}
	if keyID == "" || len(keyID) > 255 {
		return errors.New("envelope: key ID length out of range 1..255")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys[keyID] = append([]byte(nil), key...)
	return nil
}

// Rotate makes keyID, which must have been added, the current master key.
func (p *SoftwareProvider) Rotate(keyID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.keys[keyID]; !ok {
		return fmt.Errorf("%w %q", ErrUnknownKey, keyID)
	}
	p.current = keyID
	return nil
}

// KeyID implements KeyProvider.
func (p *SoftwareProvider) KeyID() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.current
}

func (p *SoftwareProvider) key(id string) ([]byte, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	k, ok := p.keys[id]
	if !ok {
		return nil, fmt.Errorf("%w %q", ErrUnknownKey, id)
	}
	return k, nil
}

// Wrap implements KeyProvider with AES-256-GCM; the key ID is authenticated.
// The current key ID and its key are read under one lock, so the returned ID
// is always the key that wrapped the data key.
func (p *SoftwareProvider) Wrap(_ context.Context, dataKey []byte) (string, []byte, error) {
	p.mu.RLock()
	id := p.current
	k, ok := p.keys[id]
	p.mu.RUnlock()
	if !ok {
		return "", nil, currentKeyError(id, fmt.Errorf("%w %q", ErrUnknownKey, id))
	}
	aead, err := newGCM(k)
	if err != nil {
		return "", nil, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return "", nil, err
	}
	return id, aead.Seal(nonce, nonce, dataKey, []byte(id)), nil
}

// Unwrap implements KeyProvider.
func (p *SoftwareProvider) Unwrap(_ context.Context, keyID string, wrapped []byte) ([]byte, error) {
	k, err := p.key(keyID)
	if err != nil {
		return nil, err
	}
	if len(wrapped) < nonceLen+16 {
		return nil, ErrDecrypt
	}
	aead, err := newGCM(k)
	if err != nil {
		return nil, err
	}
	dk, err := aead.Open(nil, wrapped[:nonceLen], wrapped[nonceLen:], []byte(keyID))
	if err != nil {
		return nil, ErrDecrypt
	}
	return dk, nil
}
