package edge

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
)

// Sealer encrypts and authenticates the values the data plane hands to the
// browser and must accept back on any replica: the one-time handoff ticket
// and the application cookie (IF-6, flow A step 7). The key is derived with
// HKDF-SHA256 from the private key of the server certificate that serves the
// portal hostname, which every replica shares (ADR-0022). The current and the previous key are accepted, so a
// certificate rotation does not log users out of their applications.
type Sealer struct {
	mu   sync.RWMutex
	keys []sealKey // current first
}

type sealKey struct {
	id   [4]byte
	aead cipher.AEAD
}

const sealInfo = "zeroray/edge-seal/v1"

var errSealed = errors.New("edge: sealed value invalid")

// SetSecret derives the key from secret and makes it current. Setting the
// current secret again does nothing.
func (s *Sealer) SetSecret(secret []byte) error {
	key, err := hkdf.Key(sha256.New, secret, nil, sealInfo, 32)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(key)
	var id [4]byte
	copy(id[:], sum[:4])
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.keys) > 0 && s.keys[0].id == id {
		return nil
	}
	s.keys = append([]sealKey{{id: id, aead: aead}}, s.keys...)
	if len(s.keys) > 2 {
		s.keys = s.keys[:2]
	}
	return nil
}

// Ready reports whether a key is set.
func (s *Sealer) Ready() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.keys) > 0
}

// Seal returns base64url(key id || nonce || ciphertext) of plaintext, bound
// to purpose as additional data.
func (s *Sealer) Seal(purpose string, plaintext []byte) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.keys) == 0 {
		return "", errors.New("edge: no sealing key yet")
	}
	k := s.keys[0]
	out := make([]byte, 4+12, 4+12+len(plaintext)+16)
	copy(out, k.id[:])
	if _, err := rand.Read(out[4:16]); err != nil {
		return "", err
	}
	out = k.aead.Seal(out, out[4:16], plaintext, []byte(purpose))
	return base64.RawURLEncoding.EncodeToString(out), nil
}

// Open reverses Seal for the same purpose.
func (s *Sealer) Open(purpose, sealed string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < 4+12+16 {
		return nil, errSealed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, k := range s.keys {
		if bytes.Equal(k.id[:], raw[:4]) {
			pt, err := k.aead.Open(nil, raw[4:16], raw[16:], []byte(purpose))
			if err != nil {
				return nil, errSealed
			}
			return pt, nil
		}
	}
	return nil, errSealed
}
