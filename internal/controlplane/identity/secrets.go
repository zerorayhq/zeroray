package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"

	"github.com/google/uuid"
)

// tokenBytes is the size of every random secret this package creates:
// session tokens, API tokens, OIDC state, nonce and browser bindings
// (256 bits, section 8.2).
const tokenBytes = 32

// apiTokenPrefix marks ZeroRay API tokens so that secret scanners and the
// authenticator can recognize them.
const apiTokenPrefix = "osat_"

// newSecret returns 256 random bits as base64url without padding.
func newSecret() string {
	b := make([]byte, tokenBytes)
	// crypto/rand.Read never returns an error on supported platforms.
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// hashSecret is the stored form of a secret: its SHA-256 (section 8.2).
func hashSecret(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

// equalHash compares two hashes in constant time.
func equalHash(a, b []byte) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}

// newID returns a UUIDv7 in canonical lowercase form (ADR-0005).
func newID() string {
	id, err := uuid.NewV7()
	if err != nil {
		panic(fmt.Sprintf("identity: UUIDv7: %v", err))
	}
	return id.String()
}

// stableID derives a fixed UUIDv7-shaped ID from a domain and a value, for
// principals that have no database row. Never pass a secret: the ID is
// written to audit events.
func stableID(domain, secret string) string {
	h := sha256.Sum256([]byte(domain + "\x00" + secret))
	var u uuid.UUID
	copy(u[:], h[:16])
	u[6] = (u[6] & 0x0f) | 0x70 // version 7
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 9562 variant
	return u.String()
}
