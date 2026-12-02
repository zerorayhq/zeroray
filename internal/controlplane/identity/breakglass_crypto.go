package identity

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP uses HMAC-SHA-1 (authenticator app default)
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

// argon2idHash is a parsed Argon2id PHC string (RFC 9106).
type argon2idHash struct {
	memory  uint32 // KiB
	time    uint32
	threads uint8
	salt    []byte
	key     []byte
}

// Bounds for configured Argon2id parameters: weak hashes are refused, and
// absurd ones would let a misconfiguration exhaust the control plane.
const (
	argonMinMemory = 19 * 1024 // RFC 9106 / OWASP minimum, KiB
	argonMaxMemory = 1024 * 1024
	argonMaxTime   = 20
	argonMinSalt   = 16
	argonMinKey    = 16
)

// parseArgon2id parses $argon2id$v=19$m=<KiB>,t=<iterations>,p=<lanes>$<salt>$<hash>
// with salt and hash in unpadded standard base64.
func parseArgon2id(s string) (*argon2idHash, error) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return nil, errors.New("not an Argon2id (v=19) PHC string")
	}
	h := &argon2idHash{}
	seen := map[string]bool{}
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		n, err := strconv.ParseUint(v, 10, 32)
		if !ok || err != nil || seen[k] {
			return nil, errors.New("invalid Argon2id parameters")
		}
		seen[k] = true
		switch k {
		case "m":
			h.memory = uint32(n)
		case "t":
			h.time = uint32(n)
		case "p":
			if n == 0 || n > 255 {
				return nil, errors.New("invalid Argon2id parallelism")
			}
			h.threads = uint8(n)
		default:
			return nil, errors.New("invalid Argon2id parameters")
		}
	}
	if !seen["m"] || !seen["t"] || !seen["p"] {
		return nil, errors.New("invalid Argon2id parameters")
	}
	if h.memory < argonMinMemory || h.memory > argonMaxMemory || h.time < 1 || h.time > argonMaxTime {
		return nil, fmt.Errorf("argon2id parameters out of range (m %d..%d KiB, t 1..%d)", argonMinMemory, argonMaxMemory, argonMaxTime)
	}
	var err error
	if h.salt, err = base64.RawStdEncoding.DecodeString(parts[4]); err != nil || len(h.salt) < argonMinSalt {
		return nil, errors.New("invalid Argon2id salt")
	}
	if h.key, err = base64.RawStdEncoding.DecodeString(parts[5]); err != nil || len(h.key) < argonMinKey || len(h.key) > 64 {
		return nil, errors.New("invalid Argon2id hash")
	}
	return h, nil
}

// verify reports whether password matches, in constant time.
func (h *argon2idHash) verify(password string) bool {
	k := argon2.IDKey([]byte(password), h.salt, h.time, h.memory, h.threads, uint32(len(h.key))) //nolint:gosec // parseArgon2id caps the key at 64 bytes
	return subtle.ConstantTimeCompare(k, h.key) == 1
}

// HashBreakGlassPassword returns the Argon2id PHC string for a break-glass
// password with the RFC 9106 second recommended parameter set (64 MiB,
// three passes, four lanes). Operators use it through the control plane
// binary to produce identity.break_glass_password_hash.
func HashBreakGlassPassword(password string, salt []byte) (string, error) {
	if len(salt) < argonMinSalt {
		return "", errors.New("identity: salt must have at least 16 bytes")
	}
	const m, t, p = 64 * 1024, 3, 4
	k := argon2.IDKey([]byte(password), salt, t, m, p, 32)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", m, t, p,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(k)), nil
}

// TOTP parameters (RFC 6238 defaults that every authenticator app uses).
const (
	totpStep   = 30 * time.Second
	totpDigits = 6
	// totpSkew accepts the previous and the next time step for clock drift.
	totpSkew = 1
	// minTOTPSecret is the minimum secret size (RFC 4226 section 4: 128 bits).
	minTOTPSecret = 16
)

// decodeTOTPSecret decodes a base32 secret, ignoring case, spaces and
// padding.
func decodeTOTPSecret(s string) ([]byte, error) {
	s = strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	s = strings.TrimRight(s, "=")
	k, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		return nil, errors.New("not base32")
	}
	if len(k) < minTOTPSecret {
		return nil, errors.New("must carry at least 128 bits")
	}
	return k, nil
}

// totpCode computes the RFC 6238 code for a time step.
func totpCode(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step)) //nolint:gosec // steps are positive
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, v%1_000_000)
}

// totpStepAt is the RFC 6238 time step of t.
func totpStepAt(t time.Time) int64 { return t.Unix() / int64(totpStep/time.Second) }

// matchTOTP returns the time step that code matches around now, if any
// step after lastUsed matches. Every candidate is compared, so the timing
// does not reveal which step matched.
func matchTOTP(key []byte, code string, now time.Time, lastUsed int64) (int64, bool) {
	cur := totpStepAt(now)
	var found int64
	ok := 0
	for d := int64(-totpSkew); d <= totpSkew; d++ {
		step := cur + d
		eq := subtle.ConstantTimeCompare([]byte(totpCode(key, step)), []byte(code))
		if eq == 1 && step > lastUsed && ok == 0 {
			found, ok = step, 1
		}
	}
	return found, ok == 1
}
