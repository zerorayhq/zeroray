package harness

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP with HMAC-SHA1 is what the realm configures
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// TOTP computes the RFC 6238 code (HMAC-SHA1, 6 digits, 30 second period, the
// policy of the ZeroRay realms) for a base32 secret at time t.
func TOTP(secret string, t time.Time) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(t.Unix()/30)) //nolint:gosec // Unix time is positive
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", code%1_000_000), nil
}

// SecretFromSetupForm converts the value of the totpSecret field of the
// identity provider's TOTP setup form to the base32 secret the authenticator
// uses. Keycloak puts the raw secret there (an alphanumeric string whose
// UTF-8 bytes are the HMAC key) and shows only its base32 form to the user.
func SecretFromSetupForm(raw string) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(raw))
}

func decodeSecret(s string) ([]byte, error) {
	s = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
	s = strings.TrimRight(s, "=")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil || len(key) == 0 {
		return nil, errors.New("TOTP secret is not base32")
	}
	return key, nil
}

// TOTPStore keeps the TOTP secrets of the test users. With a path it is
// persisted as "username=SECRET" lines with mode 0600, so a later run (or the
// Playwright suite) can log in as a user the harness already enrolled.
// It also remembers the last code used per user, because the identity
// provider refuses a code that was already used.
type TOTPStore struct {
	path string

	mu      sync.Mutex
	secrets map[string]string
	lastUse map[string]string
}

// OpenTOTPStore loads path when it exists. An empty path keeps secrets in
// memory only.
func OpenTOTPStore(path string) (*TOTPStore, error) {
	s := &TOTPStore{path: path, secrets: map[string]string{}, lastUse: map[string]string{}}
	if path == "" {
		return s, nil
	}
	f, err := os.Open(path) //nolint:gosec // operator-supplied path
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if u, sec, ok := strings.Cut(line, "="); ok {
			s.secrets[u] = sec
		}
	}
	return s, sc.Err()
}

// Secret returns the stored secret of a user.
func (s *TOTPStore) Secret(user string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.secrets[user]
	return v, ok
}

// Put stores a newly enrolled secret and writes the file.
func (s *TOTPStore) Put(user, secret string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secrets[user] = secret
	if s.path == "" {
		return nil
	}
	var b strings.Builder
	b.WriteString("# TOTP secrets enrolled by the ZeroRay end-to-end harness. Test users only.\n")
	for u, sec := range s.secrets {
		fmt.Fprintf(&b, "%s=%s\n", u, sec)
	}
	if err := os.WriteFile(s.path, []byte(b.String()), 0o600); err != nil {
		return err
	}
	// WriteFile keeps the mode of an existing file.
	return os.Chmod(s.path, 0o600)
}

// Code returns a code for user that was not used before, waiting for the
// next period when the current code was already used.
func (s *TOTPStore) Code(user, secret string, now func() time.Time, sleep func(time.Duration)) (string, error) {
	for range 3 {
		code, err := TOTP(secret, now())
		if err != nil {
			return "", err
		}
		s.mu.Lock()
		used := s.lastUse[user] == code
		if !used {
			s.lastUse[user] = code
		}
		s.mu.Unlock()
		if !used {
			return code, nil
		}
		t := now()
		sleep(time.Duration(30-t.Unix()%30)*time.Second + 200*time.Millisecond)
	}
	return "", errors.New("no fresh TOTP code")
}
