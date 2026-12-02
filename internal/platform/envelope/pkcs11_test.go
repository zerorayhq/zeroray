//go:build pkcs11

package envelope

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/pkcs11"
)

// pkcs11Config reads the token from the environment, as set up by CI with
// SoftHSM2 (see .github/workflows/ci.yml), and skips when it is absent.
func pkcs11Config(t *testing.T, keyLabel string) PKCS11Config {
	t.Helper()
	cfg := PKCS11Config{
		ModulePath: os.Getenv("ZERORAY_TEST_PKCS11_MODULE"),
		TokenLabel: os.Getenv("ZERORAY_TEST_PKCS11_TOKEN_LABEL"),
		PIN:        os.Getenv("ZERORAY_TEST_PKCS11_PIN"),
		KeyLabel:   keyLabel,
	}
	if cfg.ModulePath == "" || cfg.TokenLabel == "" || cfg.PIN == "" {
		t.Skip("ZERORAY_TEST_PKCS11_MODULE, _TOKEN_LABEL and _PIN not set; skipping SoftHSM2 test")
	}
	return cfg
}

func randomLabel(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + "-" + hex.EncodeToString(b)
}

// TestPKCS11Provider covers NFR-SEC-04 and FR-CRT-04: data keys are wrapped by
// a non-extractable master key inside a PKCS#11 token (SoftHSM2).
func TestPKCS11Provider(t *testing.T) {
	cfg := pkcs11Config(t, randomLabel("master"))

	// Login state is per process, so the wrong PIN is tried before any
	// provider has logged in.
	bad := cfg
	bad.PIN = "wrong-pin"
	if _, err := OpenPKCS11(bad, true); err == nil {
		t.Fatal("wrong PIN accepted")
	}
	if _, err := NewPKCS11Provider(cfg); err == nil {
		t.Fatal("provider opened without an existing master key")
	}
	p, err := OpenPKCS11(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	conformance(t, p)

	// Rotation keeps old values readable (FR-CRT-04, NFR-SEC-04).
	ctx := context.Background()
	e, _ := New(p)
	old, err := e.Seal(ctx, []byte("target-credential"), []byte("applications/1"))
	if err != nil {
		t.Fatal(err)
	}
	next := randomLabel("master")
	if err := p.GenerateMasterKey(next); err != nil {
		t.Fatal(err)
	}
	if err := p.Rotate(next); err != nil {
		t.Fatal(err)
	}
	if v, err := e.Open(ctx, old, []byte("applications/1")); err != nil || string(v) != "target-credential" {
		t.Fatalf("old value unreadable after rotation: %v", err)
	}

	// A second provider instance (another replica) opens the same values.
	cfg2 := cfg
	cfg2.KeyLabel = next
	p2, err := NewPKCS11Provider(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p2.Close() }()
	e2, _ := New(p2)
	if v, err := e2.Open(ctx, old, []byte("applications/1")); err != nil || string(v) != "target-credential" {
		t.Fatalf("second instance cannot open value: %v", err)
	}

	// Concurrent rotation never records the wrong key ID (NFR-SEC-04).
	first := cfg.KeyLabel
	rotationRace(t, p, func(i int) error {
		if i%2 == 0 {
			return p.Rotate(first)
		}
		return p.Rotate(next)
	})

}

// TestPKCS11ProviderUnknownKey checks that a label with no key in the token
// is reported as ErrUnknownKey, through the provider and the Envelope, so a
// SealedRewrapper can count it as a per-value failure (FR-CRT-04, #131).
func TestPKCS11ProviderUnknownKey_FR_CRT_04(t *testing.T) {
	cfg := pkcs11Config(t, randomLabel("master"))
	p, err := OpenPKCS11(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	ctx := context.Background()
	missing := randomLabel("missing")
	if _, err := p.Unwrap(ctx, missing, make([]byte, 64)); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("Unwrap: %v, want ErrUnknownKey", err)
	}
	if err := p.Rotate(missing); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("Rotate: %v, want ErrUnknownKey", err)
	}
	e, _ := New(p)
	if _, err := e.OpenDataKey(ctx, missing, make([]byte, 64)); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("OpenDataKey: %v, want ErrUnknownKey", err)
	}
}

// TestPKCS11ProviderTokenErrors_FR_CRT_04 covers #133 and #145: a token or
// session failure is ErrKeyProvider, never ErrDecrypt or ErrUnknownKey, so
// master key rotation does not count healthy values as unreadable; a
// rejected ciphertext stays ErrDecrypt; and the provider recovers a lost
// login or a closed session by itself.
func TestPKCS11ProviderTokenErrors_FR_CRT_04(t *testing.T) {
	cfg := pkcs11Config(t, randomLabel("master"))
	p, err := OpenPKCS11(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	ctx := context.Background()
	e, _ := New(p)
	dk, err := e.NewDataKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if s := fmt.Sprintf(verb, p); strings.Contains(s, cfg.PIN) || !strings.Contains(s, cfg.TokenLabel) {
			t.Errorf("%s = %q: must name the token and never the PIN", verb, s)
		}
	}
	// Formatting takes no lock, so it works while the provider lock is held.
	p.mu.Lock()
	_ = fmt.Sprint(p)
	p.mu.Unlock()
	providerOnly := func(t *testing.T, name string, err error) {
		t.Helper()
		if !errors.Is(err, ErrKeyProvider) || errors.Is(err, ErrDecrypt) || errors.Is(err, ErrUnknownKey) {
			t.Errorf("%s: %v, want ErrKeyProvider only", name, err)
		}
	}
	calls := map[string]func() error{
		"wrap":       func() error { _, _, err := p.Wrap(ctx, dk.Plaintext); return err },
		"seal":       func() error { _, err := e.Seal(ctx, []byte("v"), nil); return err },
		"cached key": func() error { _, err := p.Unwrap(ctx, dk.KeyID, dk.Wrapped); return err },
		"lookup":     func() error { _, err := p.Unwrap(ctx, randomLabel("other"), dk.Wrapped); return err },
		"envelope":   func() error { _, err := e.OpenDataKey(ctx, dk.KeyID, dk.Wrapped); return err },
	}
	logout := func(t *testing.T) {
		t.Helper()
		p.mu.Lock()
		defer p.mu.Unlock()
		if err := p.ctx.Logout(p.session); err != nil {
			t.Fatal(err)
		}
	}
	closeSession := func(t *testing.T) {
		t.Helper()
		p.mu.Lock()
		defer p.mu.Unlock()
		if err := p.ctx.CloseSession(p.session); err != nil {
			t.Fatal(err)
		}
	}
	noReopen := func() { p.mu.Lock(); p.nextReopen = time.Now().Add(time.Hour); p.mu.Unlock() }
	allowReopen := func() { p.mu.Lock(); p.nextReopen, p.reopenWait = time.Time{}, 0; p.mu.Unlock() }
	works := func(t *testing.T) {
		t.Helper()
		if _, err := p.Unwrap(ctx, dk.KeyID, dk.Wrapped); err != nil {
			t.Fatalf("Unwrap: %v", err)
		}
		if _, _, err := p.Wrap(ctx, dk.Plaintext); err != nil {
			t.Fatalf("Wrap: %v", err)
		}
	}

	// A tampered ciphertext is a value failure (SoftHSM2 reports the tag
	// mismatch as CKR_GENERAL_ERROR, so this goes through probe and retry).
	bad := append([]byte(nil), dk.Wrapped...)
	bad[len(bad)-1] ^= 0xff
	if _, err := p.Unwrap(ctx, dk.KeyID, bad); !errors.Is(err, ErrDecrypt) || errors.Is(err, ErrKeyProvider) {
		t.Fatalf("tampered: %v, want ErrDecrypt only", err)
	}

	t.Run("probe and handle identity", func(t *testing.T) {
		other := randomLabel("master2")
		if err := p.GenerateMasterKey(other); err != nil {
			t.Fatal(err)
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		h, h2 := p.handles[dk.KeyID], p.handles[other]
		if !p.probeLocked(dk.KeyID, h) {
			t.Error("probe failed on a healthy session")
		}
		// A handle that names another key fails the probe, and a cached
		// handle replaced by another key's handle is found again before
		// Wrap uses it.
		if p.probeLocked(dk.KeyID, h2) {
			t.Error("probe passed with another key's handle")
		}
		p.handles[dk.KeyID] = h2
		got, err := p.verifiedHandleLocked(dk.KeyID)
		if err != nil || got != h {
			t.Errorf("verifiedHandleLocked: %v, %v; want the key's own handle %v", got, err, h)
		}
	})

	t.Run("logout without recovery", func(t *testing.T) {
		noReopen()
		logout(t)
		p.mu.Lock()
		probe := p.probeLocked(dk.KeyID, p.handles[dk.KeyID])
		p.mu.Unlock()
		if probe {
			t.Error("probe passed after logout")
		}
		for name, call := range calls {
			providerOnly(t, name, call())
		}
		allowReopen()
		works(t) // the next call reopens and logs in again
	})

	t.Run("logout recovers", func(t *testing.T) {
		allowReopen()
		logout(t)
		works(t)
	})

	t.Run("closed session without recovery", func(t *testing.T) {
		noReopen()
		closeSession(t)
		for name, call := range calls {
			providerOnly(t, name, call())
		}
		allowReopen()
		works(t)
	})

	t.Run("closed session recovers", func(t *testing.T) {
		allowReopen()
		closeSession(t)
		works(t)
	})

	t.Run("failed reopen backs off", func(t *testing.T) {
		allowReopen()
		p.mu.Lock()
		now := time.Now()
		p.now = func() time.Time { return now }
		label := p.tokenLabel
		p.tokenLabel = "no-such-token"
		p.mu.Unlock()
		defer func() { p.mu.Lock(); p.tokenLabel, p.now = label, time.Now; p.mu.Unlock() }()
		closeSession(t)
		providerOnly(t, "wrap", calls["wrap"]())
		p.mu.Lock()
		wait1 := p.nextReopen.Sub(now)
		p.mu.Unlock()
		providerOnly(t, "wrap within backoff", calls["wrap"]())
		p.mu.Lock()
		same := p.nextReopen.Sub(now) == wait1
		now = now.Add(wait1)
		p.mu.Unlock()
		providerOnly(t, "wrap after backoff", calls["wrap"]())
		p.mu.Lock()
		wait2 := p.nextReopen.Sub(now)
		p.tokenLabel = label
		now = now.Add(wait2)
		p.mu.Unlock()
		if wait1 != minReopenWait || !same || wait2 != 2*minReopenWait {
			t.Errorf("backoff: first %v, unchanged within backoff %v, second %v", wait1, same, wait2)
		}
		works(t)
	})

	t.Run("rejected PIN stops logins", func(t *testing.T) {
		allowReopen()
		p.mu.Lock()
		p.pin = "wrong-pin"
		p.mu.Unlock()
		logout(t)
		err := calls["wrap"]()
		providerOnly(t, "wrap with a wrong PIN", err)
		p.mu.Lock()
		refused := p.loginRefused
		p.pin = cfg.PIN
		p.nextReopen, p.reopenWait = time.Time{}, 0 // backoff passed
		p.mu.Unlock()
		if !isCKR(refused, pkcs11.CKR_PIN_INCORRECT) {
			t.Fatalf("loginRefused = %v, want CKR_PIN_INCORRECT", refused)
		}
		// No further login, even with the backoff passed and the right PIN
		// in place: the session stays logged out until a restart.
		err = calls["wrap"]()
		providerOnly(t, "wrap after the PIN was rejected", err)
		if err == nil || !strings.Contains(err.Error(), "rejected the PIN") {
			t.Errorf("error does not say the PIN was rejected: %v", err)
		}
		p.mu.Lock()
		info, ierr := p.ctx.GetSessionInfo(p.session)
		p.loginRefused = nil
		p.mu.Unlock()
		if ierr == nil && (info.State == pkcs11.CKS_RW_USER_FUNCTIONS || info.State == pkcs11.CKS_RO_USER_FUNCTIONS) {
			t.Error("the provider logged in again after the PIN was rejected")
		}
		allowReopen()
		works(t)
	})

	t.Run("fault a reopen cannot fix backs off", func(t *testing.T) {
		allowReopen()
		p.mu.Lock()
		now := time.Now()
		p.now = func() time.Time { return now }
		current := p.current
		p.current = randomLabel("destroyed")
		p.mu.Unlock()
		defer func() { p.mu.Lock(); p.current, p.now = current, time.Now; p.mu.Unlock() }()
		providerOnly(t, "wrap", calls["wrap"]()) // reopens, retries, still fails
		p.mu.Lock()
		wait, session := p.nextReopen.Sub(now), p.session
		p.mu.Unlock()
		if wait != minReopenWait {
			t.Fatalf("after a failed retry the next reopen waits %v, want %v", wait, minReopenWait)
		}
		providerOnly(t, "wrap within backoff", calls["wrap"]())
		p.mu.Lock()
		reopened := p.session != session
		p.current = current
		now = now.Add(wait)
		p.mu.Unlock()
		if reopened {
			t.Error("session reopened within the backoff")
		}
		works(t)
	})

	t.Run("a working call resets the backoff", func(t *testing.T) {
		p.mu.Lock()
		p.nextReopen, p.reopenWait = time.Now().Add(time.Hour), maxReopenWait
		p.mu.Unlock()
		works(t)
		p.mu.Lock()
		reset := p.nextReopen.IsZero() && p.reopenWait == 0
		p.mu.Unlock()
		if !reset {
			t.Error("backoff not reset after a working call")
		}
	})
}

// TestClassifyDecryptError_FR_CRT_04: decrypt-init failures and provider
// fault codes never become ErrDecrypt, ciphertext codes always do, and every
// other code is decided by the known-answer probe and one retry (#133, #145).
func TestClassifyDecryptError_FR_CRT_04(t *testing.T) {
	never := func() bool { t.Fatal("probe must not run"); return false }
	noRetry := func() ([]byte, error) { t.Fatal("retry must not run"); return nil, nil }
	faults := []error{errDecryptInit{pkcs11.Error(pkcs11.CKR_GENERAL_ERROR)}}
	for _, code := range []uint{pkcs11.CKR_DEVICE_ERROR, pkcs11.CKR_SESSION_HANDLE_INVALID, pkcs11.CKR_USER_NOT_LOGGED_IN, pkcs11.CKR_TOKEN_NOT_PRESENT, pkcs11.CKR_OBJECT_HANDLE_INVALID} {
		faults = append(faults, pkcs11.Error(code))
	}
	for _, f := range faults {
		if _, err := classifyDecryptError(f, never, noRetry); !errors.Is(err, ErrKeyProvider) || errors.Is(err, ErrDecrypt) {
			t.Errorf("%v: %v, want ErrKeyProvider", f, err)
		}
	}
	for _, code := range []uint{pkcs11.CKR_ENCRYPTED_DATA_INVALID, pkcs11.CKR_ENCRYPTED_DATA_LEN_RANGE, ckrAEADDecryptFailed} {
		if _, err := classifyDecryptError(pkcs11.Error(code), never, noRetry); !errors.Is(err, ErrDecrypt) {
			t.Errorf("code %#x: %v, want ErrDecrypt", code, err)
		}
	}
	for _, code := range []uint{pkcs11.CKR_GENERAL_ERROR, pkcs11.CKR_FUNCTION_FAILED, 0x8000_1234} {
		amb := pkcs11.Error(code)
		if _, err := classifyDecryptError(amb, func() bool { return false }, noRetry); !errors.Is(err, ErrKeyProvider) || errors.Is(err, ErrDecrypt) {
			t.Errorf("code %#x, probe fails: %v, want ErrKeyProvider", code, err)
		}
		if _, err := classifyDecryptError(amb, func() bool { return true }, func() ([]byte, error) { return nil, amb }); !errors.Is(err, ErrDecrypt) || errors.Is(err, ErrKeyProvider) {
			t.Errorf("code %#x, probe passes, retry rejected: %v, want ErrDecrypt", code, err)
		}
		if dk, err := classifyDecryptError(amb, func() bool { return true }, func() ([]byte, error) { return []byte("key"), nil }); err != nil || string(dk) != "key" {
			t.Errorf("code %#x, probe passes, retry works: %q, %v", code, dk, err)
		}
		if _, err := classifyDecryptError(amb, func() bool { return true }, func() ([]byte, error) { return nil, pkcs11.Error(pkcs11.CKR_DEVICE_REMOVED) }); !errors.Is(err, ErrKeyProvider) {
			t.Errorf("code %#x, retry hits a device error: %v, want ErrKeyProvider", code, err)
		}
	}
}
