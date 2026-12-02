package envelope

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// conformance runs the KeyProvider-independent checks of NFR-SEC-04 against
// any provider. The PKCS#11 test reuses it.
func conformance(t *testing.T, kp KeyProvider) {
	t.Helper()
	ctx := context.Background()
	e, err := New(kp)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("idp-client-secret-value")
	aad := []byte("identity_providers/42/client_secret")

	sealed, err := e.Seal(ctx, secret, aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, secret) {
		t.Fatal("sealed value contains the plaintext")
	}
	got, err := e.Open(ctx, sealed, aad)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip: %q %v", got, err)
	}
	again, _ := e.Seal(ctx, secret, aad)
	if bytes.Equal(again, sealed) {
		t.Fatal("two seals of the same value are identical")
	}
	if id, err := KeyIDOf(sealed); err != nil || id != kp.KeyID() {
		t.Fatalf("KeyIDOf = %q %v", id, err)
	}

	if _, err := e.Open(ctx, sealed, []byte("identity_providers/43/client_secret")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong associated data: %v", err)
	}
	for i := range sealed {
		tampered := bytes.Clone(sealed)
		tampered[i] ^= 0x01
		if _, err := e.Open(ctx, tampered, aad); err == nil {
			t.Fatalf("tampered byte %d accepted", i)
		}
	}
	for _, short := range [][]byte{nil, {formatV1}, sealed[:len(sealed)-1], sealed[:10]} {
		if _, err := e.Open(ctx, short, aad); err == nil {
			t.Fatal("truncated value accepted")
		}
	}

	dk, err := e.NewDataKey(ctx)
	if err != nil || len(dk.Plaintext) != 32 {
		t.Fatalf("NewDataKey: %v", err)
	}
	back, err := e.OpenDataKey(ctx, dk.KeyID, dk.Wrapped)
	if err != nil || !bytes.Equal(back, dk.Plaintext) {
		t.Fatalf("OpenDataKey: %v", err)
	}
}

// TestSoftwareProvider covers NFR-SEC-04: AES-256-GCM envelope encryption
// with a wrapped data key, bound to associated data.
func TestSoftwareProvider(t *testing.T) {
	kp, err := NewRandomSoftwareProvider("test-master-1")
	if err != nil {
		t.Fatal(err)
	}
	conformance(t, kp)
}

// TestMasterKeyRotation covers NFR-SEC-04: values sealed under an old master
// key stay readable after rotation, and new values use the new key.
func TestMasterKeyRotation(t *testing.T) {
	ctx := context.Background()
	kp, _ := NewRandomSoftwareProvider("k1")
	e, _ := New(kp)
	old, _ := e.Seal(ctx, []byte("v"), nil)
	if err := kp.AddKey("k2", bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	if err := kp.Rotate("k2"); err != nil {
		t.Fatal(err)
	}
	if v, err := e.Open(ctx, old, nil); err != nil || string(v) != "v" {
		t.Fatalf("old value unreadable after rotation: %v", err)
	}
	fresh, _ := e.Seal(ctx, []byte("v"), nil)
	if id, _ := KeyIDOf(fresh); id != "k2" {
		t.Fatalf("new value sealed under %q", id)
	}
	other, _ := NewRandomSoftwareProvider("k1")
	e2, _ := New(other)
	if _, err := e2.Open(ctx, old, nil); err == nil {
		t.Fatal("value opened with a different master key")
	}
	if err := kp.Rotate("missing"); err == nil {
		t.Fatal("rotation to unknown key accepted")
	}
}

// rotationRace seals values on several goroutines while rotate switches the
// current master key, and checks that every value opens again: the key ID
// stored in a sealed value must be the key that wrapped its data key, even
// when a rotation runs between wrapping and recording the ID (NFR-SEC-04).
func rotationRace(t *testing.T, kp KeyProvider, rotate func(i int) error) {
	t.Helper()
	ctx := context.Background()
	e, err := New(kp)
	if err != nil {
		t.Fatal(err)
	}
	const workers, perWorker, rotations = 4, 50, 200
	var wg sync.WaitGroup
	stop := make(chan struct{})
	rotErr := make(chan error, 1)
	go func() {
		defer close(rotErr)
		for i := 0; i < rotations; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if err := rotate(i); err != nil {
				rotErr <- err
				return
			}
		}
	}()
	sealed := make([][][]byte, workers)
	errs := make(chan error, workers)
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perWorker {
				v, err := e.Seal(ctx, []byte("value"), []byte("aad"))
				if err != nil {
					errs <- err
					return
				}
				sealed[w] = append(sealed[w], v)
			}
		}()
	}
	wg.Wait()
	close(stop)
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if err := <-rotErr; err != nil {
		t.Fatal(err)
	}
	for _, vs := range sealed {
		for _, v := range vs {
			if got, err := e.Open(ctx, v, []byte("aad")); err != nil || string(got) != "value" {
				id, _ := KeyIDOf(v)
				t.Fatalf("value sealed during rotation does not open (key ID %q): %v", id, err)
			}
		}
	}
}

// TestRotationDuringSeal covers NFR-SEC-04: Wrap reports the key it used, so
// concurrent rotation never records the wrong master key ID.
func TestRotationDuringSeal(t *testing.T) {
	kp, _ := NewRandomSoftwareProvider("k1")
	if err := kp.AddKey("k2", bytes.Repeat([]byte{9}, 32)); err != nil {
		t.Fatal(err)
	}
	rotationRace(t, kp, func(i int) error {
		if i%2 == 0 {
			return kp.Rotate("k2")
		}
		return kp.Rotate("k1")
	})
}

func TestConstructorValidation(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("nil provider accepted")
	}
	if _, err := NewSoftwareProvider("k", make([]byte, 16)); err == nil {
		t.Fatal("short master key accepted")
	}
	if _, err := NewSoftwareProvider("", make([]byte, 32)); err == nil {
		t.Fatal("empty key ID accepted")
	}
	if err := (PKCS11Config{ModulePath: "/m"}).Validate(); err == nil {
		t.Fatal("incomplete PKCS#11 config accepted")
	}
}

// TestRewrapAfterRotation checks the re-wrap helpers of master key rotation
// (FR-CRT-04, #131): RewrapDataKey and Reseal move data keys and sealed
// values to the target key without changing what they open to, leave values
// under the target untouched, refuse to run before the provider has switched
// to the target, and keep the associated data binding.
func TestRewrapAfterRotation_FR_CRT_04(t *testing.T) {
	ctx := context.Background()
	kp, _ := NewRandomSoftwareProvider("k1")
	e, _ := New(kp)
	dk, err := e.NewDataKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ad := []byte("table/column/row-1")
	sealed, _ := e.Seal(ctx, []byte("secret"), ad)

	// Values already under the target are returned unchanged.
	if id, w, err := e.RewrapDataKey(ctx, dk.KeyID, dk.Wrapped, "k1"); err != nil || id != "k1" || !bytes.Equal(w, dk.Wrapped) {
		t.Fatalf("rewrap under the target: %q %v", id, err)
	}
	if out, changed, err := e.Reseal(ctx, sealed, ad, "k1"); err != nil || changed || !bytes.Equal(out, sealed) {
		t.Fatalf("reseal under the target: changed=%v err=%v", changed, err)
	}

	if err := kp.AddKey("k2", bytes.Repeat([]byte{9}, 32)); err != nil {
		t.Fatal(err)
	}
	// This provider has not switched to k2 yet: no silent no-op.
	if _, _, err := e.RewrapDataKey(ctx, dk.KeyID, dk.Wrapped, "k2"); !errors.Is(err, ErrNotTargetKey) {
		t.Fatalf("rewrap before the switch: %v, want ErrNotTargetKey", err)
	}
	if _, _, err := e.Reseal(ctx, sealed, ad, "k2"); !errors.Is(err, ErrNotTargetKey) {
		t.Fatalf("reseal before the switch: %v, want ErrNotTargetKey", err)
	}
	if err := kp.Rotate("k2"); err != nil {
		t.Fatal(err)
	}

	id, w, err := e.RewrapDataKey(ctx, dk.KeyID, dk.Wrapped, "k2")
	if err != nil || id != "k2" {
		t.Fatalf("rewrap: %q %v", id, err)
	}
	got, err := e.OpenDataKey(ctx, id, w)
	if err != nil || !bytes.Equal(got, dk.Plaintext) {
		t.Fatalf("re-wrapped data key opens to another key: %v", err)
	}
	if id2, w2, err := e.RewrapDataKey(ctx, id, w, "k2"); err != nil || id2 != id || !bytes.Equal(w2, w) {
		t.Fatalf("second rewrap is not idempotent: %q %v", id2, err)
	}

	out, changed, err := e.Reseal(ctx, sealed, ad, "k2")
	if err != nil || !changed {
		t.Fatalf("reseal: changed=%v err=%v", changed, err)
	}
	if k, _ := KeyIDOf(out); k != "k2" {
		t.Fatalf("resealed under %q", k)
	}
	if v, err := e.Open(ctx, out, ad); err != nil || string(v) != "secret" {
		t.Fatalf("resealed value: %q %v", v, err)
	}
	if _, err := e.Open(ctx, out, []byte("other row")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("resealed value opened with other associated data: %v", err)
	}
	// Per-value failures are distinguishable from ErrNotTargetKey.
	if _, _, err := e.Reseal(ctx, sealed, []byte("other row"), "k2"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("reseal with wrong associated data: %v", err)
	}
	if _, _, err := e.RewrapDataKey(ctx, "unknown", dk.Wrapped, "k2"); err == nil || errors.Is(err, ErrNotTargetKey) {
		t.Fatalf("rewrap under an unknown master key: %v", err)
	}
}

// TestSoftwareProviderUnknownKey checks that an unknown master key is
// reported as ErrUnknownKey through the provider and the Envelope, so a
// SealedRewrapper can count it as a per-value failure (FR-CRT-04, #131).
func TestSoftwareProviderUnknownKey_FR_CRT_04(t *testing.T) {
	ctx := context.Background()
	kp, _ := NewRandomSoftwareProvider("k1")
	if _, err := kp.Unwrap(ctx, "missing", make([]byte, 64)); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("Unwrap: %v, want ErrUnknownKey", err)
	}
	if err := kp.Rotate("missing"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("Rotate: %v, want ErrUnknownKey", err)
	}
	// A value sealed under a key this provider does not hold.
	other, _ := NewRandomSoftwareProvider("k-other")
	eo, _ := New(other)
	sealed, _ := eo.Seal(ctx, []byte("v"), nil)
	e, _ := New(kp)
	if _, err := e.Open(ctx, sealed, nil); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("Open: %v, want ErrUnknownKey", err)
	}
	if _, _, err := e.Reseal(ctx, sealed, nil, "k1"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("Reseal: %v, want ErrUnknownKey", err)
	}
	dk, _ := eo.NewDataKey(ctx)
	if _, _, err := e.RewrapDataKey(ctx, dk.KeyID, dk.Wrapped, "k1"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("RewrapDataKey: %v, want ErrUnknownKey", err)
	}
	// A tampered value under a known key is ErrDecrypt, not unknown.
	own, _ := e.Seal(ctx, []byte("v"), nil)
	own[len(own)-1] ^= 1
	if _, err := e.Open(ctx, own, nil); !errors.Is(err, ErrDecrypt) || errors.Is(err, ErrUnknownKey) {
		t.Fatalf("tampered value: %v, want ErrDecrypt only", err)
	}
}

// TestMissingCurrentKeyIsNotUnknownKey checks that a provider whose own
// current master key is missing reports a provider fault, not ErrUnknownKey,
// so a SealedRewrapper fails the call instead of counting a value failure
// (FR-CRT-04, #131).
func TestMissingCurrentKeyIsNotUnknownKey_FR_CRT_04(t *testing.T) {
	p := &SoftwareProvider{current: "gone", keys: map[string][]byte{}}
	_, _, err := p.Wrap(context.Background(), make([]byte, 32))
	if !errors.Is(err, ErrKeyProvider) || errors.Is(err, ErrUnknownKey) {
		t.Fatalf("Wrap with a missing current key: %v, want ErrKeyProvider, not ErrUnknownKey", err)
	}
}

// TestPKCS11ConfigFormatting_NFR_SEC_04: no format verb prints the PIN of a
// PKCS#11 configuration, also inside another value.
func TestPKCS11ConfigFormatting_NFR_SEC_04(t *testing.T) {
	c := PKCS11Config{ModulePath: "/usr/lib/softhsm/libsofthsm2.so", TokenLabel: "tok", PIN: "secret-pin-1234", KeyLabel: "master"}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		for _, v := range []any{c, &c, struct{ C PKCS11Config }{c}} {
			if s := fmt.Sprintf(verb, v); strings.Contains(s, c.PIN) {
				t.Errorf("%s of %T prints the PIN: %s", verb, v, s)
			}
		}
	}
	if s := c.String(); !strings.Contains(s, "tok") || !strings.Contains(s, "[redacted]") {
		t.Errorf("String() = %q", s)
	}
}
