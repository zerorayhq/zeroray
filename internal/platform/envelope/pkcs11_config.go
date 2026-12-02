package envelope

import (
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/zerorayhq/zeroray/internal/platform/config"
)

// PKCS11Config selects the token and master key (section 5.14). Module path,
// token and PIN source are configuration, so a hardware HSM replaces SoftHSM2
// without code changes (FR-CRT-04).
type PKCS11Config struct {
	// ModulePath is the PKCS#11 library, for example
	// /usr/lib/softhsm/libsofthsm2.so.
	ModulePath string `yaml:"module_path"`
	// TokenLabel selects the token by label.
	TokenLabel string `yaml:"token_label"`
	// PIN is the user PIN. It is accepted only from the environment
	// (ZERORAY_KEY_PROVIDER_PKCS11_PIN or, preferably, ..._PIN_FILE from a
	// mounted secret); config.Load rejects a configuration file that sets it.
	//
	// A wrong PIN costs one login attempt per process start on a hardware
	// HSM with a PIN retry counter: the provider never logs in again after
	// the token rejects the PIN, but a control plane pod in CrashLoopBackOff
	// starts again and tries once more each time. Fix the secret before the
	// counter runs out, or the token locks the PIN.
	PIN string `yaml:"pin" zeroray:"env-only"`
	// KeyLabel is the label of the current AES-256 master key in the token;
	// it is also the key ID stored with sealed values.
	KeyLabel string `yaml:"key_label"`
}

// LogValue implements slog.LogValuer; the PIN is never logged.
func (c PKCS11Config) LogValue() slog.Value { return config.LogValue(c) }

// String formats the configuration with the PIN redacted, so %v, %+v and
// %s never print it.
func (c PKCS11Config) String() string {
	pin := ""
	if c.PIN != "" {
		pin = "[redacted]"
	}
	return fmt.Sprintf("PKCS11Config{module_path: %q, token_label: %q, pin: %q, key_label: %q}", c.ModulePath, c.TokenLabel, pin, c.KeyLabel)
}

// GoString keeps %#v from printing the PIN.
func (c PKCS11Config) GoString() string { return c.String() }

// Validate checks that all fields are set.
func (c PKCS11Config) Validate() error {
	if c.ModulePath == "" || c.TokenLabel == "" || c.PIN == "" || c.KeyLabel == "" {
		return errors.New("envelope: pkcs11 module_path, token_label, pin and key_label are required")
	}
	if len(c.KeyLabel) > 255 {
		return errors.New("envelope: pkcs11 key_label longer than 255 bytes")
	}
	return nil
}

// ErrPKCS11NotBuilt is returned by NewPKCS11Provider in binaries built without
// the "pkcs11" build tag (data plane and ray, which stay pure Go).
var ErrPKCS11NotBuilt = errors.New("envelope: PKCS#11 support not built in (build with -tags pkcs11 and cgo)")

// ClosableKeyProvider is a KeyProvider holding external resources.
type ClosableKeyProvider interface {
	KeyProvider
	io.Closer
}
