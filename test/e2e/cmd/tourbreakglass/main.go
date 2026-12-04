// Command tourbreakglass creates the credentials of the break-glass account
// (section 5.2, FR-ADM-02) for the feature tour's k3d installation
// (ADR-0061, issue #158, NFR-QA-02): a random password, its Argon2id hash
// in the PHC format the control plane reads, and a random TOTP secret. It
// writes them into a new directory with mode 0700, each file with mode 0600:
//
//	password-hash   ZERORAY_IDENTITY_BREAK_GLASS_PASSWORD_HASH (Secret key password-hash)
//	totp-secret     ZERORAY_IDENTITY_BREAK_GLASS_TOTP_SECRET (Secret key totp-secret)
//	tour.json       break_glass of the tour secrets file: username, password, totp_seed
//
// deploy/ci/k3d-install.sh turns the first two into the Secret that
// controlplane.extraEnv references and merges tour.json into the tour
// secrets. Nothing is printed: the directory is the only output. A test
// fixture for disposable installations, never for a production account (the
// administrator guide, section 18, describes that).
//
//	go run ./test/e2e/cmd/tourbreakglass -out /tmp/work/break-glass
package main

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/zerorayhq/zeroray/internal/controlplane/identity"
)

// Username is the break-glass account's user name: the control plane's
// default (identity.break_glass_username empty).
const Username = "breakglass"

// Credentials of the break-glass account.
type Credentials struct {
	Username     string
	Password     string
	PasswordHash string
	// TOTPSecret is base32 without padding, as authenticator apps take it.
	TOTPSecret string
}

// New returns fresh random credentials.
func New() (Credentials, error) {
	pw := make([]byte, 24)
	salt := make([]byte, 16)
	seed := make([]byte, 20)
	for _, b := range [][]byte{pw, salt, seed} {
		if _, err := rand.Read(b); err != nil {
			return Credentials{}, err
		}
	}
	password := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(pw)
	hash, err := identity.HashBreakGlassPassword(password, salt)
	if err != nil {
		return Credentials{}, err
	}
	return Credentials{
		Username:     Username,
		Password:     password,
		PasswordHash: hash,
		TOTPSecret:   base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seed),
	}, nil
}

// Write stores c in dir, which must not exist yet.
func Write(dir string, c Credentials) error {
	if _, err := os.Stat(dir); err == nil {
		return fmt.Errorf("%s exists; remove it first", dir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tour, err := json.Marshal(map[string]string{"username": c.Username, "password": c.Password, "totp_seed": c.TOTPSecret})
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		"password-hash": []byte(c.PasswordHash),
		"totp-secret":   []byte(c.TOTPSecret),
		"tour.json":     tour,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	out := flag.String("out", "", "new directory for the credentials (mode 0700)")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "tourbreakglass: -out is required")
		os.Exit(2)
	}
	c, err := New()
	if err == nil {
		err = Write(*out, c)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tourbreakglass:", err)
		os.Exit(1)
	}
}
