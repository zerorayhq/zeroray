//go:build pkcs11

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/miekg/pkcs11"
)

// runTokenInit initializes the SoftHSM2 token of the control plane on first
// start and does nothing once a token with the label exists: the chart's
// token-init init container (it replaces the softhsm2-util shell script,
// which needed a shell, grep and softhsm2-util in the image). A token whose
// initialization stopped before the user PIN was set gets the PIN now.
// The PINs are read from files (the mounted Secret) or standard input, never
// from arguments.
func runTokenInit(_ context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("token-init", stderr)
	module := fs.String("module", "", "PKCS#11 module path")
	label := fs.String("label", "", "token label")
	pinFile := fs.String("pin-file", "", "file with the user PIN")
	soPinFile := fs.String("so-pin-file", "", "file with the security officer PIN")
	if err := parse(fs, args); err != nil || fs.NArg() != 0 || *module == "" || *label == "" || *pinFile == "" || *soPinFile == "" {
		return errUsage
	}
	if len(*label) > 32 {
		return fmt.Errorf("label %q is longer than 32 bytes", *label)
	}
	read := pinReader(stdin)
	pin, err := read(*pinFile)
	if err != nil {
		return err
	}
	soPin, err := read(*soPinFile)
	if err != nil {
		return err
	}
	return tokenInit(*module, *label, pin, soPin, stdout)
}

// pinReader reads PIN files without their trailing newlines, as the
// shell's "$(cat file)" did. "-" is standard input; a name given twice (the
// same PIN for user and security officer) is read once.
func pinReader(stdin io.Reader) func(string) (string, error) {
	seen := map[string]string{}
	return func(name string) (string, error) {
		if pin, ok := seen[name]; ok {
			return pin, nil
		}
		var b []byte
		var err error
		if name == "-" {
			b, err = io.ReadAll(io.LimitReader(stdin, 4096))
		} else {
			b, err = os.ReadFile(name) // #nosec G304 -- path from the chart
		}
		if err != nil {
			return "", err
		}
		pin := strings.TrimRight(string(b), "\n")
		if pin == "" {
			return "", fmt.Errorf("PIN file %s is empty", name)
		}
		seen[name] = pin
		return pin, nil
	}
}

func tokenInit(module, label, pin, soPin string, stdout io.Writer) (err error) {
	p := pkcs11.New(module)
	if p == nil {
		return fmt.Errorf("cannot load PKCS#11 module %s", module)
	}
	defer p.Destroy()
	if err := p.Initialize(); err != nil {
		return fmt.Errorf("initialize %s: %w", module, err)
	}
	defer func() {
		if ferr := p.Finalize(); err == nil && ferr != nil {
			err = ferr
		}
	}()
	slots, err := p.GetSlotList(true)
	if err != nil {
		return fmt.Errorf("list slots: %w", err)
	}
	free, haveFree := uint(0), false
	for _, s := range slots {
		ti, err := p.GetTokenInfo(s)
		if err != nil {
			return fmt.Errorf("token info of slot %d: %w", s, err)
		}
		if ti.Flags&pkcs11.CKF_TOKEN_INITIALIZED == 0 {
			if !haveFree {
				free, haveFree = s, true
			}
			continue
		}
		if strings.TrimRight(ti.Label, " ") != label {
			continue
		}
		if ti.Flags&pkcs11.CKF_USER_PIN_INITIALIZED != 0 {
			_, err := fmt.Fprintf(stdout, "token %s already initialized\n", label)
			return err
		}
		if err := initPIN(p, s, soPin, pin); err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "token %s: user PIN set\n", label)
		return err
	}
	if !haveFree {
		return errors.New("no slot with a free token")
	}
	if err := p.InitToken(free, soPin, label); err != nil {
		return fmt.Errorf("initialize token %s: %w", label, err)
	}
	if err := initPIN(p, free, soPin, pin); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "token %s initialized\n", label)
	return err
}

func initPIN(p *pkcs11.Ctx, slot uint, soPin, pin string) error {
	s, err := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return fmt.Errorf("open session: %w", err)
	}
	defer func() { _ = p.CloseSession(s) }()
	if err := p.Login(s, pkcs11.CKU_SO, soPin); err != nil {
		return fmt.Errorf("security officer login: %w", err)
	}
	defer func() { _ = p.Logout(s) }()
	if err := p.InitPIN(s, pin); err != nil {
		return fmt.Errorf("set user PIN: %w", err)
	}
	return nil
}
