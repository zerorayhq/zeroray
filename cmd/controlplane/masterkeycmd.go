package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
)

// The master key subcommands of `controlplane pki` (FR-CRT-04, ADR-0046):
//
//   - rotate-master-key creates a new master key in the token and makes it
//     the installation's current key. Every replica switches to it within
//     pki.DefaultMasterKeyPoll; after the switch grace the replicas re-wrap
//     every sealed value under it.
//   - master-key-status lists the master keys with their rotation state.
//   - retire-master-key <label> -operator <name> [-reason <text>]
//     [-accept-unreadable <digest>] destroys an older key in the
//     token once no sealed value needs it any more. The operator is
//     recorded in the audit entry; -accept-unreadable accepts exactly the
//     unreadable rows master-key-status reported, by their digest. Flags
//     may come before or after the label (ADR-0046 decision 6).
//
// Operators run them in a control plane container, which has the
// configuration, the database URL and the token.
const (
	rotateMasterKeyCommand = "rotate-master-key"
	retireMasterKeyCommand = "retire-master-key"
	masterKeyStatusCommand = "master-key-status"
)

// pkiSubcommands are the `controlplane pki` subcommands.
var pkiSubcommands = map[string]func(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout io.Writer) error{
	trustBundleCommand:     runTrustBundle,
	rotateMasterKeyCommand: runRotateMasterKey,
	retireMasterKeyCommand: runRetireMasterKey,
	masterKeyStatusCommand: runMasterKeyStatus,
	caStatusCommand:        runCAStatus,
	rotateCACommand:        runRotateCA,
	retireCACommand:        runRetireCA,
}

func runRotateMasterKey(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout io.Writer) error {
	if _, _, err := parseMasterKeyArgs(rotateMasterKeyCommand, args, 0); err != nil {
		return err
	}
	return withMasterKeyService(ctx, rotateMasterKeyCommand, args, lookupEnv, func(svc *pki.Service, uncovered []string) error {
		label, err := svc.RotateMasterKey(ctx)
		if err != nil {
			return fmt.Errorf("pki %s: %w", rotateMasterKeyCommand, err)
		}
		_, err = fmt.Fprintf(stdout, "%s\nEvery control plane replica switches to the new master key within %s; then the sealed values are re-wrapped. Follow the progress with `%s pki %s`.\n",
			label, pki.DefaultMasterKeyPoll, component, masterKeyStatusCommand)
		if err == nil && len(uncovered) > 0 {
			_, err = fmt.Fprintf(stdout, "Not re-wrapped yet, so older master keys stay needed and %s refuses: %s\n",
				retireMasterKeyCommand, strings.Join(uncovered, "; "))
		}
		return err
	})
}

func runRetireMasterKey(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout io.Writer) error {
	rest, f, err := parseMasterKeyArgs(retireMasterKeyCommand, args, 1)
	if err != nil {
		return err
	}
	label := rest[0]
	operator := strings.TrimSpace(*f.operator)
	if operator == "" {
		return fmt.Errorf("pki %s: -operator is required; the audit entry names who retired the key", retireMasterKeyCommand)
	}
	return withMasterKeyService(ctx, retireMasterKeyCommand, args, lookupEnv, func(svc *pki.Service, uncovered []string) error {
		// Fail closed: a store without a rewrapper may still hold values
		// under the key, which destroying it would lose (ADR-0046).
		if len(uncovered) > 0 {
			return fmt.Errorf("pki %s: refused: these stores sealed under the master key have no re-wrap support yet, so older master keys are still needed: %s",
				retireMasterKeyCommand, strings.Join(uncovered, "; "))
		}
		opts := pki.RetireMasterKeyOptions{Operator: operator, Reason: *f.reason, AcceptUnreadableDigest: *f.acceptUnreadable}
		if err := svc.RetireMasterKey(ctx, label, opts); err != nil {
			return fmt.Errorf("pki %s: %w", retireMasterKeyCommand, err)
		}
		_, err := fmt.Fprintf(stdout, "master key %s destroyed\n", label)
		return err
	})
}

func runMasterKeyStatus(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout io.Writer) error {
	if _, _, err := parseMasterKeyArgs(masterKeyStatusCommand, args, 0); err != nil {
		return err
	}
	return withMasterKeyService(ctx, masterKeyStatusCommand, args, lookupEnv, func(svc *pki.Service, uncovered []string) error {
		keys, err := svc.MasterKeys(ctx)
		if err != nil {
			return fmt.Errorf("pki %s: %w", masterKeyStatusCommand, err)
		}
		if err := writeMasterKeys(stdout, keys); err != nil {
			return err
		}
		if len(uncovered) > 0 {
			_, err = fmt.Fprintf(stdout, "\nNot re-wrapped (no re-wrap support yet; older keys stay needed): %s\n", strings.Join(uncovered, "; "))
		}
		return err
	})
}

// parseMasterKeyArgs parses the flags of a master key subcommand and
// returns its want positional arguments and the flag values.
func parseMasterKeyArgs(name string, args []string, want int) ([]string, masterKeyFlagValues, error) {
	fs, f := masterKeyFlags(name)
	rest, err := parseInterspersed(fs, args)
	if err != nil {
		return nil, f, fmt.Errorf("pki %s: %w", name, err)
	}
	if len(rest) != want {
		if want == 0 {
			return nil, f, fmt.Errorf("pki %s: unexpected arguments %v", name, rest)
		}
		return nil, f, fmt.Errorf("pki %s: want %d argument(s), got %d", name, want, len(rest))
	}
	return rest, f, nil
}

// parseInterspersed parses flags before and after the positional
// arguments, which it returns: the flag package stops at the first
// positional argument, and ADR-0046 writes the retire flags after the
// label. "--" ends the flags.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		left := fs.Args()
		if len(left) == 0 {
			return rest, nil
		}
		if consumed := len(args) - len(left); consumed > 0 && args[consumed-1] == "--" {
			return append(rest, left...), nil
		}
		args = left
		rest = append(rest, args[0])
		args = args[1:]
	}
}

// masterKeyFlagValues are the flags of the master key subcommands; the
// retire flags are registered for retire-master-key only.
type masterKeyFlagValues struct {
	config, operator, reason, acceptUnreadable *string
}

func masterKeyFlags(name string) (*flag.FlagSet, masterKeyFlagValues) {
	fs := flag.NewFlagSet(component+" pki "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	empty := ""
	f := masterKeyFlagValues{config: fs.String("config", "", "path to the YAML configuration file"),
		operator: &empty, reason: &empty, acceptUnreadable: &empty}
	if name == retireMasterKeyCommand {
		f.operator = fs.String("operator", "", "the person retiring the key (required, audited)")
		f.reason = fs.String("reason", "", "why the key is retired (audited)")
		f.acceptUnreadable = fs.String("accept-unreadable", "", "digest of the unreadable rows master-key-status reported, accepted as lost")
	}
	return fs, f
}

// withMasterKeyService runs fn with a PKI service that can rotate and
// retire master keys: its provider seals under the installation's current
// master key, as a control plane replica's does. fn also gets the sealed
// stores without a rewrapper (uncoveredStores). WS11 logs, including
// failed audit appends, go to stderr as JSON.
func withMasterKeyService(ctx context.Context, name string, args []string, lookupEnv func(string) (string, bool), fn func(svc *pki.Service, uncovered []string) error) error {
	fs, f := masterKeyFlags(name)
	_, _ = parseInterspersed(fs, args) // parsed by parseMasterKeyArgs before
	cfg, err := loadPKICommandConfig(name, *f.config, lookupEnv)
	if err != nil {
		return err
	}
	if err := requireMasterKey(ctx, name, cfg.Database.URL); err != nil {
		return err
	}
	env, kp, err := openMasterKey(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = kp.Close() }()
	keys, err := pki.NewPKCS11KeyStore(cfg.KeyProvider.PKCS11)
	if err != nil {
		return err
	}
	defer func() { _ = keys.Close() }()
	pool, err := pgxpool.New(ctx, cfg.Database.URL)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer pool.Close()
	sink, err := audit.New(pool, audit.Options{})
	if err != nil {
		return err
	}
	tok := newToken(kp, keys)
	d := pluginDeps{pool: pool, store: store.New(pool), env: env}
	svc, err := pki.New(pki.Config{MasterKeySwitchGrace: masterKeySwitchGrace}, pki.Deps{
		DB: pool, Keys: keys, Envelope: env, Audit: sink, Logger: cliLogger(name),
		MasterKeys: tok.masterKeys, MasterKeyDestroyer: tok.destroyer, Rewrappers: rewrappers(d),
	})
	if err != nil {
		return err
	}
	return fn(svc, uncoveredStores(sealedStores(d)))
}

// requireMasterKey refuses to run before the installation has its master
// key: the subcommands never create the first one (ADR-0025).
func requireMasterKey(ctx context.Context, name, url string) error {
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	marked, err := store.MasterKeyMarked(ctx, conn)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	if !marked {
		return fmt.Errorf("pki %s: this installation has no master key yet; start the control plane once", name)
	}
	return nil
}

// cliLogger logs a pki subcommand to stderr as JSON; tests replace it.
var cliLogger = func(name string) *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("component", component, "command", "pki "+name)
}

func writeMasterKeys(w io.Writer, keys []pki.MasterKey) error {
	if len(keys) == 0 {
		return errors.New("pki master-key-status: no rotation has run yet; the configured key_provider.pkcs11.key_label is the current master key")
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "LABEL\tSTATE\tACTIVATED\tSWITCH AFTER\tRE-WRAP FINISHED\tREMAINING\tFAILED\tRETIRED")
	for _, k := range keys {
		state := "older"
		switch {
		case k.RetiredAt != nil:
			state = "retired"
		case k.Current && k.RewrapFinishedAt == nil:
			state = "current, re-wrap pending"
		case k.Current:
			state = "current"
		}
		remaining := "-"
		if k.RewrapRemaining != nil {
			remaining = fmt.Sprint(*k.RewrapRemaining)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n", k.Label, state, stamp(&k.ActivatedAt),
			stamp(k.SwitchAfter), stamp(k.RewrapFinishedAt), remaining, len(k.RewrapFailed), stamp(k.RetiredAt))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	// Unreadable rows block retire-master-key until they are repaired,
	// deleted or accepted by their digest (ADR-0046 decision 6).
	for _, k := range keys {
		if len(k.RewrapFailed) == 0 {
			continue
		}
		if _, err := fmt.Fprintf(w, "\nUnreadable rows after the re-wrap to %s (accept with -accept-unreadable %s):\n  %s\n",
			k.Label, k.RewrapFailedDigest, strings.Join(k.RewrapFailed, "\n  ")); err != nil {
			return err
		}
	}
	return nil
}

func stamp(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}
