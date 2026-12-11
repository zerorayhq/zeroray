package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
)

// `controlplane audit verify-anchors [-config file] FILE|-` compares an
// external copy of the signed audit checkpoints (a SIEM search exported as
// lines in the key-value or CEF format, or IF-8 JSON lines) with the stored
// chain and verifies the chain (FR-AUD-03, issue #279). It prints an
// audit.AnchorReport as JSON and fails when the copy holds no checkpoint,
// any checkpoint does not match, or the chain does not verify. It runs in
// the control plane container, which has the configuration, the database
// URL and the token (for the trust anchors); it reads only.
const (
	auditCommand         = "audit"
	verifyAnchorsCommand = "verify-anchors"
)

// errAnchorsInvalid is returned after the report was printed.
var errAnchorsInvalid = errors.New("audit verify-anchors: the external checkpoints do not match the stored chain")

func runVerifyAnchors(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet(component+" audit verify-anchors", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", "", "path to the YAML configuration file")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("audit verify-anchors: %w", err)
	}
	if fs.NArg() != 1 {
		return errors.New("audit verify-anchors: give one file with the exported checkpoints, or - for standard input")
	}
	in := stdin
	if name := fs.Arg(0); name != "-" {
		f, err := os.Open(name) // #nosec G304 -- the operator names the file.
		if err != nil {
			return fmt.Errorf("audit verify-anchors: %w", err)
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	ext, dups, err := audit.ParseExternalCheckpoints(in)
	if err != nil {
		return err
	}
	cfg, err := loadPKICommandConfig(verifyAnchorsCommand, *path, lookupEnv)
	if err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, cfg.Database.URL)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer pool.Close()
	keys, err := pki.NewPKCS11KeyStore(cfg.KeyProvider.PKCS11)
	if err != nil {
		return err
	}
	defer func() { _ = keys.Close() }()
	store, err := audit.New(pool, audit.Options{})
	if err != nil {
		return err
	}
	svc, err := pki.New(pki.Config{}, pki.Deps{DB: pool, Keys: keys, Audit: store, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		return err
	}
	// Only the trust anchors: this command writes no checkpoint.
	store.UseCheckpointSigner(nil, svc.ComponentCAPool)
	rep, err := store.VerifyAnchors(ctx, ext, dups)
	if err != nil {
		return err
	}
	return writeAnchorReport(stdout, rep)
}

// writeAnchorReport prints the report and returns errAnchorsInvalid when it
// is not valid.
func writeAnchorReport(w io.Writer, rep audit.AnchorReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return err
	}
	if !rep.Valid {
		return errAnchorsInvalid
	}
	return nil
}
