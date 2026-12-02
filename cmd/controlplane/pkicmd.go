package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/platform/config"
)

// trustBundleCommand is `controlplane pki trust-bundle`: it prints the
// component CA certificates of the internal CA as PEM, or with
// -fingerprint the SHA-256 fingerprint of each CA certificate (hex of the
// DER encoding, one per line), which data plane replicas pin for the join
// (edge.join_ca_fingerprint, ADR-0003 decision 3). Deployment scripts run
// it in the control plane container, which has the configuration, the
// database URL and the token; it reads only and creates nothing.
const (
	pkiCommand         = "pki"
	trustBundleCommand = "trust-bundle"
)

func runTrustBundle(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout io.Writer) error {
	fs := flag.NewFlagSet(component+" pki trust-bundle", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", "", "path to the YAML configuration file")
	fingerprint := fs.Bool("fingerprint", false, "print the SHA-256 fingerprint of each CA certificate instead of PEM")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("pki trust-bundle: %w", err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("pki trust-bundle: unexpected arguments %v", fs.Args())
	}
	cfg, err := loadPKICommandConfig(trustBundleCommand, *path, lookupEnv)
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
	sink, err := audit.New(pool, audit.Options{})
	if err != nil {
		return err
	}
	svc, err := pki.New(pki.Config{}, pki.Deps{DB: pool, Keys: keys, Audit: sink, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		return err
	}
	tb, err := svc.TrustBundle(ctx)
	if err != nil {
		return err
	}
	return writeTrustBundle(stdout, tb.GetComponentCaCertificates(), *fingerprint)
}

// loadPKICommandConfig loads the control plane configuration for the pki
// subcommand name: path, or the configuration file named by the
// environment. The subcommands need the database and the token.
func loadPKICommandConfig(name, path string, lookupEnv func(string) (string, bool)) (*Config, error) {
	if path == "" {
		path, _ = lookupEnv(config.EnvPrefix + "_CONFIG")
	}
	cfg := defaultConfig()
	if err := config.Load(path, config.EnvPrefix, lookupEnv, cfg); err != nil {
		return nil, err
	}
	if cfg.Database.URL == "" || cfg.KeyProvider.Type != "pkcs11" {
		return nil, fmt.Errorf("pki %s: needs database.url and key_provider.type pkcs11", name)
	}
	if err := cfg.KeyProvider.PKCS11.Validate(); err != nil {
		return nil, fmt.Errorf("pki %s: %w", name, err)
	}
	return cfg, nil
}

func writeTrustBundle(w io.Writer, cas [][]byte, fingerprint bool) error {
	if len(cas) == 0 {
		return errors.New("pki trust-bundle: the internal CA does not exist yet; start the control plane once")
	}
	for _, der := range cas {
		var err error
		if fingerprint {
			sum := sha256.Sum256(der)
			_, err = fmt.Fprintln(w, hex.EncodeToString(sum[:]))
		} else {
			err = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: der})
		}
		if err != nil {
			return err
		}
	}
	return nil
}
