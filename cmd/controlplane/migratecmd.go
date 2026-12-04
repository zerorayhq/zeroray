package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zerorayhq/zeroray/internal/platform/app"
	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/telemetry"
)

// migrateCommand applies the pending schema migrations and exits
// (NFR-OPS-01, issue #130, ADR-0073). The chart runs it in an init
// container, which no startup probe limits, so a long migration such as a
// CREATE INDEX CONCURRENTLY on a large audit table is not killed part way.
// The server still runs the migrations at startup and then finds nothing to
// do.
const migrateCommand = "migrate"

// migrateConfig is the control plane configuration as the migrate command
// reads it: the same file and environment, validated only for what the
// command uses, so the init container needs no PKCS#11 token, TLS
// certificates or other server secrets.
type migrateConfig Config

// Validate implements config.Validator.
func (c *migrateConfig) Validate() error {
	if err := c.Common.Validate(); err != nil {
		return err
	}
	if c.Database.URL == "" {
		return errors.New("database.url is required")
	}
	if c.Database.MigrationsDir == "" {
		return errors.New("database.migrations_dir is required")
	}
	return nil
}

// runMigrate implements `controlplane migrate [-config file]`.
func runMigrate(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout io.Writer) error {
	path, err := app.ConfigPath(component+" "+migrateCommand, args, lookupEnv)
	if err != nil {
		return err
	}
	cfg := defaultConfig()
	if err := config.Load(path, config.EnvPrefix, lookupEnv, (*migrateConfig)(cfg)); err != nil {
		return fmt.Errorf("%s %s: %w", component, migrateCommand, err)
	}
	a, err := app.New(component, cfg.Common, telemetry.BuildInfo{Version: version, Revision: revision}, stdout)
	if err != nil {
		return err
	}
	db := cfg.Database
	db.Migrate = true
	migs, err := knownMigrations(db, a)
	if err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, db.URL)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer pool.Close()
	return migrateSchema(ctx, db, migs, pool, a)
}
