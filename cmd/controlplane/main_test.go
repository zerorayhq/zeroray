package main

import (
	"context"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// TestSkeleton covers the WS0 acceptance criterion for skeleton binaries.
func TestSkeleton(t *testing.T) {
	apptest.CheckSkeleton(t, apptest.Start(t, run, nil), component)
}

// TestMigratesAtStartup covers NFR-OPS-01: the control plane applies the
// repository migrations automatically and reports the database in /readyz.
func TestMigratesAtStartup(t *testing.T) {
	dsn := pgtest.Start(t)
	env := map[string]string{
		"ZERORAY_DATABASE_URL":            dsn,
		"ZERORAY_DATABASE_MIGRATIONS_DIR": "../../db/migrations",
	}
	p := apptest.Start(t, run, env)
	waitReady(t, p, `"database":"ok"`)
	if _, body := p.Get(t, "observability", "/metrics"); !strings.Contains(body, `zeroray_controlplane_ready{check="database"} 1`) {
		t.Fatalf("ready gauge missing:\n%.2000s", body)
	}
	if strings.Contains(p.Logs.String(), "test-only") {
		t.Fatal("database password written to the log")
	}
	if err := p.Stop(); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var n int
	if err := conn.QueryRow(context.Background(), "SELECT count(*) FROM schema_migrations WHERE version = 1").Scan(&n); err != nil || n != 1 {
		t.Fatalf("baseline migration not recorded: %d %v", n, err)
	}
	// A second start (another replica, or a restart) applies nothing.
	p2 := apptest.Start(t, run, env)
	if err := p2.Stop(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p2.Logs.String(), `"applied":0`) {
		t.Fatalf("restart re-applied migrations:\n%s", p2.Logs.String())
	}
}

// TestSeparateMigrationRole covers NFR-OPS-01 and FR-AUD-03: migrations run
// with database.migrations_url while the runtime pool uses a role that cannot
// change the schema.
func TestSeparateMigrationRole(t *testing.T) {
	dsn := pgtest.Start(t)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "CREATE ROLE zeroray_app LOGIN PASSWORD 'test-only-app' NOSUPERUSER NOCREATEDB NOCREATEROLE"); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close(ctx)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("zeroray_app", "test-only-app")
	runtimeDSN := u.String()

	// The runtime role alone cannot create the schema.
	err = run(t.Context(), nil, apptest.Env(map[string]string{
		"ZERORAY_DATABASE_URL":            runtimeDSN,
		"ZERORAY_DATABASE_MIGRATIONS_DIR": "../../db/migrations",
	}), &apptest.SyncBuffer{}, nil)
	if err == nil {
		t.Fatal("migrations succeeded with the runtime role")
	}

	p := apptest.Start(t, run, map[string]string{
		"ZERORAY_DATABASE_URL":            runtimeDSN,
		"ZERORAY_DATABASE_MIGRATIONS_URL": dsn,
		"ZERORAY_DATABASE_MIGRATIONS_DIR": "../../db/migrations",
	})
	waitReady(t, p, `"database":"ok"`)
	if err := p.Stop(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(p.Logs.String(), "test-only") {
		t.Fatal("database password written to the log")
	}
}

// TestMigrateCommand covers NFR-OPS-01 (issue #130): `controlplane migrate`
// applies the migrations and exits, so the chart can run it without a
// startup probe deadline; it needs only the database settings.
func TestMigrateCommand(t *testing.T) {
	dsn := pgtest.Start(t)
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.yaml")
	// The server would refuse this file (PKCS#11 without a PIN); the
	// migrate command does not use the key provider.
	cfgYAML := "database:\n  migrations_dir: ../../db/migrations\n  migrate: true\n" +
		"key_provider:\n  type: pkcs11\n  pkcs11:\n    module_path: /nonexistent.so\n    token_label: t\n    key_label: k\n"
	if err := os.WriteFile(cfgFile, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	urlFile := filepath.Join(dir, "migrations-url")
	if err := os.WriteFile(urlFile, []byte(dsn+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Only the migration role's URL, as in the chart's init container.
	env := apptest.Env(map[string]string{"ZERORAY_DATABASE_MIGRATIONS_URL_FILE": urlFile})
	var out apptest.SyncBuffer
	if err := run(t.Context(), []string{"migrate", "-config", cfgFile}, env, &out, nil); err != nil {
		t.Fatalf("migrate: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "schema migrations complete") || strings.Contains(out.String(), "test-only") {
		t.Fatalf("unexpected log:\n%s", out.String())
	}
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var n int
	if err := conn.QueryRow(context.Background(), "SELECT count(*) FROM schema_migrations").Scan(&n); err != nil || n == 0 {
		t.Fatalf("no migration recorded: %d %v", n, err)
	}
	if err := run(t.Context(), []string{"migrate"}, apptest.Env(nil), &out, nil); err == nil || !strings.Contains(err.Error(), "database.migrations_url") {
		t.Fatalf("migrate without a database: %v", err)
	}

	// database.migrate false turns off only the server's automatic run: the
	// operator applies the migrations out of band with this command, so it
	// still applies them (here on a fresh database).
	fresh := pgtest.Start(t)
	off := filepath.Join(dir, "off.yaml")
	if err := os.WriteFile(off, []byte("database:\n  migrations_dir: ../../db/migrations\n  migrate: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var offOut apptest.SyncBuffer
	offEnv := apptest.Env(map[string]string{"ZERORAY_DATABASE_MIGRATIONS_URL": fresh})
	if err := run(t.Context(), []string{"migrate", "-config", off}, offEnv, &offOut, nil); err != nil {
		t.Fatalf("migrate with database.migrate false: %v\n%s", err, offOut.String())
	}
	fconn, err := pgx.Connect(context.Background(), fresh)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fconn.Close(context.Background()) }()
	if err := fconn.QueryRow(context.Background(), "SELECT count(*) FROM schema_migrations").Scan(&n); err != nil || n == 0 {
		t.Fatalf("database.migrate false: no migration recorded: %d %v", n, err)
	}
}

func TestConfigValidation(t *testing.T) {
	cases := map[string]map[string]string{
		"migrations url without url": {"ZERORAY_DATABASE_MIGRATIONS_URL": "postgres://x"},
		"unknown key provider":       {"ZERORAY_KEY_PROVIDER_TYPE": "vault"},
		"incomplete pkcs11":          {"ZERORAY_KEY_PROVIDER_TYPE": "pkcs11", "ZERORAY_KEY_PROVIDER_PKCS11_MODULE_PATH": "/x.so"},
		"listener without certs":     {"ZERORAY_SERVER_LISTEN_ADDR": ":0"},
	}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			if err := run(t.Context(), nil, apptest.Env(env), &apptest.SyncBuffer{}, nil); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// TestPKCS11RequiresBuildTag checks that a binary built without the pkcs11
// tag refuses a PKCS#11 key provider instead of silently running without one
// (FR-CRT-04).
func TestPKCS11RequiresBuildTag(t *testing.T) {
	if envelope.PKCS11Available {
		t.Skip("built with the pkcs11 tag")
	}
	err := run(t.Context(), nil, apptest.Env(map[string]string{
		"ZERORAY_KEY_PROVIDER_TYPE":               "pkcs11",
		"ZERORAY_KEY_PROVIDER_PKCS11_MODULE_PATH": "/usr/lib/softhsm/libsofthsm2.so",
		"ZERORAY_KEY_PROVIDER_PKCS11_TOKEN_LABEL": "t",
		"ZERORAY_KEY_PROVIDER_PKCS11_PIN":         "unused",
		"ZERORAY_KEY_PROVIDER_PKCS11_KEY_LABEL":   "k",
	}), &apptest.SyncBuffer{}, nil)
	if err == nil || !strings.Contains(err.Error(), "not built in") {
		t.Fatalf("got %v", err)
	}
}

// TestPINRejectedInConfigFile covers NFR-SEC-04 and FR-CRT-04: the PKCS#11
// PIN is accepted only from the environment or a _FILE secret, never from
// the configuration file.
func TestPINRejectedInConfigFile(t *testing.T) {
	// A distinctive PIN, so the random digits of the temporary directory
	// path in the error message cannot match it by chance.
	const pin = "pin-9f3c-not-in-paths"
	path := filepath.Join(t.TempDir(), "controlplane.yaml")
	if err := os.WriteFile(path, []byte("key_provider:\n  type: pkcs11\n  pkcs11:\n    module_path: /x.so\n    token_label: t\n    key_label: k\n    pin: \""+pin+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := run(t.Context(), []string{"-config", path}, apptest.Env(nil), &apptest.SyncBuffer{}, nil)
	if err == nil || !strings.Contains(err.Error(), "ZERORAY_KEY_PROVIDER_PKCS11_PIN") {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), pin) {
		t.Fatal("error message repeats the PIN")
	}
}

// TestConfigLogValueRedacts covers NFR-SEC-04: logging the whole control
// plane configuration prints neither database URLs nor the PKCS#11 PIN.
func TestConfigLogValueRedacts(t *testing.T) {
	cfg := defaultConfig()
	cfg.Database.URL = "postgres://app:s3cr3t-value@db/zeroray"
	cfg.Database.MigrationsURL = "postgres://owner:s3cr3t-value@db/zeroray"
	cfg.KeyProvider.PKCS11.PIN = "s3cr3t-value"
	var buf strings.Builder
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("config", "config", cfg, "database", cfg.Database, "pkcs11", cfg.KeyProvider.PKCS11)
	if strings.Contains(buf.String(), "s3cr3t-value") {
		t.Fatalf("secret leaked: %s", buf.String())
	}
	if !strings.Contains(buf.String(), `"migrations_dir":"db/migrations"`) {
		t.Fatalf("non-secret field missing: %s", buf.String())
	}
}

// TestPolicyConfigSection proves that the policy section of the
// configuration file and its environment override reach the policy engine
// settings (FR-POL-02 country rule, section 5.3, ADR-0032).
func TestPolicyConfigSection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controlplane.yaml")
	if err := os.WriteFile(path, []byte("policy:\n  geoip_database: /var/lib/geoip/file.mmdb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := defaultConfig()
	if err := config.Load(path, config.EnvPrefix, apptest.Env(nil), cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.GeoIPDatabase != "/var/lib/geoip/file.mmdb" {
		t.Fatalf("geoip_database %q", cfg.Policy.GeoIPDatabase)
	}
	cfg = defaultConfig()
	if err := config.Load(path, config.EnvPrefix, apptest.Env(map[string]string{"ZERORAY_POLICY_GEOIP_DATABASE": "/other.mmdb"}), cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.GeoIPDatabase != "/other.mmdb" {
		t.Fatalf("environment override %q", cfg.Policy.GeoIPDatabase)
	}
}

// TestAuditCheckpointIntervalConfig_FR_AUD_03 proves that
// audit.checkpoint_interval and its environment override reach the audit
// store's checkpoint job, that leaving it out keeps the default of one hour,
// and that values outside 1m to 24h are refused (FR-AUD-03, ADR-0033).
func TestAuditCheckpointIntervalConfig_FR_AUD_03(t *testing.T) {
	load := func(t *testing.T, file string, env map[string]string) (*Config, error) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "controlplane.yaml")
		if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := defaultConfig()
		return cfg, config.Load(path, config.EnvPrefix, apptest.Env(env), cfg)
	}
	ok := map[string]struct {
		file string
		env  map[string]string
		want time.Duration
	}{
		"default":              {file: "{}\n", want: 0},
		"file":                 {file: "audit:\n  checkpoint_interval: 2m\n", want: 2 * time.Minute},
		"minimum":              {file: "audit:\n  checkpoint_interval: 1m\n", want: time.Minute},
		"maximum":              {file: "audit:\n  checkpoint_interval: 24h\n", want: 24 * time.Hour},
		"environment override": {file: "audit:\n  checkpoint_interval: 2m\n", env: map[string]string{"ZERORAY_AUDIT_CHECKPOINT_INTERVAL": "15m"}, want: 15 * time.Minute},
	}
	for name, c := range ok {
		t.Run(name, func(t *testing.T) {
			cfg, err := load(t, c.file, c.env)
			if err != nil {
				t.Fatal(err)
			}
			if got := checkpointInterval(cfg); got != c.want {
				t.Fatalf("checkpoint interval %s, want %s", got, c.want)
			}
		})
	}
	if checkpointInterval(nil) != 0 {
		t.Fatal("no configuration must mean the audit store's default")
	}
	refused := map[string]string{
		"below minimum": "audit:\n  checkpoint_interval: 59s\n",
		"above maximum": "audit:\n  checkpoint_interval: 25h\n",
		"negative":      "audit:\n  checkpoint_interval: -5m\n",
	}
	for name, file := range refused {
		t.Run(name, func(t *testing.T) {
			if _, err := load(t, file, nil); err == nil || !strings.Contains(err.Error(), "checkpoint_interval") {
				t.Fatalf("got %v, want an error naming audit.checkpoint_interval", err)
			}
		})
	}
	if _, err := load(t, "audit:\n  checkpoint_interval: hourly\n", nil); err == nil {
		t.Fatal("accepted a checkpoint interval that is not a duration")
	}
}
