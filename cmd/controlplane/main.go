// Command controlplane is the ZeroRay control plane, deployed in the
// management network: configuration, JSON logging, metrics, health,
// automatic schema migrations (NFR-OPS-01), the optional PKCS#11 master key
// (FR-CRT-04), the Admin API on the TLS 1.3 API listener (IF-1), the edge
// link to every data plane replica with the Edge API (IF-2), configuration
// distribution and the singleton jobs (WS1).
//
// Areas implemented by other workstreams (identity, policies, audit,
// certificates) answer 501 until their implementations are plugged in;
// admin authentication fails closed until WS2 provides it.
//
// The release build uses cgo and -tags pkcs11; without the tag the binary
// still builds but refuses key_provider.type pkcs11.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit/siem"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/jobs"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/controlplane/identity"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/controlplane/policy"
	"github.com/zerorayhq/zeroray/internal/platform/app"
	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/health"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/migrate"
	"github.com/zerorayhq/zeroray/internal/platform/telemetry"
)

const component = "controlplane"

// Set with -ldflags "-X main.version=... -X main.revision=...".
var (
	version  = "dev"
	revision = "unknown"
)

// Config is the control plane configuration.
type Config struct {
	config.Common `yaml:",inline"`
	// Server is the admin UI and Admin API listener (section 4.1).
	Server      config.Server `yaml:"server"`
	Database    Database      `yaml:"database"`
	KeyProvider KeyProvider   `yaml:"key_provider"`
	// BaseDomain is the domain under which the portal, the tunnel endpoint
	// and application hostnames live (section 5.4), for example
	// access.example.com.
	BaseDomain string `yaml:"base_domain"`
	// Replica names this control plane replica; empty means the host name.
	Replica  string    `yaml:"replica"`
	EdgeLink EdgeLink  `yaml:"edge_link"`
	PKI      PKIConfig `yaml:"pki"`
	// Identity configures WS2 (sessions, logins, the break-glass token);
	// it runs with key_provider pkcs11.
	Identity identity.Config `yaml:"identity"`
	// Policy configures WS3's policy engine: the GeoIP country database
	// for country rules (section 5.3, ADR-0032).
	Policy policy.FileConfig `yaml:"policy"`
	// UpstreamTrust configures what rays trust for upstream HTTPS
	// targets beyond the settings' bundle (FR-ACC-07).
	UpstreamTrust UpstreamTrust `yaml:"upstream_trust"`
	// Recordings configures WS9's recording store (section 5.12, ADR-0034);
	// without object storage no recording can be stored.
	Recordings Recordings `yaml:"recordings"`
	// SIEM tunes WS9's SIEM export (FR-AUD-04, ADR-0037).
	SIEM SIEM `yaml:"siem"`
	// Audit tunes WS9's audit store jobs (FR-AUD-03, ADR-0033).
	Audit Audit `yaml:"audit"`
}

// Bounds of audit.checkpoint_interval.
const (
	minCheckpointInterval = time.Minute
	maxCheckpointInterval = 24 * time.Hour
)

// Audit tunes the audit store's background jobs of this replica.
type Audit struct {
	// CheckpointInterval is how often the replica writes a signed audit
	// checkpoint (system.checkpoint, ADR-0033), which the SIEM export sends
	// to every destination. 0 means the default of one hour; otherwise it
	// is between 1m and 24h (docs/operations/siem.md).
	CheckpointInterval time.Duration `yaml:"checkpoint_interval"`
}

func (a Audit) validate() error {
	if a.CheckpointInterval == 0 {
		return nil
	}
	if a.CheckpointInterval < minCheckpointInterval || a.CheckpointInterval > maxCheckpointInterval {
		return fmt.Errorf("audit.checkpoint_interval %s is not between %s and %s", a.CheckpointInterval, minCheckpointInterval, maxCheckpointInterval)
	}
	return nil
}

// SIEM tunes the SIEM export of this replica.
type SIEM struct {
	// LockSessions is the number of database connections, beyond the
	// database pool, that hold the export locks: one per destination this
	// replica exports, so it bounds the destinations one replica exports
	// at a time. 0 means the default of 8 (docs/operations/siem.md).
	LockSessions int `yaml:"lock_sessions"`
}

// UpstreamTrust configures the private ACME root (FR-CRT-03).
type UpstreamTrust struct {
	// PrivateCAFile is a PEM file with the private ACME root certificate
	// (the deployment's step-ca root). Its certificates head every trust
	// bundle in the signed ray configuration: the group-wide one and
	// every per-application bundle. Read at start; empty means none.
	PrivateCAFile string `yaml:"private_ca_file"`
}

// privateRoots reads the private ACME root file, if configured.
func (u UpstreamTrust) privateRoots() ([][]byte, error) {
	if u.PrivateCAFile == "" {
		return nil, nil
	}
	b, err := os.ReadFile(u.PrivateCAFile)
	if err != nil {
		return nil, fmt.Errorf("upstream_trust.private_ca_file: %w", err)
	}
	certs, err := configdist.ParseCertificates(string(b))
	if err != nil {
		return nil, fmt.Errorf("upstream_trust.private_ca_file: %w", err)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("upstream_trust.private_ca_file: no certificate in %s", u.PrivateCAFile)
	}
	return certs, nil
}

// PKIConfig configures WS11's certificate authority, which runs when
// key_provider.type is pkcs11: its CA and signer keys live in the same
// token as the master key (FR-CRT-04).
type PKIConfig struct {
	// TunnelEndpoints are returned to enrolling rays (IF-4); empty
	// means tunnel.<base_domain>:443.
	TunnelEndpoints []string `yaml:"tunnel_endpoints"`
	// KubernetesSecrets are "<namespace>/<name>" TLS secrets imported as
	// server certificates and kept current.
	KubernetesSecrets []string `yaml:"kubernetes_secrets"`
	// ACME configures WS11's ACME client for certificates with the acme
	// source (FR-CRT-01..03, ADR-0045). The directory URL is a setting of
	// each certificate; a private directory such as the chart's step-ca
	// (ADR-0056) is trusted through upstream_trust.private_ca_file.
	ACME ACMEConfig `yaml:"acme"`
}

// ACMEConfig configures the ACME client and its DNS-01 providers
// (ADR-0045 decision 7).
type ACMEConfig struct {
	// DNSPropagationDelay is waited once per order after its DNS-01 records are
	// presented, for providers that do not report propagation; zero means none.
	DNSPropagationDelay time.Duration `yaml:"dns_propagation_delay"`
	// DNSProviders are the DNS-01 providers by the name certificates
	// select them with (acme.dns_provider). The built-in provider is
	// "google-cloud-dns" (section 5.14); other names are refused.
	DNSProviders map[string]DNSProviderConfig `yaml:"dns_providers"`
}

// DNSProviderConfig configures one DNS-01 provider; for
// "google-cloud-dns" the Cloud DNS managed zone of the base domain.
type DNSProviderConfig struct {
	Project     string `yaml:"project"`
	ManagedZone string `yaml:"managed_zone"`
	// CredentialsFile is a service account key file; empty means
	// Application Default Credentials (workload identity).
	CredentialsFile string `yaml:"credentials_file"`
}

// EdgeLink configures the link to the data plane replicas (section 5.4,
// ADR-0003). Without targets no link is opened.
type EdgeLink struct {
	// Targets are host:port entries (port 8443 when omitted); a name that
	// resolves to several addresses, such as a headless service, yields one
	// link per replica.
	Targets []string `yaml:"targets"`
	// CertFile and KeyFile are the replica's internal CA certificate
	// (spiffe://zeroray/controlplane/<replica>) and key, reloaded on
	// change; CAFile is the internal CA bundle the data plane chain must
	// verify against. All three may be omitted with key_provider pkcs11:
	// the built-in CA then issues the replica certificate, and replicas
	// that have not joined are admitted on the link (ADR-0003 decision 3).
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	CAFile   string `yaml:"ca_file"`
}

// Database configures PostgreSQL.
type Database struct {
	// URL is the PostgreSQL connection URL of the runtime role; supply it
	// with ZERORAY_DATABASE_URL_FILE. Empty disables the database
	// (skeleton and tests only). The runtime role has no UPDATE or DELETE on
	// the audit tables (FR-AUD-03, ADR-0006).
	URL string `yaml:"url" zeroray:"secret"`
	// MigrationsURL is the connection URL of the migration role, which owns
	// the schema; supply it with ZERORAY_DATABASE_MIGRATIONS_URL_FILE.
	// Empty means URL is used for migrations too (development only).
	MigrationsURL string `yaml:"migrations_url" zeroray:"secret"`
	// MigrationsDir holds SEQUENCE.md and the workstream folders.
	MigrationsDir string `yaml:"migrations_dir"`
	// Migrate applies pending migrations at startup.
	Migrate bool `yaml:"migrate"`
}

// LogValue implements slog.LogValuer; connection URLs carry passwords and
// are never logged.
func (d Database) LogValue() slog.Value { return config.LogValue(d) }

// LogValue implements slog.LogValuer, so logging the whole configuration
// redacts every secret in it (NFR-SEC-04).
func (c *Config) LogValue() slog.Value { return config.LogValue(c) }

// KeyProvider selects where the master key lives.
type KeyProvider struct {
	// Type is "none" (skeleton only) or "pkcs11".
	Type   string                `yaml:"type"`
	PKCS11 envelope.PKCS11Config `yaml:"pkcs11"`
}

// Validate implements config.Validator.
func (c *Config) Validate() error {
	if err := c.Common.Validate(); err != nil {
		return err
	}
	if err := c.Server.Validate("server"); err != nil {
		return err
	}
	if c.Database.URL != "" && c.Database.Migrate && c.Database.MigrationsDir == "" {
		return errors.New("database.migrations_dir is required when database.migrate is true")
	}
	if c.Database.MigrationsURL != "" && c.Database.URL == "" {
		return errors.New("database.migrations_url requires database.url")
	}
	if len(c.EdgeLink.Targets) > 0 {
		files := c.EdgeLink.CertFile != "" || c.EdgeLink.KeyFile != "" || c.EdgeLink.CAFile != ""
		allFiles := c.EdgeLink.CertFile != "" && c.EdgeLink.KeyFile != "" && c.EdgeLink.CAFile != ""
		if files && !allFiles {
			return errors.New("edge_link: cert_file, key_file and ca_file must be set together")
		}
		if !files && c.KeyProvider.Type != "pkcs11" {
			return errors.New("edge_link: cert_file, key_file and ca_file are required with targets unless key_provider.type is pkcs11")
		}
		if c.Database.URL == "" {
			return errors.New("edge_link requires database.url")
		}
	}
	if err := c.Identity.Validate(); err != nil {
		return err
	}
	if c.SIEM.LockSessions < 0 || c.SIEM.LockSessions > siem.MaxLockSessions {
		return fmt.Errorf("siem.lock_sessions %d is not between 0 and %d", c.SIEM.LockSessions, siem.MaxLockSessions)
	}
	if err := c.Audit.validate(); err != nil {
		return err
	}
	if err := c.Recordings.validate(c.KeyProvider.Type); err != nil {
		return err
	}
	switch c.KeyProvider.Type {
	case "", "none":
	case "pkcs11":
		if err := c.KeyProvider.PKCS11.Validate(); err != nil {
			return fmt.Errorf("key_provider: %w", err)
		}
	default:
		return fmt.Errorf("key_provider.type %q is not none or pkcs11", c.KeyProvider.Type)
	}
	return nil
}

// minPoolConns is the smallest database pool the control plane runs with.
const minPoolConns = 16

// pkcs11CheckInterval bounds how often readiness queries the PKCS#11 token.
const pkcs11CheckInterval = 15 * time.Second

func defaultConfig() *Config {
	return &Config{
		Common:   config.DefaultCommon(),
		Database: Database{MigrationsDir: "db/migrations", Migrate: true},
	}
}

func main() {
	// No core dumps and no ptrace or /proc/<pid>/mem access by the same
	// user: the in-process PKCS#11 token's state is part of this process's
	// memory (ADR-0071).
	if err := pki.HardenProcessMemory(); err != nil {
		fmt.Fprintln(os.Stderr, "warning:", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.LookupEnv, os.Stdout, nil); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout io.Writer, onReady func(map[string]net.Addr)) error {
	if len(args) >= 2 && args[0] == pkiCommand {
		if run, ok := pkiSubcommands[args[1]]; ok {
			return run(ctx, args[2:], lookupEnv, stdout)
		}
	}
	if len(args) >= 2 && args[0] == auditCommand && args[1] == verifyAnchorsCommand {
		return runVerifyAnchors(ctx, args[2:], lookupEnv, os.Stdin, stdout)
	}
	if len(args) >= 1 && args[0] == migrateCommand {
		return runMigrate(ctx, args[1:], lookupEnv, stdout)
	}
	args, healthcheck := app.SplitHealthcheck(args)
	path, err := app.ConfigPath(component, args, lookupEnv)
	if err != nil {
		return err
	}
	cfg := defaultConfig()
	if err := config.Load(path, config.EnvPrefix, lookupEnv, cfg); err != nil {
		return err
	}
	if healthcheck {
		return app.Probe(ctx, cfg.Observability)
	}
	a, err := app.New(component, cfg.Common, telemetry.BuildInfo{Version: version, Revision: revision}, stdout)
	if err != nil {
		return err
	}

	if cfg.Policy.GeoIPDatabase != "" && (cfg.KeyProvider.Type != "pkcs11" || cfg.Database.URL == "") {
		a.Logger.Warn("policy.geoip_database is ignored: the policy engine runs only with database.url and key_provider.type pkcs11")
	}

	var env *envelope.Envelope
	var tok token
	if cfg.KeyProvider.Type == "pkcs11" {
		// The master key is created at the first start of an installation
		// (ADR-0025), never once the installation has its marker.
		e, kp, err := openMasterKey(ctx, cfg)
		if err != nil {
			return err
		}
		defer func() { _ = kp.Close() }()
		env = e
		// The CA and signer keys share the token and the process-wide
		// PKCS#11 state; the key store closes before the master key
		// provider (deferred calls run in reverse).
		ks, err := pki.NewPKCS11KeyStore(cfg.KeyProvider.PKCS11)
		if err != nil {
			return err
		}
		defer func() { _ = ks.Close() }()
		tok = newToken(kp, ks)
		// At most one token operation per 15 seconds, however often probes
		// and scrapes arrive (ADR-0008, api/spec/observability.md 2.2).
		a.Health.Register("pkcs11", health.Cached(func(ctx context.Context) error {
			_, err := env.NewDataKey(ctx)
			return err
		}, pkcs11CheckInterval))
	}

	api := app.NotImplemented(component)
	var background []func(context.Context)
	var verdicts http.Handler
	var clientCAs *webhookClientCAs
	// WS10's metric set of the control plane (api/spec/observability.md
	// 3.4, ADR-0030).
	cpm := newControlPlaneMetrics(a.Metrics)
	if cfg.Database.URL != "" {
		pcfg, err := pgxpool.ParseConfig(cfg.Database.URL)
		if err != nil {
			return fmt.Errorf("database: %w", err)
		}
		// The notification listener, every singleton job (which holds its
		// advisory lock connection while it queries) and snapshot builds
		// each need connections next to the API, so small hosts get more
		// than pgx's default of max(4, CPUs).
		if pcfg.MaxConns < minPoolConns {
			a.Logger.WarnContext(ctx, "database pool raised to the control plane minimum", "pool_max_conns", pcfg.MaxConns, "minimum", minPoolConns)
			pcfg.MaxConns = minPoolConns
		}
		pool, err := pgxpool.NewWithConfig(ctx, pcfg)
		if err != nil {
			return fmt.Errorf("database: %w", err)
		}
		defer pool.Close()
		known, err := knownMigrations(cfg.Database, a)
		if err != nil {
			return err
		}
		if cfg.Database.Migrate {
			if err := migrateSchema(ctx, cfg.Database, known, pool, a); err != nil {
				return err
			}
		}
		if env != nil {
			// From now on a missing master key is an error (ADR-0025).
			if err := store.MarkMasterKey(ctx, pool, cfg.KeyProvider.PKCS11.KeyLabel); err != nil {
				return err
			}
		}
		a.Health.Register("database", databaseCheck(pool, known))
		// Pool waits of the decision path are visible at scrape time (#409).
		cpm.DBPool.SetSource(func() metrics.PoolStats { return poolStats(pool.Stat()) })
		core, err := newCore(cfg, pool, env, tok, a.Logger, a.Metrics, cpm)
		if err != nil {
			return err
		}
		api = core.handler
		background = core.background
		verdicts, clientCAs = core.verdicts, core.clientCAs
		a.Health.Register("configuration", core.configReady)
		a.Health.Register("jobs", core.jobsReady)
	}

	var listeners []app.Listener
	if cfg.Server.ListenAddr != "" {
		// Admin browsers in the management network reach the admin UI and
		// Admin API here (section 4.1): server-authenticated TLS 1.3. The
		// Admin API keeps /api/, the admin UI every other path (ADR-0031),
		// WS3 the webhook verdict API, whose external systems may present a
		// client certificate (ADR-0041). The edge link to data planes is
		// dialed out, not listened on.
		tlsCfg, err := app.ServerTLS(config.TLS{CertFile: cfg.Server.TLS.CertFile, KeyFile: cfg.Server.TLS.KeyFile}, nil)
		if err != nil {
			return err
		}
		listeners = append(listeners, app.Listener{Name: "api", Addr: cfg.Server.ListenAddr, TLS: managementTLS(tlsCfg, clientCAs), Handler: instrumentHTTP(cpm, managementHandler(api, verdicts))})
	}
	bctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for _, run := range background {
		wg.Add(1)
		go func() { defer wg.Done(); run(bctx) }()
	}
	err = a.Run(ctx, listeners, cfg.Server.ShutdownTimeout, onReady)
	cancel()
	wg.Wait()
	return err
}

// migrateSchema applies pending migrations (NFR-OPS-01) with the migration
// role when database.migrations_url is set, otherwise with the runtime pool.
// knownMigrations loads the migrations of db.MigrationsDir, which the
// readiness check "database" requires to be applied. Without automatic
// migrations a missing directory is not an error (the operator applies
// them, and the check then only pings).
func knownMigrations(db Database, a *app.App) ([]migrate.Migration, error) {
	if db.MigrationsDir == "" {
		return nil, nil
	}
	migs, err := migrate.Load(os.DirFS(db.MigrationsDir))
	if err != nil && !db.Migrate {
		a.Logger.Warn("migrations not readable; the database readiness check does not verify them", "migrations_dir", db.MigrationsDir, "error", err)
		return nil, nil
	}
	return migs, err
}

func migrateSchema(ctx context.Context, db Database, migs []migrate.Migration, runtime *pgxpool.Pool, a *app.App) error {
	pool := runtime
	if db.MigrationsURL != "" {
		mp, err := pgxpool.New(ctx, db.MigrationsURL)
		if err != nil {
			return fmt.Errorf("database migrations: %w", err)
		}
		defer mp.Close()
		pool = mp
	}
	applied, err := (&migrate.Runner{Pool: pool, Logger: a.Logger}).Up(ctx, migs)
	if err != nil {
		return err
	}
	a.Logger.InfoContext(ctx, "schema migrations complete", "applied", len(applied), "known", len(migs))
	return nil
}

// masterKeyLock is the advisory lock key under which replicas decide
// whether to create the master key, so that two replicas starting together
// cannot create two keys with the same label.
var masterKeyLock = jobs.LockKey("pkcs11-master-key")

// openMasterKey opens the PKCS#11 master key. It creates the key when its
// label is missing only while the installation has no master key marker
// (store.MasterKeyKey), which the first start writes right after the
// migrations (ADR-0025). Otherwise a missing key is an error, so a wrong
// or re-initialized token cannot silently replace the master key. Without
// a database the key must exist.
func openMasterKey(ctx context.Context, cfg *Config) (*envelope.Envelope, envelope.ClosableKeyProvider, error) {
	if cfg.Database.URL == "" {
		return openExistingMasterKey(cfg.KeyProvider.PKCS11)
	}
	conn, err := pgx.Connect(ctx, cfg.Database.URL)
	if err != nil {
		return nil, nil, fmt.Errorf("database: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, masterKeyLock); err != nil {
		return nil, nil, fmt.Errorf("database: lock master key creation: %w", err)
	}
	// Closing the connection releases the lock as well.
	defer func() { _, _ = conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, masterKeyLock) }()
	marked, err := store.MasterKeyMarked(ctx, conn)
	if err != nil {
		return nil, nil, fmt.Errorf("database: %w", err)
	}
	if !marked {
		return pki.OpenMasterKey(cfg.KeyProvider.PKCS11)
	}
	// After a master key rotation the installation's current key is the
	// rotated one, not key_provider.pkcs11.key_label, which may even be
	// retired (ADR-0046); older keys stay usable for unwrapping.
	pcfg := cfg.KeyProvider.PKCS11
	label, err := pki.CurrentMasterKeyLabel(ctx, conn)
	if err != nil {
		return nil, nil, fmt.Errorf("database: current master key: %w", err)
	}
	if label != "" {
		pcfg.KeyLabel = label
	}
	e, kp, err := openExistingMasterKey(pcfg)
	if err != nil {
		return nil, nil, fmt.Errorf("this installation already has master key %q, so it is not created again; check key_provider.pkcs11: %w", pcfg.KeyLabel, err)
	}
	return e, kp, nil
}

func openExistingMasterKey(cfg envelope.PKCS11Config) (*envelope.Envelope, envelope.ClosableKeyProvider, error) {
	p, err := envelope.NewPKCS11Provider(cfg)
	if err != nil {
		return nil, nil, err
	}
	e, err := envelope.New(p)
	if err != nil {
		_ = p.Close()
		return nil, nil, err
	}
	return e, p, nil
}
