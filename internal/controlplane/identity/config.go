package identity

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	platformmetrics "github.com/zerorayhq/zeroray/internal/platform/metrics"
)

// Defaults from section 5.2. The idle timeout and absolute lifetime are
// read from the system settings (WS1) at every use; these values apply
// when the settings leave them unset.
const (
	DefaultIdleTimeout      = 30 * time.Minute
	DefaultAbsoluteLifetime = 10 * time.Hour
	DefaultRefreshInterval  = 15 * time.Minute
	DefaultLoginTTL         = 10 * time.Minute
	DefaultSweepInterval    = 10 * time.Second
	DefaultLoginRatePerMin  = 30
)

// Config is the identity service configuration. WS1 embeds it in the
// control plane configuration under the key `identity`, so every field is
// also settable as ZERORAY_IDENTITY_<FIELD> (ADR-0006 decision 2).
type Config struct {
	// PortalURL is the portal origin, for example https://portal.example.com.
	// The OIDC redirect URI is PortalURL + /api/portal/v1/auth/callback
	// (IF-6, ADR-0005). Empty derives https://portal.<base_domain> from the
	// system settings.
	PortalURL string `yaml:"portal_url"`
	// RefreshInterval is how often a session's claims are refreshed with its
	// refresh token (section 5.2: 15 minutes).
	RefreshInterval time.Duration `yaml:"refresh_interval"`
	// LoginTTL bounds a pending login transaction.
	LoginTTL time.Duration `yaml:"login_ttl"`
	// SweepInterval is how often expired sessions are ended. Timeouts end a
	// session at most this long after the limit (WS2 criterion: 30 seconds).
	SweepInterval time.Duration `yaml:"sweep_interval"`
	// LoginRatePerMinute limits StartLogin and CompleteLogin per client IP
	// and replica (section 8.3).
	LoginRatePerMinute int `yaml:"login_rate_per_minute"`
	// BreakGlassToken is the bootstrap bearer token for the Admin API with
	// the System Administrator role, for automation before any IdP or API
	// token exists (issue #31). Empty disables it. Every use is audited.
	// It is never read from the configuration file; supply it through the
	// environment (ZERORAY_IDENTITY_BREAK_GLASS_TOKEN or, preferably, the
	// _FILE variant).
	BreakGlassToken string `yaml:"break_glass_token" zeroray:"env-only"`
	// AdminURL is the origin of the admin UI and Admin API, for example
	// https://admin.example.com. The admin OIDC redirect URI is AdminURL +
	// /api/admin/v1/auth/callback (ADR-0044). Empty disables admin login
	// through OIDC; API tokens and the break-glass account keep working.
	AdminURL string `yaml:"admin_url"`
	// BreakGlassUsername is the user name of the local break-glass System
	// Administrator account (section 5.2). Empty means "breakglass".
	BreakGlassUsername string `yaml:"break_glass_username"`
	// BreakGlassPasswordHash is the account's Argon2id password hash in
	// PHC string format ($argon2id$v=19$m=...,t=...,p=...$salt$hash). The
	// account exists only when this and BreakGlassTOTPSecret are set; it
	// can log in only while the setting break_glass.enabled is true.
	BreakGlassPasswordHash string `yaml:"break_glass_password_hash" zeroray:"env-only"`
	// BreakGlassTOTPSecret is the account's RFC 6238 TOTP secret, base32
	// (at least 128 bits).
	BreakGlassTOTPSecret string `yaml:"break_glass_totp_secret" zeroray:"env-only"`
	// AllowInsecureIssuers accepts http:// issuer URLs. Development only:
	// the make dev Keycloak listens on plain HTTP.
	AllowInsecureIssuers bool `yaml:"allow_insecure_issuers"`
}

// MinBreakGlassTokenLength is the minimum length of a configured break-glass
// token: 32 characters, so that it carries at least the strength of a
// 128-bit random value in base64.
const MinBreakGlassTokenLength = 32

// withDefaults returns c with zero values replaced by defaults.
func (c Config) withDefaults() Config {
	if c.RefreshInterval == 0 {
		c.RefreshInterval = DefaultRefreshInterval
	}
	if c.LoginTTL == 0 {
		c.LoginTTL = DefaultLoginTTL
	}
	if c.SweepInterval == 0 {
		c.SweepInterval = DefaultSweepInterval
	}
	if c.LoginRatePerMinute == 0 {
		c.LoginRatePerMinute = DefaultLoginRatePerMin
	}
	return c
}

// Validate checks the configuration.
func (c Config) Validate() error {
	if c.PortalURL != "" {
		u, err := url.Parse(c.PortalURL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.Path != "" && u.Path != "/" {
			return fmt.Errorf("identity.portal_url must be an origin such as https://portal.example.com")
		}
		if u.Scheme == "http" && !c.AllowInsecureIssuers {
			return errors.New("identity.portal_url must use https (http needs allow_insecure_issuers, development only)")
		}
	}
	if c.RefreshInterval < 0 || c.LoginTTL < 0 || c.SweepInterval < 0 || c.LoginRatePerMinute < 0 {
		return errors.New("identity: durations and rates must not be negative")
	}
	if c.SweepInterval > 30*time.Second {
		return errors.New("identity.sweep_interval must be at most 30s (sessions must end within 30 seconds of their limit)")
	}
	if c.BreakGlassToken != "" && len(c.BreakGlassToken) < MinBreakGlassTokenLength {
		return fmt.Errorf("identity.break_glass_token must have at least %d characters", MinBreakGlassTokenLength)
	}
	if c.AdminURL != "" {
		u, err := url.Parse(c.AdminURL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.Path != "" && u.Path != "/" ||
			u.RawQuery != "" || u.User != nil {
			return errors.New("identity.admin_url must be an origin such as https://admin.example.com")
		}
		if u.Scheme == "http" && !c.AllowInsecureIssuers {
			return errors.New("identity.admin_url must use https (http needs allow_insecure_issuers, development only)")
		}
	}
	if (c.BreakGlassPasswordHash == "") != (c.BreakGlassTOTPSecret == "") {
		return errors.New("identity: break_glass_password_hash and break_glass_totp_secret must be set together")
	}
	if c.BreakGlassPasswordHash != "" {
		if _, err := parseArgon2id(c.BreakGlassPasswordHash); err != nil {
			return fmt.Errorf("identity.break_glass_password_hash: %w", err)
		}
		if _, err := decodeTOTPSecret(c.BreakGlassTOTPSecret); err != nil {
			return fmt.Errorf("identity.break_glass_totp_secret: %w", err)
		}
	}
	return nil
}

// LogValue renders the configuration with the break-glass token redacted.
func (c Config) LogValue() slog.Value { return config.LogValue(c) }

// Deps are the collaborators of the identity service. DB, Envelope, Audit,
// Revoker and Settings are required.
type Deps struct {
	// DB is the runtime pool (role zeroray_app).
	DB *pgxpool.Pool
	// Envelope seals client secrets, refresh tokens and PKCE verifiers with
	// the master key from WS11 (NFR-SEC-04).
	Envelope *envelope.Envelope
	// Audit receives IF-8 events (WS9).
	Audit contracts.AuditSink
	// Revoker revokes the grants of ended sessions (WS3).
	Revoker contracts.GrantRevoker
	// Settings supplies the base domain and the session timeouts (WS1).
	Settings contracts.SettingsReader
	// Applications supplies the application hostnames allowed as login
	// return URLs (WS1, section 8.3). Nil allows only the portal.
	Applications contracts.ApplicationReader
	// Notifier announces identity provider changes (WS1). Optional.
	Notifier contracts.RevisionNotifier
	// Logger receives structured logs; nil discards them.
	Logger *slog.Logger
	// HTTPClient calls the identity providers; nil uses a client with a
	// 15-second timeout.
	HTTPClient *http.Client
	// Now returns the current time; nil uses time.Now. Tests set it.
	Now func() time.Time
	// Metrics is the control plane metric set (internal/platform/metrics);
	// the service counts sign-ins in it (observability.md section 3.4).
	// Nil counts nothing.
	Metrics *platformmetrics.ControlPlane
}

func (d Deps) validate() error {
	switch {
	case d.DB == nil:
		return errors.New("identity: Deps.DB is required")
	case d.Envelope == nil:
		return errors.New("identity: Deps.Envelope is required")
	case d.Audit == nil:
		return errors.New("identity: Deps.Audit is required")
	case d.Revoker == nil:
		return errors.New("identity: Deps.Revoker is required")
	case d.Settings == nil:
		return errors.New("identity: Deps.Settings is required")
	}
	return nil
}
