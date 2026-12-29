// Package policy is the policy decision point of the control plane (WS3,
// specification sections 5.3, 6.5, 7.2 to 7.5): the IF-2 AccessService, IF-5
// grant issuing through WS11's signer, the revocation stream, the IF-1 policy
// resources and their PostgreSQL store, and time-limited access with
// approval (priority L, ADR-0069: the IF-2 AccessRequestService, the IF-1
// areas "Access requests" and "Temporary grants", grants that depend on a
// temporary grant and the expiry jobs). Decisions on access requests by
// admin users follow the approver identity provider rule of ADR-0069
// decision 5 (amendment #147, approver_idp.go): the setting
// Settings.policy.access_approver_idp_id and every identity provider page
// are read for approve, reject, allowed_actions and
// AccessRequestList.decisions_blocked_reason. Evaluation itself is the pure
// library internal/policy.
package policy

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/zerorayhq/zeroray/internal/contracts"
	platformmetrics "github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/policy"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// Config holds the dependencies of the policy service. Every contract
// dependency is consumed through internal/contracts; until a workstream
// delivers it, tests use fakes.
type Config struct {
	Store        Store
	Signer       contracts.GrantSigner       // WS11, signs grants with the signer key
	Applications contracts.ApplicationReader // WS1
	// Identities is WS2's reader. Nil skips the IdP existence check of
	// policies and leaves the approver identity provider rule without
	// providers, so every decision by an admin user fails closed with
	// approver_idp_not_configured (ADR-0069 decision 5).
	Identities   contracts.IdentityReader
	Sessions     SessionResolver         // WS2 AuthService, the session view with groups
	SessionStore contracts.SessionReader // WS2, session token hashes for revocations
	Audit        contracts.AuditSink     // WS9
	// RuleTypes overrides the rule types accepted when saving; default
	// DefaultRuleTypes.
	RuleTypes []string
	// GeoIPDatabase is the path of a local MaxMind-format country database
	// for the country rule (section 5.3, ADR-0032). Empty: no database, every
	// location is unknown and country rules are false.
	GeoIPDatabase string
	// Countries replaces the database lookup (tests); it wins over
	// GeoIPDatabase.
	Countries CountryLookup
	// Secrets seals the HMAC secrets of webhook endpoints (the envelope,
	// NFR-SEC-04). Without it webhook rules cannot be saved and webhook
	// endpoints cannot take a secret.
	Secrets SecretSealer
	// WebhookCallbackURL is the public URL of POST /api/webhook/v1/verdicts
	// sent as callback_url in outbound calls; empty omits it.
	WebhookCallbackURL string
	// Metrics is the control plane metric set (internal/platform/metrics,
	// observability.md section 3.4); WS3 updates its policy decision,
	// webhook call, grant and revocation metrics. Nil uses an unregistered
	// set.
	Metrics *platformmetrics.ControlPlane
	// GrantDegradedGrace returns the control plane setting
	// grant_degraded_grace, written as the dgr claim into every grant
	// (ADR-0042). It is read for each grant, so a settings change applies
	// without a restart. Nil means the default of 300 s. A value that is
	// not whole seconds from 0 to 300 issues dgr 0 (no extension) and logs
	// a warning. WS1 passes a reader of the setting (contract change #122).
	GrantDegradedGrace func() time.Duration
	// RemoteSigner signs the remote connection parameters that Authorize
	// and RenewGrant return for remote applications (IF-3, ADR-0003
	// decision 5). Nil uses Signer when it also implements
	// contracts.ConfigSigner (WS11's service does); without one, decisions
	// on remote applications deny with reason error.
	RemoteSigner contracts.ConfigSigner
	// Credentials returns the stored target credentials of remote
	// applications for sealing (WS1, FR-ACC-06). Nil uses Applications when
	// it also implements contracts.ApplicationCredentialSource; without
	// one, stored-credential applications get parameters without sealed
	// credentials, which the ray rejects.
	Credentials contracts.ApplicationCredentialSource
	// RayKeys returns the ray credential keys of a group (WS11).
	// Nil uses Signer when it also implements contracts.RayKeySource.
	RayKeys contracts.RayKeySource
	// Settings reads Settings.policy.access_request_pending_timeout_seconds
	// for new access requests and access_approver_idp_id for decisions
	// (WS1, priority L, ADR-0069). Nil uses the default of 24 hours and
	// leaves the approver identity provider unset.
	Settings contracts.SettingsReader
	// Persons reads the person identity of users records for the
	// self-decision rule of access requests (WS2's users table, ADR-0069
	// decision 5): WS2's contracts.UserReader. Nil fails closed: nobody can
	// file or decide access requests (403 person_key_missing).
	Persons PersonReader
	Now     func() time.Time
	Logger  *slog.Logger
}

// FileConfig is the policy section of the control plane configuration file
// (the `policy:` key next to `identity:`); the control plane copies it into
// Config.
type FileConfig struct {
	// GeoIPDatabase is the path of the local MaxMind-format country
	// database (ADR-0032).
	GeoIPDatabase string `yaml:"geoip_database"`
	// WebhookCallbackURL is the public URL of the verdict endpoint, for
	// example https://admin.example.com/api/webhook/v1/verdicts (ADR-0036).
	WebhookCallbackURL string `yaml:"webhook_callback_url"`
}

// Service is the WS3 control plane component.
type Service struct {
	store        Store
	applications contracts.ApplicationReader
	identities   contracts.IdentityReader
	ruleTypes    []string
	enrich       enricher
	geo          *GeoIP // nil without a database file
	now          func() time.Time
	log          *slog.Logger

	revocations *Revocations
	webhooks    *webhooks
	pdp         *PDP

	// Time-limited access (priority L, ADR-0069); temp is nil when the
	// store cannot hold it.
	temp     TemporaryAccessStore
	persons  PersonReader
	settings contracts.SettingsReader

	metrics *metrics
}

// New builds the service.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Signer == nil || cfg.Applications == nil || cfg.Sessions == nil || cfg.SessionStore == nil || cfg.Audit == nil {
		return nil, errors.New("policy: Store, Signer, Applications, Sessions, SessionStore and Audit are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.RuleTypes == nil {
		cfg.RuleTypes = DefaultRuleTypes
		if cfg.Secrets != nil {
			cfg.RuleTypes = append(slices.Clone(DefaultRuleTypes), policy.RuleWebhook)
		}
	}
	temp, _ := cfg.Store.(TemporaryAccessStore)
	grouped := newGroupedGrants(cfg.Audit, cfg.Store)
	appPolicies, _ := cfg.Store.(applicationPolicyReader)
	m := newMetrics(cfg.Metrics)
	cfg.Store = countingStore{Store: cfg.Store, m: m}
	var geo *GeoIP
	if cfg.Countries == nil && cfg.GeoIPDatabase != "" {
		g, err := OpenGeoIP(cfg.GeoIPDatabase)
		if err != nil {
			return nil, err
		}
		geo, cfg.Countries = g, g
	}
	if cfg.Countries == nil {
		cfg.Logger.Warn("no GeoIP database configured (policy.geoip_database): country rules evaluate to false (ADR-0032)")
	}
	if cfg.GrantDegradedGrace == nil {
		cfg.GrantDegradedGrace = func() time.Duration { return grant.MaxDegradedGrace }
	}
	rp := &remote{signer: cfg.RemoteSigner, credentials: cfg.Credentials, keys: cfg.RayKeys}
	if rp.signer == nil {
		rp.signer, _ = cfg.Signer.(contracts.ConfigSigner)
	}
	if rp.credentials == nil {
		rp.credentials, _ = cfg.Applications.(contracts.ApplicationCredentialSource)
	}
	if rp.keys == nil {
		rp.keys, _ = cfg.Signer.(contracts.RayKeySource)
	}
	if rp.signer == nil {
		cfg.Logger.Warn("no signer for remote connection parameters: decisions on remote applications deny (IF-3)")
	}
	if rp.credentials == nil {
		cfg.Logger.Warn("no application credential source: stored remote credentials are not sealed (FR-ACC-06)")
	}
	s := &Service{
		store: cfg.Store, applications: cfg.Applications, identities: cfg.Identities,
		ruleTypes: cfg.RuleTypes, now: cfg.Now, log: cfg.Logger,
		enrich: enricher{countries: cfg.Countries}, geo: geo,
		temp: temp, persons: cfg.Persons, settings: cfg.Settings, metrics: m,
	}
	s.revocations = NewRevocations(cfg.Store, cfg.SessionStore, cfg.Now, cfg.Logger)
	s.webhooks = newWebhooks(cfg.Store, cfg.Secrets, cfg.WebhookCallbackURL, cfg.Now, cfg.Logger)
	s.webhooks.metrics = m
	s.pdp = &PDP{
		store: cfg.Store, applications: cfg.Applications, sessions: cfg.Sessions, audit: cfg.Audit,
		signer: cfg.Signer, revocations: s.revocations, now: cfg.Now, log: cfg.Logger, docs: newDocumentCache(),
		enrich: s.enrich, webhooks: s.webhooks, metrics: m, degradedGrace: cfg.GrantDegradedGrace,
		remote: rp, temp: temp, grouped: grouped, appPolicies: appPolicies,
	}
	return s, nil
}

// actor is the created_by and updated_by value: the Admin API principal
// (contracts.PrincipalFromContext), or "unknown" outside a request.
func (s *Service) actor(ctx context.Context) string {
	if p, ok := contracts.PrincipalFromContext(ctx); ok && p.Name != "" {
		return p.Name
	}
	return "unknown"
}

// Access is the IF-2 AccessService for contracts.EdgeImplementations.
func (s *Service) Access() *PDP { return s.pdp }

// Revoker is the contracts.GrantRevoker for WS1, WS2 and the ray
// revocation endpoint.
func (s *Service) Revoker() *Revocations { return s.revocations }

// pruneInterval is how often expired grants and revocations are deleted.
const pruneInterval = 10 * time.Minute

// geoipReloadInterval is how often the GeoIP database file is checked for
// a replacement.
const geoipReloadInterval = time.Minute

// Run prunes expired rows and picks up a replaced GeoIP database until ctx
// ends. Every control plane replica may run it.
func (s *Service) Run(ctx context.Context) error {
	t := time.NewTicker(pruneInterval)
	defer t.Stop()
	geo := time.NewTicker(geoipReloadInterval)
	defer geo.Stop()
	defer s.webhooks.close()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-geo.C:
			if s.geo == nil {
				continue
			}
			if loaded, err := s.geo.Reload(); err != nil {
				s.log.ErrorContext(ctx, "reload geoip database, keeping the previous one", "err", err)
			} else if loaded {
				s.log.InfoContext(ctx, "geoip database reloaded")
			}
		case <-t.C:
			if err := s.store.Prune(ctx, s.now()); err != nil && ctx.Err() == nil {
				s.log.ErrorContext(ctx, "prune policy store", "err", err)
			}
			if err := s.store.PruneWebhooks(ctx, s.now()); err != nil && ctx.Err() == nil {
				s.log.ErrorContext(ctx, "prune webhook verdicts", "err", err)
			}
		}
	}
}
