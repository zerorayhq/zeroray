package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit/siem"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminaudit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgeapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/hostkeys"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/jobs"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/rbac"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/revocation"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/controlplane/identity"
	"github.com/zerorayhq/zeroray/internal/controlplane/observability"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/controlplane/policy"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/telemetry"
)

// Plugged holds the implementations of other workstreams. Each stays nil
// until the workstream's package is merged and wired here; the control
// plane then answers 501 for its Admin API area, leaves its Edge API
// service unregistered and contributes nothing from it to the
// configuration. Applications stay unreachable without a policy reader
// (FR-POL-01).
type Plugged struct {
	Auth       rbac.Authenticator // WS2; nil fails closed
	Hosted     contracts.AdminHandlers
	Edge       contracts.EdgeImplementations
	Sources    configdist.Sources
	Revoker    contracts.GrantRevoker
	AuditSink  contracts.AuditSink          // WS9
	StateSink  contracts.ComponentStateSink // WS10
	PolicyRead contracts.PolicyReader       // WS3, for assignment checks
	// Sessions counts active portal sessions (WS2) for
	// zeroray_controlplane_sessions_active (WS10, #43); nil without a
	// PKCS#11 token, since WS2 needs the token.
	Sessions observability.SessionCounter
	// Grants finds issued access grants (WS3) and IssuedCertificates the
	// issued component certificates (WS11, #169) for SSH host key reports
	// (ADR-0050). Without both, no report pins a key.
	Grants             contracts.GrantLookup
	IssuedCertificates contracts.IssuedCertificateLookup
	// AuditRejections recognizes the audit store's partial-rejection error.
	AuditRejections func(error) (map[string]string, bool)
	// PKI is WS11's certificate authority; nil without a PKCS#11 token.
	PKI PKI
	// LinkCloser closes this replica's edge links to a revoked data plane
	// replica (contracts.DataPlaneLinkCloser, #128); set with PKI.
	LinkCloser *edgeLinkCloser
	// Jobs are the singleton jobs of other workstreams.
	Jobs []jobs.Job
	// Background runs on every replica until shutdown (WS2's outbox and
	// session sweep, WS3's pruning).
	Background []func(context.Context)
	// Verdicts serves POST /api/webhook/v1/verdicts (WS3, IF-9); nil leaves
	// the path to the Admin API, which answers 404.
	Verdicts http.Handler
	// WebhookClientCAs returns the union of the client CAs of the webhook
	// endpoints that use mutual TLS, nil when none does (WS3, ADR-0041).
	WebhookClientCAs func(context.Context) (*x509.CertPool, error)
}

// PKI is what the control plane core uses of WS11 beyond the contracts:
// the issuing CA for its own edge link certificate and the CA bundle, the
// data plane join on the edge link, and ray certificate revocation.
// These are wiring inside one binary, not cross-component contracts, so
// they are declared here (issue #37 triage) and satisfied by *pki.Service.
type PKI interface {
	edgelink.Joiner
	adminapi.CertificateRevoker
	ControlPlaneCertificate(ctx context.Context, replica string) (*tls.Certificate, error)
	TrustBundle(ctx context.Context) (*edgev1.TrustBundle, error)
	ComponentCAPool(ctx context.Context) (*x509.CertPool, error)
}

// joinCertificateSource is WS11's source of the join certificates, one
// per live component CA root (pki.Service.ControlPlaneJoinCertificates).
type joinCertificateSource interface {
	ControlPlaneJoinCertificates(ctx context.Context, replica string) ([]*tls.Certificate, error)
}

var _ joinCertificateSource = (*pki.Service)(nil)

// joinCertificates returns the edge link dialer's source of join
// certificates for replica, so a data plane pinned to any live root joins
// during a component CA rotation (ADR-0047 "Data plane join pin",
// FR-CRT-04); nil, with a warning, when ca does not provide them.
func joinCertificates(ca PKI, replica string, logger *slog.Logger) func(context.Context) ([]*tls.Certificate, error) {
	src, ok := ca.(joinCertificateSource)
	if !ok {
		logger.Warn("the PKI provides no join certificates; during a component CA rotation a data plane joins only if it pins the root of this replica's control plane certificate",
			"pki", fmt.Sprintf("%T", ca))
		return nil
	}
	return func(ctx context.Context) ([]*tls.Certificate, error) {
		return src.ControlPlaneJoinCertificates(ctx, replica)
	}
}

// pluginDeps are what the other workstreams' implementations are built
// from.
type pluginDeps struct {
	cfg   *Config
	pool  *pgxpool.Pool
	store *store.Store
	env   *envelope.Envelope
	keys  pki.KeyStore // nil without a PKCS#11 token
	// masterKeys and keyDestroyer drive master key rotation (ADR-0046);
	// nil without a PKCS#11 token.
	masterKeys   pki.MasterKeyRing
	keyDestroyer pki.MasterKeyDestroyer
	readers      adminapi.Reader
	logger       *slog.Logger
	metrics      prometheus.Registerer
	// cpMetrics is WS10's metric set and gatherer the registry it is on;
	// replica names this control plane replica.
	cpMetrics *metrics.ControlPlane
	gatherer  prometheus.Gatherer
	replica   string
}

// auditCheckpointInterval, when not zero, replaces audit.checkpoint_interval
// of the configuration; tests set it below the configurable minimum.
var auditCheckpointInterval time.Duration

// checkpointInterval is how often WS9 writes a signed audit checkpoint:
// audit.checkpoint_interval, or zero for its default of one hour
// (FR-AUD-03).
func checkpointInterval(cfg *Config) time.Duration {
	if auditCheckpointInterval != 0 {
		return auditCheckpointInterval
	}
	if cfg == nil {
		return 0
	}
	return cfg.Audit.CheckpointInterval
}

// Intervals of the WS11 jobs.
const (
	signerRotateInterval = time.Minute
	certRenewInterval    = time.Hour
	tokenPruneInterval   = time.Hour
	tokenRetention       = 7 * 24 * time.Hour
	k8sSecretInterval    = 5 * time.Minute
)

// plugged returns the implementations of other workstreams available in
// this build.
func plugged(d pluginDeps) (Plugged, error) {
	var p Plugged
	// WS9: the audit store receives the outbox (ADR-0016) and serves the
	// audit events area of the Admin API.
	auditOpts := audit.Options{Logger: d.logger.With("subsystem", "audit"), Metrics: d.metrics, CheckpointInterval: checkpointInterval(d.cfg)}
	if d.cpMetrics != nil {
		// WS10's metric set owns the counter (ADR-0030).
		auditOpts.AuditEvents, auditOpts.Metrics = d.cpMetrics.AuditEvents, nil
		auditOpts.GroupEvents = d.cpMetrics.AuditGroupEvents
		auditOpts.GroupQueueWait = d.cpMetrics.AuditGroupQueueWait
		auditOpts.GroupCommit = d.cpMetrics.AuditGroupCommit
	}
	auditStore, err := audit.New(d.pool, auditOpts)
	if err != nil {
		return p, err
	}
	p.AuditSink = auditStore
	p.AuditRejections = func(err error) (map[string]string, bool) {
		var rej *audit.RejectedError
		if !errors.As(err, &rej) {
			return nil, false
		}
		out := make(map[string]string, len(rej.Rejected))
		for _, r := range rej.Rejected {
			reason := "does not conform to IF-8"
			if r.Err != nil {
				reason = r.Err.Error()
			}
			out[r.EventID] = reason
		}
		return out, true
	}
	p.Hosted.AuditEventsHandlers = auditStore
	// WS9: SIEM destinations and their exporters need only the database.
	if err := plugSIEM(&p, d, auditStore); err != nil {
		return p, err
	}

	// WS11: the component CA, enrollment, certificates and the signer key
	// need the PKCS#11 token (FR-CRT-04).
	var certs observability.CertificateLister
	if d.keys != nil {
		svc, err := plugPKI(&p, d, auditStore)
		if err != nil {
			return p, err
		}
		// WS9: hourly checkpoints signed by WS11's signer key, verified
		// against the component CA roots (FR-AUD-03, ADR-0033).
		auditStore.UseCheckpointSigner(svc, svc.ComponentCAPool)
		certs = svc
		// WS2 seals secrets with the master key, and WS3 signs grants with
		// WS11's signer, so both need the token too.
		if err := plugIdentityAndPolicy(&p, d, auditStore, svc); err != nil {
			return p, err
		}
	}
	// WS10 needs only the database. Recent denials and active remote
	// sessions come from WS9's audit store (ADR-0067).
	remote := newAuditRemoteSessions(auditStore, d.readers)
	if _, err := plugObservability(&p, d, certs, auditDenials{store: auditStore}, remote); err != nil {
		return p, err
	}
	// The checkpoint and chain verification jobs run on every replica; a
	// second checkpoint right after another replica's is skipped
	// (ADR-0033). Without the token only verification runs.
	p.Background = append(p.Background, func(ctx context.Context) { _ = auditStore.Run(ctx) })
	return p, nil
}

// plugSIEM plugs WS9's SIEM export (FR-AUD-04, ADR-0037): the Admin API
// area "SIEM destinations" and the exporter loop, which runs on every
// replica; each destination is delivered by one replica at a time, under
// its lock.
func plugSIEM(p *Plugged, d pluginDeps, auditStore *audit.Store) error {
	deps := siem.Deps{Pool: d.pool, Audit: auditStore, Version: version, Hostname: d.replica,
		Logger: d.logger.With("subsystem", "siem"), Metrics: d.metrics, LockSessions: d.cfg.SIEM.LockSessions}
	if d.cpMetrics != nil {
		// WS10's metric set owns the gauge (ADR-0030).
		deps.Backlog, deps.Metrics = d.cpMetrics.SIEMBacklog, nil
	}
	svc, err := siem.New(deps)
	if err != nil {
		return err
	}
	p.Hosted.SIEMDestinationsHandlers = svc
	p.Background = append(p.Background, func(ctx context.Context) { _ = svc.Run(ctx) })
	return nil
}

// identitySources are the parts of WS2's identity service that WS3's
// policy engine reads.
type identitySources struct {
	Identities   contracts.IdentityReader
	Sessions     policy.SessionResolver
	SessionStore contracts.SessionReader
	// Persons reads users.person_key for the self-decision rule of access
	// requests (priority L, ADR-0069 decision 5).
	Persons contracts.UserReader
}

// identityPersons adapts WS2's user reader to contracts.UserReader
// (contract #137) for the policy engine's self-decision rule (ADR-0069
// decision 5).
type identityPersons struct{ r *identity.UserReader }

func toPerson(p identity.PersonIdentity) contracts.PersonIdentity {
	return contracts.PersonIdentity{UserID: p.UserID, IdpID: p.IdpID, PersonKey: p.PersonKey, Email: p.Email, Username: p.Username}
}

func (a identityPersons) PersonIdentity(ctx context.Context, userID string) (contracts.PersonIdentity, error) {
	p, err := a.r.PersonIdentity(ctx, userID)
	return toPerson(p), err
}

func (a identityPersons) PersonIdentities(ctx context.Context, userIDs []string) (map[string]contracts.PersonIdentity, error) {
	m, err := a.r.PersonIdentities(ctx, userIDs)
	if err != nil {
		return nil, err
	}
	out := make(map[string]contracts.PersonIdentity, len(m))
	for id, p := range m {
		out[id] = toPerson(p)
	}
	return out, nil
}

// identitySourcesOf returns the parts of WS2's identity service that the
// policy engine reads.
func identitySourcesOf(ids *identity.Service) identitySources {
	return identitySources{
		Identities: ids.IdentityReader(), Sessions: ids.AuthService(), SessionStore: ids.SessionReader(),
		Persons: identityPersons{r: ids.UserReader()},
	}
}

// policyConfig is the configuration of WS3's policy engine. Credentials is
// WS1's Admin API server: the reader handed to the other workstreams does
// not expose plain-text credentials, and without them stored-credential
// remote applications get no sealed credentials (FR-ACC-06, #137).
func policyConfig(d pluginDeps, ids identitySources, auditSink contracts.AuditSink, signer contracts.GrantSigner) policy.Config {
	var logger *slog.Logger
	if d.logger != nil {
		logger = d.logger.With("subsystem", "policy")
	}
	var policyCfg policy.FileConfig
	if d.cfg != nil {
		policyCfg = d.cfg.Policy
	}
	return policy.Config{
		Store: &policy.PGStore{Pool: d.pool}, Signer: signer, Applications: d.readers, Credentials: d.readers.S,
		Identities: ids.Identities, Sessions: ids.Sessions, SessionStore: ids.SessionStore,
		Persons: ids.Persons, Settings: d.readers, Audit: auditSink, GeoIPDatabase: policyCfg.GeoIPDatabase, Secrets: webhookSecrets(d.env),
		WebhookCallbackURL: policyCfg.WebhookCallbackURL, Metrics: d.cpMetrics, Logger: logger,
	}
}

// plugIdentityAndPolicy builds WS2's identity service and WS3's policy
// engine and plugs them into the Admin API (authentication and their
// areas), the Edge API (AuthService, AccessService), configuration
// distribution and grant revocation.
func plugIdentityAndPolicy(p *Plugged, d pluginDeps, auditSink contracts.AuditSink, signer contracts.GrantSigner) error {
	revoker := &lateRevoker{}
	ids, err := identity.New(identity.Deps{
		DB: d.pool, Envelope: d.env, Audit: auditSink, Revoker: revoker,
		Settings: d.readers, Applications: d.readers, Notifier: configdist.Notifier{Store: d.store},
		Logger: d.logger.With("subsystem", "identity"), Metrics: d.cpMetrics,
	}, d.cfg.Identity)
	if err != nil {
		return err
	}
	pol, err := policy.New(policyConfig(d, identitySourcesOf(ids), auditSink, signer))
	if err != nil {
		return err
	}
	revoker.set(pol.Revoker())

	p.Auth = identityAuth{a: ids.Authenticator()}
	p.Hosted.IdentityProvidersHandlers = ids.IdentityProvidersHandlers()
	p.Hosted.SessionsHandlers = ids.SessionsHandlers()
	p.Hosted.APITokensHandlers = ids.APITokensHandlers()
	p.Hosted.AdminAuthenticationHandlers = ids.AdminAuthenticationHandlers()
	p.Hosted.AdminRoleMappingsHandlers = ids.AdminRoleMappingsHandlers()
	p.Hosted.PoliciesHandlers = pol.AdminHandlers()
	p.Hosted.WebhookEndpointsHandlers = pol.WebhookEndpointsHandlers()
	// Time-limited access requests (priority L, ADR-0069).
	p.Hosted.AccessRequestsHandlers = pol.AccessRequestsHandlers()
	p.Hosted.TemporaryGrantsHandlers = pol.TemporaryGrantsHandlers()
	if ar := pol.AccessRequests(); ar != nil {
		p.Edge.AccessRequests = ar
	}
	p.Jobs = append(p.Jobs,
		jobs.Job{Name: "temporary-grant-expire", Interval: policy.TemporaryGrantExpiryInterval, Run: pol.ExpireTemporaryGrants},
		jobs.Job{Name: "access-request-expire", Interval: policy.AccessRequestExpiryInterval, Run: pol.ExpireAccessRequests},
	)
	p.Verdicts = pol.VerdictHandler()
	p.WebhookClientCAs = pol.WebhookClientCAs
	p.Edge.Auth = ids.AuthService()
	p.Edge.Access = pol.Access()
	p.Sources.Identity = ids.IdentityReader()
	p.Sessions = ids
	p.Sources.Policies = pol
	p.PolicyRead = pol
	p.Grants = pol
	p.Revoker = pol.Revoker()
	p.Background = append(p.Background,
		func(ctx context.Context) { _ = ids.Run(ctx) },
		func(ctx context.Context) { _ = pol.Run(ctx) },
	)
	// WS9's recording store resolves sessions through WS2.
	return plugRecordings(p, d, auditSink, ids.SessionReader())
}

// webhookSecrets returns the envelope as WS3's sealer of webhook HMAC
// secrets, or nil without one, so that a nil envelope does not become a
// non-nil interface (NFR-SEC-04).
func webhookSecrets(env *envelope.Envelope) policy.SecretSealer {
	if env == nil {
		return nil
	}
	return env
}

// plugPKI builds WS11's service and plugs it into the configuration
// sources, the Admin API, the Edge API, the edge link and the jobs.
func plugPKI(p *Plugged, d pluginDeps, auditSink contracts.AuditSink) (*pki.Service, error) {
	var secrets pki.SecretReader
	if len(d.cfg.PKI.KubernetesSecrets) > 0 {
		r, err := pki.NewInClusterSecretReader()
		if err != nil {
			return nil, fmt.Errorf("pki.kubernetes_secrets: %w", err)
		}
		secrets = r
	}
	tunnel := d.cfg.PKI.TunnelEndpoints
	if len(tunnel) == 0 && d.cfg.BaseDomain != "" {
		tunnel = []string{"tunnel." + d.cfg.BaseDomain + ":443"}
	}
	acmeClient, err := acmeHTTPClient(d.cfg)
	if err != nil {
		return nil, err
	}
	dctx, dcancel := context.WithTimeout(context.Background(), primeTimeout)
	dns, err := dnsProviders(dctx, d.cfg.PKI.ACME)
	dcancel()
	if err != nil {
		return nil, err
	}
	// WS11 closes this replica's edge links to a data plane replica it
	// revokes through the closer at once; the other replicas follow the new
	// configuration revision (ADR-0049 decision 4, #128).
	closer := &edgeLinkCloser{}
	// The data planes answer TLS-ALPN-01 challenges; they are reachable
	// only over the edge link (ADR-0053, ADR-0076).
	var challenges pki.ChallengePublisher
	if len(d.cfg.EdgeLink.Targets) > 0 {
		challenges = dataPlaneChallenges{a: &configdist.AcmeChallenges{Store: d.store}}
	}
	svc, err := pki.New(pki.Config{
		TunnelEndpoints: tunnel, MasterKeySwitchGrace: masterKeySwitchGrace,
		ACMEHTTPClient: acmeClient, DNSPropagationDelay: d.cfg.PKI.ACME.DNSPropagationDelay,
	}, pki.Deps{
		DB: d.pool, Keys: d.keys, Envelope: d.env, Audit: auditSink,
		Notifier: configdist.Notifier{Store: d.store}, Rays: d.readers, RayObserver: rayObserver{}, Secrets: secrets,
		Actor: principalName, Logger: d.logger.With("subsystem", "pki"), DNSProviders: dns,
		MasterKeys: d.masterKeys, MasterKeyDestroyer: d.keyDestroyer, Rewrappers: rewrappers(d),
		LinkCloser: closer, DataPlaneStatus: dataPlaneStatus{q: d.pool}, Challenges: challenges,
	})
	if err != nil {
		return nil, err
	}
	bctx, cancel := context.WithTimeout(context.Background(), primeTimeout)
	defer cancel()
	if err := svc.Bootstrap(bctx); err != nil {
		return nil, fmt.Errorf("pki bootstrap: %w", err)
	}
	usePKI(p, svc, closer)
	p.Jobs = append(p.Jobs,
		jobs.Job{Name: "pki-signer-rotate", Interval: signerRotateInterval, Run: func(ctx context.Context) error {
			_, err := svc.RotateSignerIfDue(ctx)
			return err
		}},
		jobs.Job{Name: "pki-certificate-renew", Interval: certRenewInterval, Run: svc.RenewDueCertificates},
		jobs.Job{Name: "pki-token-prune", Interval: tokenPruneInterval, Run: func(ctx context.Context) error {
			_, err := svc.PruneTokens(ctx, tokenRetention)
			return err
		}},
	)
	if d.masterKeys != nil {
		p.Background = append(p.Background, masterKeyLoop(svc, d.logger.With("subsystem", "pki")))
	}
	if refs := d.cfg.PKI.KubernetesSecrets; len(refs) > 0 {
		p.Jobs = append(p.Jobs, jobs.Job{Name: "pki-kubernetes-secrets", Interval: k8sSecretInterval, Run: func(ctx context.Context) error {
			return svc.SyncKubernetesSecrets(ctx, refs)
		}})
	}
	return svc, nil
}

// usePKI plugs WS11's bootstrapped service into the slots it fills: among
// them the Admin API areas Certificates, Enrollment tokens and Data planes
// (ADR-0049) and the verification of the ray certificates that sign
// SSH host key reports (ADR-0050, FR-ACC-06, #169). closer is the edge
// link closer the service was built with.
func usePKI(p *Plugged, svc *pki.Service, closer *edgeLinkCloser) {
	p.PKI = svc
	p.LinkCloser = closer
	p.Sources.Certificates = svc
	p.Sources.TrustBundle = svc
	p.Sources.Signer = svc
	p.Sources.GrantKeys = svc
	h := svc.AdminHandlers()
	p.Hosted.CertificatesHandlers = h
	p.Hosted.EnrollmentTokensHandlers = h
	p.Hosted.DataPlanesHandlers = h
	p.Edge.Enrollment = svc.EnrollmentServer()
	p.IssuedCertificates = svc
}

// principalName is the created_by value of the authenticated principal
// (section 5.9), "system" outside an Admin API request.
func principalName(ctx context.Context) string {
	if p, ok := contracts.PrincipalFromContext(ctx); ok {
		return p.Name
	}
	return "system"
}

type core struct {
	handler     http.Handler
	verdicts    http.Handler // WS3's verdict API; nil without the policy engine
	clientCAs   *webhookClientCAs
	background  []func(context.Context)
	configReady func(context.Context) error
	jobsReady   func(context.Context) error
}

// Intervals of the singleton jobs.
const (
	auditForwardInterval  = 2 * time.Second
	revokeInterval        = 2 * time.Second
	tunnelCleanupInterval = 5 * time.Second
	edgeShutdownTimeout   = 10 * time.Second
	primeTimeout          = 10 * time.Second
)

// newCore assembles the Admin API, configuration distribution, the edge
// link and the singleton jobs on pool.
func newCore(cfg *Config, pool *pgxpool.Pool, env *envelope.Envelope, tok token, logger *slog.Logger, reg *telemetry.Registry, cpm *metrics.ControlPlane) (*core, error) {
	replica := cfg.Replica
	if replica == "" {
		h, err := os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("replica name: %w", err)
		}
		replica = h
	}
	st := store.New(pool)
	// The Server exists before the plugged implementations, so the
	// ray reader handed to them reads a usable store; their handlers
	// are set below.
	srv := &adminapi.Server{
		Store: st, Envelope: env, BaseDomain: cfg.BaseDomain,
		Logger: logger.With("subsystem", "adminapi"),
	}
	p, err := plugged(pluginDeps{
		cfg: cfg, pool: pool, store: st, env: env, keys: tok.keys, masterKeys: tok.masterKeys, keyDestroyer: tok.destroyer, readers: adminapi.Reader{S: srv},
		logger: logger, metrics: reg, cpMetrics: cpm, gatherer: reg, replica: replica,
	})
	if err != nil {
		return nil, err
	}
	auth := p.Auth
	if auth == nil {
		auth = rbac.DenyAll
	}
	srv.Auth, srv.Hosted, srv.Revoker, srv.Policies = auth, p.Hosted, p.Revoker, p.PolicyRead
	// WS2's identity providers validate the approver identity provider
	// setting (FR-ADM-05, ADR-0069 decision 5, amendment #147).
	srv.Identities = p.Sources.Identity
	if p.PKI != nil {
		srv.Certificates = p.PKI
	}
	privateRoots, err := cfg.UpstreamTrust.privateRoots()
	if err != nil {
		return nil, err
	}
	if privateRoots == nil {
		logger.Warn("upstream_trust.private_ca_file is not set: rays do not trust the private ACME root for upstream HTTPS targets unless the settings' upstream bundle contains it (FR-CRT-03)")
	}
	builder := &configdist.Builder{Store: st, Sources: p.Sources, BaseDomain: cfg.BaseDomain, Settings: srv.GetSettingsValue, PrivateRoots: privateRoots}
	dist := configdist.NewDistributor(builder, pool, logger.With("subsystem", "configdist"))
	srv.Runtime = dist
	api, err := srv.Handler()
	if err != nil {
		return nil, err
	}
	// WS2's admin login and admin session cookies read the cookies, the
	// CSRF header and the client address from the request (ADR-0044,
	// section 8.3). The middleware sits outside the authentication and RBAC
	// layers of the handler, so AuthenticateSession enforces the CSRF token
	// itself; without it, admin IdP login answers "not configured" and
	// session cookies never authenticate (#172).
	h := identity.AdminRequestMiddleware(api)

	pctx, cancel := context.WithTimeout(context.Background(), primeTimeout)
	defer cancel()
	if err := dist.Prime(pctx); err != nil {
		logger.Warn("first configuration build failed; retrying in the background", "error", err)
	}
	c := &core{handler: h, verdicts: p.Verdicts, background: p.Background}
	if p.WebhookClientCAs != nil {
		c.clientCAs = &webhookClientCAs{read: p.WebhookClientCAs, ttl: webhookClientCATTL, logger: logger.With("subsystem", "webhook-client-cas")}
		c.background = append(c.background, c.clientCAs.run)
	}
	c.configReady = func(context.Context) error {
		select {
		case <-dist.Ready():
			return nil
		default:
			return errors.New("configuration not built yet")
		}
	}
	c.background = append(c.background, func(ctx context.Context) { _ = dist.Run(ctx) })

	auditWake := make(chan struct{}, 1)
	wake := func() {
		select {
		case auditWake <- struct{}{}:
		default:
		}
	}
	js := append([]jobs.Job{}, p.Jobs...)
	js = append(js, jobs.Job{
		Name: "tunnel-report-cleanup", Interval: tunnelCleanupInterval,
		Run: func(ctx context.Context) error {
			_, err := store.DeleteStaleTunnelReports(ctx, pool, configdist.TunnelReportMaxAge)
			return err
		},
	})
	if p.AuditSink != nil {
		f := &adminaudit.Forwarder{Store: st, Sink: p.AuditSink, Logger: logger.With("subsystem", "audit-forward"), Rejections: p.AuditRejections}
		js = append(js, jobs.Job{Name: "audit-forward", Interval: auditForwardInterval, Wake: auditWake, Run: f.Forward})
	} else {
		// Until WS9's audit store is plugged in, events stay durable in the
		// outbox and are forwarded once it is (ADR-0016).
		logger.Warn("no audit store configured; audit events accumulate in the outbox")
	}
	revokeWake := make(chan struct{}, 1)
	if p.Revoker != nil {
		srv.RevocationQueued = func() {
			select {
			case revokeWake <- struct{}{}:
			default:
			}
		}
		f := &revocation.Forwarder{Store: st, Revoker: p.Revoker, Logger: logger.With("subsystem", "grant-revoke")}
		js = append(js, jobs.Job{Name: "grant-revoke", Interval: revokeInterval, Wake: revokeWake, Run: f.Forward})
	} else {
		// Until WS3's revoker is plugged in, application revocations stay
		// queued and are delivered once it is (ADR-0024).
		logger.Warn("no grant revoker configured; application revocations accumulate in the outbox")
	}
	runner := &jobs.Runner{Pool: pool, Logger: logger.With("subsystem", "jobs"), Jobs: js}
	c.background = append(c.background, runner.Run)
	c.jobsReady = runner.Ready

	if len(cfg.EdgeLink.Targets) > 0 {
		run, err := edgeLink(cfg, replica, st, dist, p, wake, cpm, logger.With("subsystem", "edgelink"))
		if err != nil {
			return nil, err
		}
		c.background = append(c.background, run)
	}
	return c, nil
}

// hostKeyHandler handles the SSH host key reports relayed on the edge link
// (ADR-0050): WS3's grants and, once WS11 provides it (#169), its issued
// certificates; until then every report is dropped.
func hostKeyHandler(st *store.Store, p Plugged, auditWake func(), logger *slog.Logger) *hostkeys.Handler {
	return &hostkeys.Handler{Store: st, Grants: p.Grants, Certificates: p.IssuedCertificates, Audited: auditWake,
		Logger: logger.With("subsystem", "ssh-host-keys")}
}

// edgeLink returns the runner of the edge link: the dialer and the gRPC
// server with the Edge API on the dialed connections.
func edgeLink(cfg *Config, replica string, st *store.Store, dist *configdist.Distributor, p Plugged, auditWake func(), m *metrics.ControlPlane, logger *slog.Logger) (func(context.Context), error) {
	tlsCfg, trustRun, err := edgeLinkTLS(cfg, replica, p.PKI, logger)
	if err != nil {
		return nil, fmt.Errorf("edge_link: %w", err)
	}
	// Every certificate the edge link presents, also after a CA rotation
	// or renewal, sets WS10's expiry gauge.
	getCert := tlsCfg.GetClientCertificate
	if m != nil {
		getCert = observeCertExpiry(m.CertificateExpiry, getCert)
		tlsCfg.GetClientCertificate = getCert
	}
	lis := edgelink.NewListener()
	gs := grpc.NewServer(append(edgelink.ServerOptions(), grpcMetricOptions(m)...)...)
	streams := &configdist.Streams{Replica: replica, Logger: logger}
	if st != nil {
		streams.Pool = st.Pool
	}
	others := p.Edge
	if rs, ok := p.PKI.(edgeapi.RayRevocationSigner); ok {
		// Ray revocations carry WS11's signed RayRevocation (ADR-0094).
		others.Access = edgeapi.SignRayRevocations(others.Access, rs, logger)
	}
	edgeapi.Register(gs, &configdist.ConfigService{D: dist, Streams: streams},
		&edgeapi.TelemetryService{Store: st, States: p.StateSink, Persisted: auditWake, HostKeys: hostKeyHandler(st, p, auditWake, logger), Logger: logger},
		&edgeapi.TunnelRegistryService{Store: st, Replica: replica, States: p.StateSink, Changed: func() { dist.Trigger(false) }, Logger: logger},
		others)
	dialer := &edgelink.Dialer{Targets: cfg.EdgeLink.Targets, TLS: tlsCfg, Listener: lis, Logger: logger}
	if p.PKI != nil {
		// Replicas that have not joined are admitted on the edge link
		// (ADR-0003 decision 3).
		dialer.Join = p.PKI
		dialer.JoinCertificates = joinCertificates(p.PKI, replica, logger)
	}
	if ls, ok := p.PKI.(dataPlaneLinkStater); ok {
		dialer.Check = linkCheck(ls, dist.RevokedSerials)
	}
	if p.LinkCloser != nil {
		p.LinkCloser.set(dialer)
	}
	return func(ctx context.Context) {
		// The helpers below stop with the dialer, also when it returns a
		// configuration error while ctx is still live.
		ctx, stop := context.WithCancel(ctx)
		defer stop()
		go func() { _ = gs.Serve(lis) }()
		if trustRun != nil {
			trustDone := make(chan struct{})
			go func() { defer close(trustDone); trustRun(ctx) }()
			defer func() { <-trustDone }()
		}
		if dialer.Check != nil {
			checks := make(chan struct{})
			go func() { defer close(checks); checkEdgeLinks(ctx, dialer, dist) }()
			defer func() { <-checks }()
		}
		if st != nil && st.Pool != nil {
			streamsDone := make(chan struct{})
			go func() { defer close(streamsDone); streams.Run(ctx) }()
			defer func() { <-streamsDone }()
			reports := make(chan struct{})
			go func() { defer close(reports); reportEdgeLinks(ctx, st.Pool, replica, dialer.Links, logger) }()
			defer func() { <-reports }()
		}
		if m != nil {
			certs := make(chan struct{})
			go func() { defer close(certs); trackCertExpiry(ctx, getCert) }()
			defer func() { <-certs }()
			gauge := make(chan struct{})
			go func() { defer close(gauge); trackEdgeLinks(ctx, m, dialer.Up) }()
			defer func() { <-gauge }()
		}
		if err := dialer.Run(ctx); err != nil && ctx.Err() == nil {
			logger.ErrorContext(ctx, "edge link dialer stopped", "error", err)
		}
		stop()
		_ = lis.Close()
		done := make(chan struct{})
		go func() { gs.GracefulStop(); close(done) }()
		select {
		case <-done:
		case <-time.After(edgeShutdownTimeout):
			gs.Stop()
		}
	}, nil
}

// edgeLinkTrustTimeout bounds reading the trust roots for one handshake.
const edgeLinkTrustTimeout = 10 * time.Second

// edgeLinkTrustTTL is how long the edge link uses the roots it read before
// it reads them again. A component CA rotation publishes a root long
// before data planes use it (ADR-0047), so a short delay costs nothing.
// A variable so that tests can follow a rotation of a few seconds.
var edgeLinkTrustTTL = 30 * time.Second

// edgeTrust caches the component CA roots of the edge link: the pool data
// plane chains are verified against and the DER roots sent after the
// control plane certificate. A handshake always uses the cached roots at
// once, so a slow or hanging database never delays a handshake; run
// rereads them every ttl, each read bounded by edgeLinkTrustTimeout. While
// WS11 cannot read the roots (PostgreSQL down) the last good ones stay in
// use, so the edge link reconnects regardless (NFR-HA-02).
//
// Window for a change of the roots (ADR-0047): a published or switched
// root is accepted, and a just-retired root is refused, at most ttl plus
// one read (edgeLinkTrustTTL + edgeLinkTrustTimeout, 40 seconds) after
// WS11 changed them, as long as the roots can be read. While they cannot
// be read at all, a retired root stays accepted until a read succeeds
// again. ADR-0047 retires a root only after its leaves have expired or
// were replaced, so this only matters for a forced retirement.
type edgeTrust struct {
	ca     PKI
	ttl    time.Duration
	logger *slog.Logger

	mu    sync.Mutex
	pool  *x509.CertPool
	chain [][]byte
}

// get returns the cached roots; before the first successful read it reads
// synchronously.
func (e *edgeTrust) get(ctx context.Context) (*x509.CertPool, [][]byte, error) {
	e.mu.Lock()
	ready := e.pool != nil
	e.mu.Unlock()
	if !ready {
		if err := e.refresh(ctx); err != nil {
			return nil, nil, err
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pool, e.chain, nil
}

// run rereads the roots every ttl until ctx ends.
func (e *edgeTrust) run(ctx context.Context) {
	t := time.NewTicker(e.ttl)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rctx, cancel := context.WithTimeout(ctx, edgeLinkTrustTimeout)
		if err := e.refresh(rctx); err != nil && ctx.Err() == nil && e.logger != nil {
			e.logger.WarnContext(ctx, "component CA roots not readable; the edge link keeps the last ones", "error", err)
		}
		cancel()
	}
}

// refresh reads the roots and replaces the cached ones on success.
func (e *edgeTrust) refresh(ctx context.Context) error {
	pool, err := e.ca.ComponentCAPool(ctx)
	if err != nil {
		return fmt.Errorf("component CA: %w", err)
	}
	tb, err := e.ca.TrustBundle(ctx)
	if err != nil {
		return fmt.Errorf("component CA: %w", err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pool, e.chain = pool, tb.GetComponentCaCertificates()
	return nil
}

// edgeLinkTLS returns the TLS client configuration of the edge link: the
// replica's certificate and the roots data plane chains must lead to, from
// cert_file, key_file and ca_file when they are set, otherwise from WS11's
// CA, which issues this replica's certificate
// spiffe://zeroray/controlplane/<replica> in memory.
//
// With WS11's CA, the roots and the chain sent after the certificate come
// from edgeTrust, so a component CA rotation (ADR-0047) takes effect
// within edgeLinkTrustTTL plus one read without a restart (see edgeTrust
// for the exact window): data planes that renewed onto
// a new root are accepted, a retired root is refused, and the chain
// includes every live root, by which a joining replica pins the control
// plane (ADR-0003 decision 3).
//
// The returned function keeps the roots current; the caller runs it for as
// long as the edge link runs. It is nil with certificate files.
func edgeLinkTLS(cfg *Config, replica string, ca PKI, logger *slog.Logger) (*tls.Config, func(context.Context), error) {
	trust := &edgeTrust{ca: ca, ttl: edgeLinkTrustTTL, logger: logger}
	tlsCfg, err := edgeLinkTLSWithTrust(cfg, replica, ca, trust)
	if err != nil || cfg.EdgeLink.CertFile != "" {
		return tlsCfg, nil, err
	}
	return tlsCfg, trust.run, nil
}

func edgeLinkTLSWithTrust(cfg *Config, replica string, ca PKI, trust *edgeTrust) (*tls.Config, error) {
	authorize := mtls.AllowRoles(mtls.RoleDataPlane)
	if cfg.EdgeLink.CertFile != "" {
		kp, err := mtls.NewFileKeyPair(cfg.EdgeLink.CertFile, cfg.EdgeLink.KeyFile)
		if err != nil {
			return nil, err
		}
		roots, err := mtls.LoadCertPool(cfg.EdgeLink.CAFile)
		if err != nil {
			return nil, err
		}
		return mtls.MutualClientConfig(kp.GetClientCertificate, roots, authorize)
	}
	if ca == nil {
		return nil, errors.New("cert_file, key_file and ca_file are required without key_provider pkcs11")
	}
	ctx, cancel := context.WithTimeout(context.Background(), primeTimeout)
	defer cancel()
	if _, _, err := trust.get(ctx); err != nil {
		return nil, err
	}
	if _, err := ca.ControlPlaneCertificate(ctx, replica); err != nil {
		return nil, fmt.Errorf("control plane certificate for replica %q: %w", replica, err)
	}
	getCert := func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		ctx := context.Background()
		if cri != nil && cri.Context() != nil {
			ctx = cri.Context()
		}
		c, err := ca.ControlPlaneCertificate(ctx, replica)
		if err != nil {
			return nil, err
		}
		_, chain, err := trust.get(ctx)
		if err != nil {
			return nil, err
		}
		out := *c
		out.Certificate = append(slices.Clip(c.Certificate), chain...)
		return &out, nil
	}
	// The pool given here is replaced per handshake below.
	base, err := mtls.MutualClientConfig(getCert, x509.NewCertPool(), authorize)
	if err != nil {
		return nil, err
	}
	base.VerifyConnection = func(cs tls.ConnectionState) error {
		ctx, cancel := context.WithTimeout(context.Background(), edgeLinkTrustTimeout)
		defer cancel()
		roots, _, err := trust.get(ctx)
		if err != nil {
			return err
		}
		current, err := mtls.MutualClientConfig(getCert, roots, authorize)
		if err != nil {
			return err
		}
		return current.VerifyConnection(cs)
	}
	return base, nil
}
