package pki

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// Lifetimes and intervals (sections 4.5, 6.5, 8.2; ADR-0011).
const (
	DefaultRayCertLifetime       = 30 * 24 * time.Hour
	DefaultComponentCertLifetime = 7 * 24 * time.Hour
	DefaultCALifetime            = 10 * 365 * 24 * time.Hour
	DefaultSignerRotation        = 24 * time.Hour
	// DefaultSignerPropagation is how long a new signer key is published
	// before it signs (api/spec/access-grant.md section 4, step 2).
	DefaultSignerPropagation = 60 * time.Second
	// MinTokenLifetime is the shortest enrollment token lifetime (IF-1
	// expires_in_seconds minimum).
	MinTokenLifetime = 5 * time.Minute
	// MaxRayTokenLifetime is the longest ray enrollment token
	// lifetime and its default (section 4.5).
	MaxRayTokenLifetime = 24 * time.Hour
	// MaxDataPlaneTokenLifetime is the longest data plane join token
	// lifetime; DefaultDataPlaneTokenLifetime its default (section 5.13,
	// issue #64).
	MaxDataPlaneTokenLifetime     = 365 * 24 * time.Hour
	DefaultDataPlaneTokenLifetime = 30 * 24 * time.Hour
	// clockSkew backdates certificates so peers with a slightly slow clock
	// accept them.
	clockSkew = time.Minute
)

// Config tunes the PKI. Zero values take the defaults above.
type Config struct {
	// TunnelEndpoints are returned to enrolling rays (IF-4), normally
	// tunnel.<base-domain>:443. Required for ray enrollment.
	TunnelEndpoints []string
	// RayCertLifetime is 30 days (section 8.2).
	RayCertLifetime time.Duration
	// ComponentCertLifetime is 7 days for data plane and control plane
	// certificates (section 8.2).
	ComponentCertLifetime time.Duration
	// LeafBackdate moves the NotBefore of ray and component
	// certificates back so peers with a slightly slow clock accept them;
	// one minute by default. End-to-end tests that renew certificates of a
	// few seconds in real time set it to a second, because renewal is due at
	// two thirds of NotAfter minus NotBefore (issue #130). Tests only: a
	// smaller backdate in production makes replicas with a slow clock refuse
	// fresh certificates. New rejects a negative value and one of half the
	// shortest leaf lifetime or more, which would make a certificate due for
	// renewal when it is issued.
	LeafBackdate time.Duration
	// CALifetime is the lifetime of a new component CA root.
	CALifetime time.Duration
	// SignerRotation is 24 hours (section 6.5).
	SignerRotation time.Duration
	// SignerPropagation is 60 seconds (api/spec/access-grant.md section 4).
	SignerPropagation time.Duration
	// EnrollRate and EnrollBurst limit enroll and join attempts per client
	// IP (section 8.3). Defaults: one per 10 seconds, burst 5.
	EnrollRate  time.Duration
	EnrollBurst int
	// ACMEHTTPClient is used for ACME requests, for example with the root of
	// a private ACME CA. Nil means http.DefaultClient.
	ACMEHTTPClient *http.Client
	// ACMEAllowInsecureDirectory accepts http ACME directory URLs. Tests only.
	ACMEAllowInsecureDirectory bool
	// DNSPropagationDelay is waited once per order, after its DNS-01 records are
	// presented and before the CA is asked to validate them. Zero means no wait: providers
	// return from Present once their authoritative servers serve the record.
	DNSPropagationDelay time.Duration
	// MasterKeySwitchGrace is how long a master key rotation waits before
	// re-wrapping, so every replica has switched to the new key (default two
	// DefaultMasterKeyPoll intervals, ADR-0046).
	MasterKeySwitchGrace time.Duration
	// RewrapBatch is the number of rows a rewrapper examines per call
	// during master key rotation (default DefaultRewrapBatch).
	RewrapBatch int
	// CAPublishWindow is how long a new component CA root is trusted before
	// it signs (default DefaultCAPublishWindow, ADR-0047). Installations
	// without rays may shorten it to the data plane revision delay.
	CAPublishWindow time.Duration
	// CARotateBefore starts an automatic root rotation this long before the
	// current root expires (default DefaultCARotateBefore). It must exceed
	// the publish window plus the retirement delay, and leave a new root
	// time to retire its predecessor before its own rotation is due.
	CARotateBefore time.Duration
	// DisableCAAutoRotate turns the automatic root rotation off; operators
	// then rotate with RotateComponentCA. Retirement stays automatic.
	DisableCAAutoRotate bool
	// AllowSoftwareKeys accepts a KeyStore that is not a PKCS#11 token.
	// Tests only; the control plane never sets it (FR-CRT-04).
	AllowSoftwareKeys bool
}

func (c Config) withDefaults() Config {
	if c.RayCertLifetime == 0 {
		c.RayCertLifetime = DefaultRayCertLifetime
	}
	if c.ComponentCertLifetime == 0 {
		c.ComponentCertLifetime = DefaultComponentCertLifetime
	}
	if c.LeafBackdate == 0 {
		c.LeafBackdate = clockSkew
	}
	if c.CALifetime == 0 {
		c.CALifetime = DefaultCALifetime
	}
	if c.SignerRotation == 0 {
		c.SignerRotation = DefaultSignerRotation
	}
	if c.SignerPropagation == 0 {
		c.SignerPropagation = DefaultSignerPropagation
	}
	if c.MasterKeySwitchGrace == 0 {
		c.MasterKeySwitchGrace = DefaultMasterKeySwitchGrace
	}
	if c.RewrapBatch == 0 {
		c.RewrapBatch = DefaultRewrapBatch
	}
	if c.CAPublishWindow == 0 {
		c.CAPublishWindow = DefaultCAPublishWindow
	}
	if c.CARotateBefore == 0 {
		c.CARotateBefore = DefaultCARotateBefore
	}
	if c.EnrollRate == 0 {
		c.EnrollRate = 10 * time.Second
	}
	if c.EnrollBurst == 0 {
		c.EnrollBurst = 5
	}
	return c
}

// Deps are the collaborators of the PKI service.
type Deps struct {
	// DB is the control plane database with the WS11 migrations applied.
	DB *pgxpool.Pool
	// Keys holds the CA and signer keys: a PKCS#11 token in production.
	Keys KeyStore
	// Envelope seals server certificate private keys with the master key
	// (NFR-SEC-04).
	Envelope *envelope.Envelope
	// MasterKeys is the envelope's master key provider, for master key
	// rotation (ADR-0046): the envelope.PKCS11Provider the control plane
	// opened. Optional; without it rotation is unavailable.
	MasterKeys MasterKeyRing
	// MasterKeyDestroyer deletes retired master keys from the token: the
	// PKCS11KeyStore. Optional; without it RetireMasterKey is refused.
	MasterKeyDestroyer MasterKeyDestroyer
	// Rewrappers re-wrap other workstreams' sealed columns during master key
	// rotation (#131). WS11's own columns are always included; more can be
	// added later with RegisterRewrapper. New rejects a nil entry.
	Rewrappers []contracts.SealedRewrapper
	// Audit receives the system events of enrollment, join, issuance and
	// key rotation (IF-8). Required.
	Audit contracts.AuditSink
	// Notifier publishes a configuration revision after certificates, the
	// trust bundle or the signer keys change. Optional.
	Notifier contracts.RevisionNotifier
	// Rays checks that a ray group exists when a token is
	// created. Optional until WS1 provides it.
	Rays contracts.RayReader
	// RayObserver learns about ray enrollment, renewal and
	// revocation inside the PKI transaction (issue #93). Optional.
	RayObserver RayObserver
	// Secrets reads Kubernetes TLS secrets for the kubernetes_secret source.
	// Optional.
	Secrets SecretReader
	// LinkCloser closes this control plane replica's edge links to a data
	// plane replica right after its revocation (WS1, ADR-0049). Optional:
	// without it the links close on the next edge link check (ADR-0052).
	LinkCloser contracts.DataPlaneLinkCloser
	// DataPlaneStatus reports the edge links of data plane replicas for
	// the Admin API (WS1). Optional: without it, or when it fails, replicas
	// show as offline.
	DataPlaneStatus DataPlaneStatusSource
	// DNSProviders are the DNS-01 providers by name, for example
	// "google-cloud-dns" (section 5.14). Optional; without one, ACME
	// certificates cannot use dns-01.
	DNSProviders map[string]DNSProvider
	// Challenges delivers HTTP-01 and TLS-ALPN-01 responses to the data
	// planes. Optional; without it only dns-01 is available (ADR-0045).
	Challenges ChallengePublisher
	// Actor names the authenticated administrator for created_by. It
	// defaults to the name of the contracts.Principal in the context.
	Actor func(context.Context) string
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Now defaults to time.Now; tests move the clock.
	Now func() time.Time
}

// Service implements the WS11 contracts on top of the database and the key
// store. All methods are safe for concurrent use, and several control plane
// replicas may share one database: state changes take row or advisory locks.
type Service struct {
	cfg        Config
	db         *pgxpool.Pool
	keys       KeyStore
	env        *envelope.Envelope
	audit      contracts.AuditSink
	notify     contracts.RevisionNotifier
	groups     contracts.RayReader
	observe    RayObserver
	secrets    SecretReader
	actor      func(context.Context) string
	log        *slog.Logger
	now        func() time.Time
	limiter    *ipLimiter
	cpCerts    controlPlaneCert
	dns        map[string]DNSProvider
	challenges ChallengePublisher
	// acmeKick replaces the background order in tests.
	acmeKick func(uuid.UUID)

	ring       MasterKeyRing
	destroyer  MasterKeyDestroyer
	rewrapMu   sync.Mutex
	rewrappers []contracts.SealedRewrapper
	// joinCerts caches control plane join certificates per replica and root.
	joinCerts controlPlaneCert
	// linkCloser and dpStatus come from WS1 (ADR-0049).
	linkCloser contracts.DataPlaneLinkCloser
	dpStatus   DataPlaneStatusSource
	// auditOutbox replaces adminaudit.Append in tests.
	auditOutbox auditOutboxFunc
	// signers caches the active signer key (ADR-0089 decision 4).
	signers signerCache
	// rayRevs caches signed RayRevocation messages (ADR-0094).
	rayRevs rayRevocationCache
	// rayRevSlots bounds the ray revocation signatures in flight.
	rayRevSlots chan struct{}
}

// New validates the dependencies and returns the service. It does not touch
// the database or the token; call Bootstrap at startup.
func New(cfg Config, d Deps) (*Service, error) {
	cfg = cfg.withDefaults()
	if cfg.LeafBackdate < 0 {
		return nil, errors.New("pki: LeafBackdate must not be negative")
	}
	if shortest := min(cfg.ComponentCertLifetime, cfg.RayCertLifetime); 2*cfg.LeafBackdate >= shortest {
		return nil, fmt.Errorf("pki: LeafBackdate %s must be less than half the shortest leaf lifetime %s", cfg.LeafBackdate, shortest)
	}
	if d.DB == nil || d.Keys == nil || d.Audit == nil {
		return nil, errors.New("pki: DB, Keys and Audit are required")
	}
	if err := cfg.validateCARotation(); err != nil {
		return nil, err
	}
	if !d.Keys.Hardware() && !cfg.AllowSoftwareKeys {
		return nil, errors.New("pki: CA and signer keys must live in a PKCS#11 token (FR-CRT-04)")
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Actor == nil {
		d.Actor = principalName
	}
	s := &Service{
		cfg: cfg, db: d.DB, keys: d.Keys, env: d.Envelope, audit: d.Audit, notify: d.Notifier,
		groups: d.Rays, observe: d.RayObserver, secrets: d.Secrets,
		linkCloser: d.LinkCloser, dpStatus: d.DataPlaneStatus, actor: d.Actor, log: d.Logger, now: d.Now,
		dns: map[string]DNSProvider{}, challenges: d.Challenges,
		rayRevSlots: make(chan struct{}, maxRayRevocationSigning),
	}
	for name, p := range d.DNSProviders {
		if p != nil {
			s.dns[name] = p
		}
	}
	s.ring, s.destroyer = d.MasterKeys, d.MasterKeyDestroyer
	for i, r := range d.Rewrappers {
		if isNilRewrapper(r) {
			return nil, fmt.Errorf("%w in Deps.Rewrappers[%d]", errNilRewrapper, i)
		}
	}
	s.rewrappers = append([]contracts.SealedRewrapper(nil), d.Rewrappers...)
	s.limiter = newIPLimiter(cfg.EnrollRate, cfg.EnrollBurst, d.Now)
	return s, nil
}

// Bootstrap creates the component CA and the first signer key when they do
// not exist yet (section 5.11: the CA is created at install time). Every
// replica may call it; the first one creates the keys.
func (s *Service) Bootstrap(ctx context.Context) error {
	if _, err := s.ensureCA(ctx); err != nil {
		return err
	}
	_, err := s.RotateSignerIfDue(ctx)
	return err
}

// changed asks the control plane to publish a configuration revision. A
// failure is logged, not returned: the change is committed, and the next
// revision carries it.
func (s *Service) changed(ctx context.Context, reason string) {
	if s.notify == nil {
		return
	}
	if err := s.notify.ConfigChanged(ctx, reason); err != nil {
		s.log.WarnContext(ctx, "publish configuration revision", "reason", reason, "error", err)
	}
}

func newID() (uuid.UUID, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.Nil, fmt.Errorf("pki: generate ID: %w", err)
	}
	return id, nil
}

// advisory lock keys, one per kind of serialized state change.
const (
	lockCA     int64 = 0x4f53_0b11_0001
	lockSigner int64 = 0x4f53_0b11_0002
	// lockMasterKey serializes master key rotation starts;
	// lockMasterKeyRewrap lets one replica at a time run a re-wrap pass.
	lockMasterKey       int64 = 0x4f53_0b11_0003
	lockMasterKeyRewrap int64 = 0x4f53_0b11_0004
	// lockRayTrust serializes signing of RootRotation messages (ADR-0094).
	lockRayTrust int64 = 0x4f53_0b11_0005
	// lockRayRevocations lets one replica at a time sign the backlog of
	// ray revocations (ADR-0094).
	lockRayRevocations int64 = 0x4f53_0b11_0006
)

// principalName is the default Actor: the name of the Admin API principal
// that WS1's RBAC middleware stores in the context (contracts.Principal,
// issue #51), or "unknown" outside an authenticated request.
func principalName(ctx context.Context) string {
	if p, ok := contracts.PrincipalFromContext(ctx); ok && p.Name != "" {
		return p.Name
	}
	return "unknown"
}
