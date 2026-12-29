package identity

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	platformmetrics "github.com/zerorayhq/zeroray/internal/platform/metrics"
)

// Service is the identity and session service. Create it with New, start
// its background jobs with Run, and hand its parts to WS1 through the
// accessor methods.
type Service struct {
	// touches are the deferred session touches (touch.go).
	touches  touchQueue
	cfg      Config
	db       *pgxpool.Pool
	env      *envelope.Envelope
	audit    contracts.AuditSink
	revoker  contracts.GrantRevoker
	settings contracts.SettingsReader
	apps     contracts.ApplicationReader
	notifier contracts.RevisionNotifier
	log      *slog.Logger
	http     *http.Client
	nowFn    func() time.Time
	// graphURL is the Microsoft Graph base URL; tests point it at a fake.
	graphURL string

	providers *providerCache
	limiter   *rateLimiter
	wake      chan struct{}

	// breakGlassHash is the SHA-256 of the configured break-glass token;
	// nil when it is disabled.
	breakGlassHash []byte
	breakGlassID   string

	// The break-glass account (ADR-0044); breakGlassPassword is nil when
	// no account is configured.
	breakGlassUser     string
	breakGlassPassword *argon2idHash
	breakGlassTOTP     []byte

	refreshing sync.WaitGroup

	// metrics counts sign-ins; nil counts nothing.
	metrics *platformmetrics.ControlPlane
}

// New creates the service. It does not touch the database; Run and the
// request handlers do.
func New(deps Deps, cfg Config) (*Service, error) {
	if err := deps.validate(); err != nil {
		return nil, err
	}
	cfg = cfg.withDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	s := &Service{
		cfg:      cfg,
		db:       deps.DB,
		env:      deps.Envelope,
		audit:    deps.Audit,
		revoker:  deps.Revoker,
		settings: deps.Settings,
		apps:     deps.Applications,
		notifier: deps.Notifier,
		log:      deps.Logger,
		http:     deps.HTTPClient,
		nowFn:    deps.Now,
		wake:     make(chan struct{}, 1),
		graphURL: defaultGraphURL,
		metrics:  deps.Metrics,
	}
	if s.log == nil {
		s.log = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if s.http == nil {
		s.http = &http.Client{Timeout: 15 * time.Second}
	}
	if s.nowFn == nil {
		s.nowFn = time.Now
	}
	s.providers = newProviderCache(s)
	s.limiter = newRateLimiter(cfg.LoginRatePerMinute, time.Minute, s.now)
	// A constant ID for the break-glass principal (token and account):
	// deriving it from a secret would let anyone who reads audit data test
	// guesses offline.
	s.breakGlassID = stableID("zeroray/break-glass", "")
	if cfg.BreakGlassToken != "" {
		s.breakGlassHash = hashSecret(cfg.BreakGlassToken)
	}
	if cfg.BreakGlassPasswordHash != "" {
		// Validate checked both values.
		s.breakGlassPassword, _ = parseArgon2id(cfg.BreakGlassPasswordHash)
		s.breakGlassTOTP, _ = decodeTOTPSecret(cfg.BreakGlassTOTPSecret)
		s.breakGlassUser = cfg.BreakGlassUsername
		if s.breakGlassUser == "" {
			s.breakGlassUser = "breakglass"
		}
	}
	return s, nil
}

func (s *Service) now() time.Time { return s.nowFn() }

// storedNow is now at the precision PostgreSQL stores (microseconds), for
// timestamps that a write response returns without reading the row back,
// so that the write and a following read agree (issue #190).
func (s *Service) storedNow() time.Time { return s.nowFn().Truncate(time.Microsecond) }

// Run runs the background jobs until ctx ends: outbox delivery, the session
// expiry sweep, claim refresh and cleanup of stale login transactions. Every
// control plane replica runs it; the jobs coordinate through row locks.
func (s *Service) Run(ctx context.Context) error {
	sweep := time.NewTicker(s.cfg.SweepInterval)
	defer sweep.Stop()
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	defer s.refreshing.Wait()
	// The three jobs run independently, so a slow identity provider during
	// refresh never delays revocations or the expiry sweep.
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-sweep.C:
				if _, err := s.SweepExpired(ctx); err != nil && ctx.Err() == nil {
					s.log.Error("identity: session sweep failed", slog.Any("error", err))
				}
				if err := s.cleanupLogins(ctx); err != nil && ctx.Err() == nil {
					s.log.Error("identity: login transaction cleanup failed", slog.Any("error", err))
				}
			}
		}
	})
	wg.Go(func() {
		tick := time.NewTicker(s.cfg.SweepInterval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				s.refreshDue(ctx)
			}
		}
	})
	wg.Go(func() { s.runTouches(ctx) })
	s.kick()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			// Deliver what is already committed before stopping.
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			_ = s.Flush(fctx)
			cancel()
			return nil
		case <-s.wake:
			s.runDispatch(ctx)
		case <-poll.C:
			s.runDispatch(ctx)
		}
	}
}

func (s *Service) runDispatch(ctx context.Context) {
	if err := s.Flush(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("identity: outbox delivery failed", slog.Any("error", err))
	}
}

// AuthService returns the Edge API AuthService implementation (IF-2), for
// contracts.EdgeImplementations.Auth.
func (s *Service) AuthService() edgev1.AuthServiceServer { return &authServer{s: s} }

// IdentityProvidersHandlers returns the Admin API identity provider area.
func (s *Service) IdentityProvidersHandlers() contracts.IdentityProvidersHandlers {
	return &idpHandlers{s: s}
}

// SessionsHandlers returns the Admin API sessions area (FR-IDN-07).
func (s *Service) SessionsHandlers() contracts.SessionsHandlers { return &sessionHandlers{s: s} }

// APITokensHandlers returns the Admin API API token area.
func (s *Service) APITokensHandlers() contracts.APITokensHandlers { return &tokenHandlers{s: s} }

// AdminAuthenticationHandlers returns the Admin API authentication area.
func (s *Service) AdminAuthenticationHandlers() contracts.AdminAuthenticationHandlers {
	return &adminAuthHandlers{s: s}
}

// AdminRoleMappingsHandlers returns the Admin API admin role mapping area.
func (s *Service) AdminRoleMappingsHandlers() contracts.AdminRoleMappingsHandlers {
	return &roleMappingHandlers{s: s}
}

// IdentityReader returns read access to identity providers for other
// workstreams.
func (s *Service) IdentityReader() contracts.IdentityReader { return &identityReader{s: s} }

// SessionReader returns read access to sessions for other workstreams.
func (s *Service) SessionReader() contracts.SessionReader { return &sessionReader{s: s} }

// SessionTerminator returns the session terminator used by WS3 for pushed
// deny verdicts (IF-9).
func (s *Service) SessionTerminator() contracts.SessionTerminator { return &sessionTerminator{s: s} }

// Authenticator returns the Admin API caller authentication used by WS1's
// middleware.
func (s *Service) Authenticator() *Authenticator { return &Authenticator{s: s} }
