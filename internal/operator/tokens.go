package operator

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// TokenExpiryWarning is how long before expiry the operator warns with an
// Event (ADR-0085 decision 7).
const TokenExpiryWarning = 30 * 24 * time.Hour

// TokenExpiryReminder is the least time between two TokenExpiring Events for
// the same token, so the warning is not repeated on every reconcile.
const TokenExpiryReminder = 24 * time.Hour

// TokenStore holds the two API tokens, read from Secrets in the operator
// namespace and read again every refresh interval, so a rotated Secret is
// used without a restart (ADR-0085 decision 7). Token values are never
// logged.
type TokenStore struct {
	reader    client.Reader
	namespace string
	cfg       Tokens
	log       *slog.Logger
	metrics   *Metrics
	// API, when set, checks each new token's roles and expiry with GET /me.
	API *AdminAPI

	mu      sync.RWMutex
	tokens  map[Role]string
	expires map[Role]time.Time
	// warned is when the TokenExpiring Event was last emitted for the
	// current token of a role; reset when the token changes.
	warned map[Role]time.Time
}

// NewTokenStore returns a store that reads the configured Secrets with
// reader (uncached, so the operator needs only get on the two Secrets).
func NewTokenStore(reader client.Reader, namespace string, cfg Tokens, log *slog.Logger, m *Metrics) *TokenStore {
	return &TokenStore{reader: reader, namespace: namespace, cfg: cfg, log: log, metrics: m,
		tokens: map[Role]string{}, expires: map[Role]time.Time{}, warned: map[Role]time.Time{}}
}

// Token implements TokenSource.
func (s *TokenStore) Token(role Role) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tokens[role]
	return t, ok && t != ""
}

// Has reports whether a token is configured and loaded for role.
func (s *TokenStore) Has(role Role) bool {
	_, ok := s.Token(role)
	return ok
}

// ExpiringSoon returns the expiry of the role's token when it is within
// TokenExpiryWarning of now.
func (s *TokenStore) ExpiringSoon(role Role, now time.Time) (time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.expires[role]
	return t, ok && t.Sub(now) < TokenExpiryWarning
}

// ExpiryWarning reports whether a TokenExpiring Event is due for the role's
// token: it expires within TokenExpiryWarning, and no Event was emitted for
// this token within TokenExpiryReminder. A true result records now, so the
// Event goes out once per token and day, not on every reconcile.
func (s *TokenStore) ExpiryWarning(role Role, now time.Time) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.expires[role]
	if !ok || t.Sub(now) >= TokenExpiryWarning {
		return time.Time{}, false
	}
	if last, ok := s.warned[role]; ok && now.Sub(last) < TokenExpiryReminder {
		return time.Time{}, false
	}
	s.warned[role] = now
	return t, true
}

// Refresh reads both Secrets once.
func (s *TokenStore) Refresh(ctx context.Context) {
	for role, sk := range map[Role]SecretKey{
		RoleSystemAdministrator: s.cfg.SystemAdministrator,
		RolePolicyAdministrator: s.cfg.PolicyAdministrator,
	} {
		if !sk.Configured() {
			continue
		}
		var sec corev1.Secret
		err := s.reader.Get(ctx, types.NamespacedName{Namespace: s.namespace, Name: sk.Secret}, &sec)
		tok := ""
		switch {
		case apierrors.IsNotFound(err):
			s.log.Warn("API token Secret not found", "role", string(role), "source_name", sk.Secret)
		case err != nil:
			s.log.Warn("API token Secret not readable", "role", string(role), "source_name", sk.Secret, "error", err)
			continue // keep the last value on a transient error
		default:
			tok = strings.TrimSpace(string(sec.Data[sk.Key]))
			if tok == "" {
				s.log.Warn("API token Secret has no value under its key", "role", string(role), "source_name", sk.Secret, "source_key", sk.Key)
			}
		}
		s.mu.Lock()
		changed := s.tokens[role] != tok
		s.tokens[role] = tok
		if changed {
			// The expiry and the warning belong to the old token.
			delete(s.expires, role)
			delete(s.warned, role)
		}
		s.mu.Unlock()
		if changed && s.metrics != nil {
			s.metrics.TokenExpiry.DeleteLabelValues(roleLabel(role))
		}
		if changed && tok != "" {
			s.log.Info("API token loaded", "role", string(role), "source_name", sk.Secret)
			s.check(ctx, role)
		}
	}
}

// check reads GET /me for a new token: a token without its role is logged,
// and the expiry is kept for the metric and the warning Event.
func (s *TokenStore) check(ctx context.Context, role Role) {
	if s.API == nil {
		return
	}
	p, err := s.API.Me(ctx, role)
	if err != nil {
		s.log.Warn("API token check failed", "role", string(role), "error", err)
		return
	}
	if !slices.Contains(p.Roles, string(role)) {
		s.log.Warn("API token does not hold its role; the kinds it serves will report Forbidden",
			"role", string(role), "granted_roles", strings.Join(p.Roles, ","))
	}
	if p.ExpiresAt != nil {
		s.mu.Lock()
		s.expires[role] = *p.ExpiresAt
		s.mu.Unlock()
		if s.metrics != nil {
			s.metrics.TokenExpiry.WithLabelValues(roleLabel(role)).Set(float64(p.ExpiresAt.Unix()))
		}
	}
}

// Start implements manager.Runnable: it refreshes until ctx ends.
func (s *TokenStore) Start(ctx context.Context) error {
	t := time.NewTicker(s.cfg.RefreshInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			s.Refresh(ctx)
		}
	}
}

// NeedLeaderElection implements manager.LeaderElectionRunnable: every
// replica keeps its tokens current, so a new leader starts with them.
func (s *TokenStore) NeedLeaderElection() bool { return false }
