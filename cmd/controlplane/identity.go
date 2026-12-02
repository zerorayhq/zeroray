package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/rbac"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
)

// adminSessionCookie is the admin session cookie (IF-1, section 8.3).
const adminSessionCookie = "__Host-zeroray-admin"

// identityAuth authenticates Admin API callers with WS2: a bearer token
// (an API token or the configured break-glass token) or the admin session
// cookie. The handlers see the caller as contracts.Principal (stored by
// the rbac middleware) and the request source as contracts.RequestSource,
// which WS2's handlers use for audit entries.
type identityAuth struct{ a adminAuthenticator }

// adminAuthenticator is the part of *identity.Authenticator the Admin API
// uses.
type adminAuthenticator interface {
	AuthenticateBearer(ctx context.Context, token string, src contracts.RequestSource) (contracts.Principal, error)
	AuthenticateSession(ctx context.Context, cookie string, src contracts.RequestSource) (contracts.Principal, error)
}

var _ rbac.ContextAuthenticator = identityAuth{}

// AuthenticateAdmin implements rbac.Authenticator.
func (i identityAuth) AuthenticateAdmin(r *http.Request) (rbac.Principal, error) {
	_, p, err := i.AuthenticateAdminContext(r)
	return p, err
}

// AuthenticateAdminContext implements rbac.ContextAuthenticator. Errors
// keep WS2's problem kind, so a rate-limited caller gets 429.
func (i identityAuth) AuthenticateAdminContext(r *http.Request) (context.Context, rbac.Principal, error) {
	ctx := r.Context()
	src := contracts.RequestSource{ClientIP: clientIP(r), UserAgent: r.UserAgent(), RequestID: logging.RequestID(ctx)}
	var p contracts.Principal
	var err error
	if tok, ok := bearerToken(r); ok {
		p, err = i.a.AuthenticateBearer(ctx, tok, src)
	} else if c, cerr := r.Cookie(adminSessionCookie); cerr == nil && c.Value != "" {
		// WS2 checks the session-bound X-Zeroray-CSRF token on every
		// call that is not GET, HEAD or OPTIONS, from the request that
		// identity.AdminRequestMiddleware around the Admin API provides
		// (ADR-0044 decision 4, section 8.3).
		p, err = i.a.AuthenticateSession(ctx, c.Value, src)
	} else {
		err = rbac.ErrUnauthenticated
	}
	if err != nil {
		return ctx, rbac.Principal{}, err
	}
	if p.Name == "" {
		p.Name = p.ID
	}
	return contracts.WithRequestSource(ctx, src), p, nil
}

func bearerToken(r *http.Request) (string, bool) {
	scheme, tok, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(tok) == "" {
		return "", false
	}
	return strings.TrimSpace(tok), true
}

// clientIP is the peer address of the Admin API connection. Admin
// browsers in the management network connect directly (section 4.1). WS2
// counts failed attempts per address, so the Admin API must not sit behind
// a proxy or NodePort that rewrites source addresses: all callers would
// share one failure budget.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// lateRevoker breaks the construction cycle between WS2 and WS3: the
// identity service needs a GrantRevoker, and the policy engine that
// implements it needs the identity service's session readers. It forwards
// to the policy engine's revoker once set.
type lateRevoker struct {
	r atomic.Pointer[contracts.GrantRevoker]
}

var _ contracts.GrantRevoker = (*lateRevoker)(nil)

var errNoRevoker = errors.New("grant revoker not configured yet")

func (l *lateRevoker) set(r contracts.GrantRevoker) { l.r.Store(&r) }

func (l *lateRevoker) get() (contracts.GrantRevoker, error) {
	r := l.r.Load()
	if r == nil {
		return nil, errNoRevoker
	}
	return *r, nil
}

func (l *lateRevoker) RevokeSession(ctx context.Context, sessionID, reason string) error {
	r, err := l.get()
	if err != nil {
		return err
	}
	return r.RevokeSession(ctx, sessionID, reason)
}

func (l *lateRevoker) RevokeUser(ctx context.Context, userID, reason string) error {
	r, err := l.get()
	if err != nil {
		return err
	}
	return r.RevokeUser(ctx, userID, reason)
}

func (l *lateRevoker) RevokeRay(ctx context.Context, rayID, reason string) error {
	r, err := l.get()
	if err != nil {
		return err
	}
	return r.RevokeRay(ctx, rayID, reason)
}

func (l *lateRevoker) RevokeApplication(ctx context.Context, applicationID string, reason edgev1.RevocationReason) error {
	r, err := l.get()
	if err != nil {
		return err
	}
	return r.RevokeApplication(ctx, applicationID, reason)
}
