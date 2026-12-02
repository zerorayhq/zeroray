package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/rbac"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

type fakeAuth struct {
	err error
	// sessionErr is WS2's verdict on a session cookie call, for example
	// a missing CSRF token.
	sessionErr error
}

func (f fakeAuth) AuthenticateBearer(_ context.Context, token string, _ contracts.RequestSource) (contracts.Principal, error) {
	if f.err != nil {
		return contracts.Principal{}, f.err
	}
	if token != "good" {
		return contracts.Principal{}, problem.New(problem.KindUnauthenticated, "bad token")
	}
	return contracts.Principal{ID: "token-1", Name: "ci"}, nil
}

func (f fakeAuth) AuthenticateSession(_ context.Context, cookie string, _ contracts.RequestSource) (contracts.Principal, error) {
	if cookie != "session" {
		return contracts.Principal{}, problem.New(problem.KindUnauthenticated, "bad session")
	}
	if f.sessionErr != nil {
		return contracts.Principal{}, f.sessionErr
	}
	return contracts.Principal{ID: "user-1", Name: "admin@example.com"}, nil
}

// TestIdentityAuthCSRF covers the Admin API credentials (FR-ADM-03,
// section 8.3, ADR-0044 decision 4): a bearer token needs no CSRF header;
// a session cookie goes to WS2 for every method, which checks the CSRF
// token itself (TestAdminIdPLoginWired drives that through the real
// server); WS2's errors keep their kind so a rate-limited caller gets 429
// and a CSRF failure is not turned into success.
func TestIdentityAuthCSRF(t *testing.T) {
	cases := []struct {
		name, method, bearer, cookie string
		err, sessionErr              error
		wantID                       string
		wantKind                     problem.Kind
	}{
		{name: "bearer post", method: http.MethodPost, bearer: "good", wantID: "token-1"},
		{name: "wrong bearer", method: http.MethodGet, bearer: "bad", wantKind: problem.KindUnauthenticated},
		{name: "rate limited", method: http.MethodGet, bearer: "good", err: problem.New(problem.KindTooManyRequests, "slow down"), wantKind: problem.KindTooManyRequests},
		{name: "cookie get", method: http.MethodGet, cookie: "session", wantID: "user-1"},
		{name: "cookie post accepted by WS2", method: http.MethodPost, cookie: "session", wantID: "user-1"},
		{name: "cookie post refused by WS2", method: http.MethodPost, cookie: "session",
			sessionErr: problem.New(problem.KindPermissionDenied, "csrf"), wantKind: problem.KindPermissionDenied},
		{name: "wrong cookie", method: http.MethodPost, cookie: "other", wantKind: problem.KindUnauthenticated},
		{name: "no credentials", method: http.MethodGet},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(c.method, "/api/admin/v1/applications", nil)
			if c.bearer != "" {
				r.Header.Set("Authorization", "Bearer "+c.bearer)
			}
			if c.cookie != "" {
				r.AddCookie(&http.Cookie{Name: adminSessionCookie, Value: c.cookie})
			}
			ctx, p, err := identityAuth{a: fakeAuth{err: c.err, sessionErr: c.sessionErr}}.AuthenticateAdminContext(r)
			if c.wantID != "" {
				if err != nil || p.ID != c.wantID {
					t.Fatalf("principal %+v, err %v", p, err)
				}
				if src, ok := contracts.RequestSourceFromContext(ctx); !ok || src.ClientIP == "" {
					t.Fatalf("request source in context: %+v %v", src, ok)
				}
				return
			}
			if err == nil {
				t.Fatalf("authenticated as %+v", p)
			}
			if c.wantKind != "" && problem.KindOf(err) != c.wantKind {
				t.Fatalf("kind %v, want %v (%v)", problem.KindOf(err), c.wantKind, err)
			}
			if c.wantKind == "" && !errors.Is(err, rbac.ErrUnauthenticated) && problem.KindOf(err) != problem.KindUnauthenticated {
				t.Fatalf("error %v", err)
			}
		})
	}
}

// TestLateRevokerUnset proves that WS2 revocations before the policy
// engine is set fail instead of dereferencing nil (FR-POL-07).
func TestLateRevokerUnset(t *testing.T) {
	var l lateRevoker
	if err := l.RevokeSession(context.Background(), "s", "test"); !errors.Is(err, errNoRevoker) {
		t.Fatalf("unset revoker: %v", err)
	}
}
