package harness

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// ErrNoAdminClient is returned by AdminLoginAs when the identity provider has
// no admin_client, so that no person can log in to the admin UI with it
// (section 5.2).
var ErrNoAdminClient = errors.New("the identity provider has no admin_client")

// AdminSession is a person logged in to the admin UI: a Browser holding the
// admin session cookie and an IF-1 client that sends it with the CSRF token.
// Unlike the API token clients of System, it acts as a person, which
// approving an access request requires (ADR-0069 decision 5).
type AdminSession struct {
	User    User
	Browser *Browser
	API     *adminapi.ClientWithResponses
	Me      adminapi.Principal
}

// AdminLoginAs logs user in to the admin UI through the identity provider's
// admin_client (GET /auth/start of IF-1, then the identity provider's forms)
// and loads GET /me. adminURL is the IF-1 base URL including /api/admin/v1.
func AdminLoginAs(ctx context.Context, sys System, adminURL string, idp uuid.UUID, user User) (*AdminSession, error) {
	res, err := sys.Admin().GetIdentityProviderWithResponse(ctx, idp)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("get identity provider: status %d", res.StatusCode())
	}
	if res.JSON200.AdminClient == nil {
		return nil, ErrNoAdminClient
	}
	base, err := url.Parse(adminURL)
	if err != nil || base.Host == "" {
		return nil, errors.New("admin URL must be absolute")
	}
	b := NewBrowser(sys.Transport())
	o := LoginOptions{User: user, TOTP: sys.TOTP()}.withClock(ctx)
	q := url.Values{"idp": {idp.String()}, "return_to": {"/"}}
	page, err := b.Get(ctx, strings.TrimRight(adminURL, "/")+"/auth/start?"+q.Encode())
	if err != nil {
		return nil, fmt.Errorf("start admin login: %w", err)
	}
	page, err = idpForms(ctx, b, page, base.Hostname(), o)
	if err != nil {
		return nil, fmt.Errorf("admin login as %s: %w", user.Username, err)
	}
	// The callback redirects into the admin UI; a 403 there means the
	// user's groups map to no admin role.
	if page.Status == http.StatusForbidden || page.Status == http.StatusBadRequest {
		return nil, fmt.Errorf("admin login as %s ended on %s with status %d", user.Username, page.URL.Path, page.Status)
	}
	s := &AdminSession{User: user, Browser: b}
	s.API, err = adminapi.NewClientWithResponses(adminURL,
		adminapi.WithHTTPClient(b.Client),
		adminapi.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
			if r.Method != http.MethodGet && s.Me.CsrfToken != nil {
				r.Header.Set("X-Zeroray-CSRF", *s.Me.CsrfToken)
			}
			return nil
		}))
	if err != nil {
		return nil, err
	}
	me, err := s.API.GetCurrentPrincipalWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if me.JSON200 == nil {
		return nil, fmt.Errorf("GET /me after admin login as %s: status %d", user.Username, me.StatusCode())
	}
	s.Me = *me.JSON200
	return s, nil
}

// Logout ends the admin session (POST /auth/logout).
func (s *AdminSession) Logout(ctx context.Context) error {
	res, err := s.API.AdminLogoutWithResponse(ctx)
	if err != nil {
		return err
	}
	if res.StatusCode() != http.StatusNoContent {
		return fmt.Errorf("admin logout: status %d", res.StatusCode())
	}
	return nil
}
