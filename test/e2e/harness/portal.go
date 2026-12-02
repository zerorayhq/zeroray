package harness

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	portalapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/portal"
)

// PortalSession is a logged-in user: a Browser holding the portal session
// cookie and an IF-6 client that uses it.
type PortalSession struct {
	User    User
	Browser *Browser
	API     *portalapi.ClientWithResponses
	Me      portalapi.Me
}

// LoginAs logs user in through the identity provider (flow A steps 1 to 3)
// in a new Browser and loads GET /me.
func LoginAs(ctx context.Context, sys System, user User) (*PortalSession, error) {
	return LoginWithAgent(ctx, sys, user, "")
}

// LoginWithAgent is LoginAs from a Browser that sends userAgent on every
// request (Go's default when empty).
func LoginWithAgent(ctx context.Context, sys System, user User, userAgent string) (*PortalSession, error) {
	b := NewBrowser(sys.Transport())
	b.UserAgent = userAgent
	idp, err := sys.IdPID(ctx)
	if err != nil {
		return nil, err
	}
	if err := Login(ctx, b, LoginOptions{PortalURL: sys.PortalURL(), IdPID: idp.String(), User: user, TOTP: sys.TOTP()}); err != nil {
		return nil, fmt.Errorf("login as %s: %w", user.Username, err)
	}
	s := &PortalSession{User: user, Browser: b}
	s.API, err = portalapi.NewClientWithResponses(sys.PortalURL()+"/api/portal/v1",
		portalapi.WithHTTPClient(b.Client),
		portalapi.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
			if r.Method != http.MethodGet && s.Me.CsrfToken != "" {
				r.Header.Set("X-Zeroray-CSRF", s.Me.CsrfToken)
			}
			return nil
		}))
	if err != nil {
		return nil, err
	}
	me, err := s.API.GetMeWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if me.JSON200 == nil {
		return nil, fmt.Errorf("GET /me after login as %s: status %d", user.Username, me.StatusCode())
	}
	s.Me = *me.JSON200
	return s, nil
}

// Applications returns the launcher entries (FR-ACC-04).
func (s *PortalSession) Applications(ctx context.Context) ([]portalapi.PortalApplication, error) {
	res, err := s.API.ListApplicationsWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("list applications: status %d", res.StatusCode())
	}
	return res.JSON200.Items, nil
}

// Lists reports whether the launcher of s shows the application.
func (s *PortalSession) Lists(ctx context.Context, id uuid.UUID) (bool, error) {
	apps, err := s.Applications(ctx)
	if err != nil {
		return false, err
	}
	for _, a := range apps {
		if a.Id == id {
			return true, nil
		}
	}
	return false, nil
}

// Launch calls POST /applications/{id}:launch.
func (s *PortalSession) Launch(ctx context.Context, id uuid.UUID) (*portalapi.LaunchApplicationResponse, error) {
	return s.API.LaunchApplicationWithResponse(ctx, id, portalapi.LaunchApplicationJSONRequestBody{})
}

// Logout calls POST /logout and then visits the identity provider's
// end-session URL the portal returns, as the portal does in a browser, so
// that no identity provider session can log the user in again silently.
func (s *PortalSession) Logout(ctx context.Context) error {
	res, err := s.API.LogoutWithResponse(ctx)
	if err != nil {
		return err
	}
	if res.StatusCode() != http.StatusOK {
		return fmt.Errorf("logout: status %d", res.StatusCode())
	}
	if res.JSON200 != nil && res.JSON200.RedirectUrl != nil && *res.JSON200.RedirectUrl != "" {
		if _, err := s.Browser.Get(ctx, *res.JSON200.RedirectUrl); err != nil {
			return fmt.Errorf("identity provider end-session: %w", err)
		}
	}
	return nil
}

// WaitListed waits until the launcher of s lists the application (want) or
// checks once that it does not (!want). Configuration reaches the data
// planes asynchronously (section 5.1), so only the positive state is polled;
// callers establish a negative check after a positive control.
func (s *PortalSession) WaitListed(ctx context.Context, timeout time.Duration, id uuid.UUID, want bool) error {
	if !want {
		listed, err := s.Lists(ctx, id)
		if err != nil {
			return err
		}
		if listed {
			return fmt.Errorf("launcher of %s lists application %s", s.User.Username, id)
		}
		return nil
	}
	return Eventually(ctx, timeout, func(ctx context.Context) (bool, error) { return s.Lists(ctx, id) })
}

// MeStatus returns the status of GET /me, 200 while the session lives.
func (s *PortalSession) MeStatus(ctx context.Context) (int, error) {
	res, err := s.API.GetMeWithResponse(ctx)
	if err != nil {
		return 0, err
	}
	return res.StatusCode(), nil
}

// Open navigates the user's browser to rawURL.
func (s *PortalSession) Open(ctx context.Context, rawURL string) (*Page, error) {
	return s.Browser.Get(ctx, rawURL)
}

// Eventually polls cond every 250 ms until it returns true, an error, or the
// timeout passes.
func Eventually(ctx context.Context, timeout time.Duration, cond func(context.Context) (bool, error)) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last error
	for {
		ok, err := cond(ctx)
		if ok && err == nil {
			return nil
		}
		if err != nil {
			last = err
		}
		select {
		case <-ctx.Done():
			if last != nil {
				return fmt.Errorf("condition not met within %s: %w", timeout, last)
			}
			return fmt.Errorf("condition not met within %s", timeout)
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// AuditQuery selects audit events (IF-8) through GET /audit-events.
type AuditQuery struct {
	Class     adminapi.ListAuditEventsParamsClass
	Action    string
	SessionID *uuid.UUID
	TargetID  *uuid.UUID
	Since     time.Time
}

// FindAudit waits until an audit event matching q exists and returns it.
func FindAudit(ctx context.Context, sys System, q AuditQuery) (adminapi.AuditEvent, error) {
	var found adminapi.AuditEvent
	params := &adminapi.ListAuditEventsParams{Class: &q.Class, Action: &q.Action, SessionId: q.SessionID}
	if q.TargetID != nil {
		target := q.TargetID.String()
		params.TargetId = &target
	}
	if !q.Since.IsZero() {
		from := q.Since.Add(-time.Second)
		params.From = &from
	}
	err := Eventually(ctx, sys.Timeout(), func(ctx context.Context) (bool, error) {
		res, err := sys.Admin().ListAuditEventsWithResponse(ctx, params)
		if err != nil {
			return false, err
		}
		if res.JSON200 == nil {
			return false, fmt.Errorf("list audit events: status %d", res.StatusCode())
		}
		for _, e := range res.JSON200.Items {
			// The filters are checked here too, so that a server that ignores
			// one cannot make another run's event count (FR-AUD-01).
			if string(e.Class) != string(q.Class) || e.Action != q.Action {
				continue
			}
			if q.SessionID != nil && (e.SessionId == nil || *e.SessionId != *q.SessionID) {
				continue
			}
			if q.TargetID != nil && (e.Target == nil || fmt.Sprint((*e.Target)["id"]) != q.TargetID.String()) {
				continue
			}
			if !q.Since.IsZero() && e.Time.Before(q.Since.Add(-time.Second)) {
				continue
			}
			found = e
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return found, fmt.Errorf("audit event %s/%s: %w", q.Class, q.Action, err)
	}
	return found, nil
}

// SameHostOnly reports whether every hop of p stayed on the given hosts.
func SameHostOnly(p *Page, hosts ...string) error {
	allowed := map[string]bool{}
	for _, h := range hosts {
		u, err := url.Parse(h)
		if err == nil && u.Host != "" {
			h = u.Hostname()
		}
		allowed[h] = true
	}
	for _, h := range append(p.Hops, p.URL) {
		if !allowed[h.Hostname()] {
			return errors.New("navigation left the portal and application hosts for " + h.Hostname())
		}
	}
	return nil
}
