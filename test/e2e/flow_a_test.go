package e2e

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	portalapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/portal"
	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// TestFlowA_LoginOpenDenyLogout runs flow A (section 4.3) at the API level,
// the way a browser does it: login through the identity provider with
// password and TOTP (FR-IDN-01), the launcher (FR-ACC-04), opening the
// sample web application on its own hostname through the ray
// (FR-ACC-02, plain HTTP requests; WebSocket and server-sent events are not
// exercised yet), single sign-on into a second application (FR-IDN-05),
// default deny (FR-POL-01), user and group rules (FR-POL-02), a denied user,
// logout, and the audit entries for allow, deny and session end (FR-AUD-01).
//
// Configuration reaches data planes and rays asynchronously, so every
// positive state is awaited, and every negative check follows a positive
// control on the same path. The four-browser variant is in test/e2e/browser.
func TestFlowA_LoginOpenDenyLogout(t *testing.T) {
	sys := newSystem(t)
	ctx := testContext(t)
	run := harness.RunID()
	start := time.Now()
	allowedUser, deniedUser := sys.Users()
	_, _, expect := sys.Target()

	idp, err := sys.IdPID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := harness.EnrollRay(ctx, sys, "e2e-flow-a-"+run)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Stop)

	web, err := harness.CreateHTTPApp(ctx, sys, conn.GroupID, "e2e-web-"+run, "E2E web "+run)
	if err != nil {
		t.Fatal(err)
	}
	personal, err := harness.CreateHTTPApp(ctx, sys, conn.GroupID, "e2e-user-"+run, "E2E user rule "+run)
	if err != nil {
		t.Fatal(err)
	}

	bob, err := harness.LoginAs(ctx, sys, allowedUser)
	if err != nil {
		t.Fatal(err)
	}
	carol, err := harness.LoginAs(ctx, sys, deniedUser)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("FR-POL-01 application without policy is invisible and unreachable", func(t *testing.T) {
		requireListed(t, sys, bob, web.ID, false)
		res, err := bob.Launch(ctx, web.ID)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode() != http.StatusForbidden && res.StatusCode() != http.StatusNotFound {
			t.Errorf("launch without policy: status %d, want 403 or 404", res.StatusCode())
		}
		// The hostname itself is configured but refuses the user: the data
		// plane's denied page on the application host, never the target.
		// The route reaches the data plane asynchronously, so wait for it.
		var page *harness.Page
		err = harness.Eventually(ctx, sys.Timeout(), func(ctx context.Context) (bool, error) {
			var err error
			page, err = bob.Open(ctx, web.URL)
			return err == nil && (page.URL.Path == "/.zeroray/denied" || strings.Contains(page.Body, expect)), err
		})
		if err != nil {
			t.Fatalf("application host never answered with the denied page: %v", err)
		}
		requireDenied(t, page, web, "no_policy", expect)
	})

	groupPolicy, err := harness.CreatePolicy(ctx, sys, "e2e-group-"+run, harness.GroupRule(idp, sys.AllowedGroup()))
	if err != nil {
		t.Fatal(err)
	}
	if err := harness.AssignPolicy(ctx, sys, web, groupPolicy); err != nil {
		t.Fatal(err)
	}

	t.Run("FR-POL-02 FR-ACC-04 group rule shows the application to members only", func(t *testing.T) {
		requireListed(t, sys, bob, web.ID, true) // positive control first
		requireListed(t, sys, carol, web.ID, false)
	})

	t.Run("FR-ACC-02 FR-AUD-01 member opens the application through the ray", func(t *testing.T) {
		var page *harness.Page
		err := harness.Eventually(ctx, sys.Timeout(), func(ctx context.Context) (bool, error) {
			res, err := bob.Launch(ctx, web.ID)
			if err != nil || res.JSON200 == nil || res.JSON200.Url == nil {
				return false, launchErr(res, err)
			}
			if page, err = bob.Open(ctx, *res.JSON200.Url); err != nil {
				return false, err
			}
			return page.Status == http.StatusOK && strings.Contains(page.Body, expect), nil
		})
		if err != nil {
			status := 0
			if page != nil {
				status = page.Status
			}
			t.Fatalf("application page never showed the target (%q), last status %d: %v", expect, status, err)
		}
		if !strings.EqualFold(page.URL.Hostname(), hostOf(web.URL)) {
			t.Errorf("application served on %s, want its own hostname %s", page.URL.Hostname(), hostOf(web.URL))
		}
		sess := bob.Me.Session.Id
		if _, err := harness.FindAudit(ctx, sys, harness.AuditQuery{Class: adminapi.ListAuditEventsParamsClassAccess, Action: "allow",
			SessionID: &sess, TargetID: &web.ID, Since: start}); err != nil {
			t.Error(err)
		}
	})

	t.Run("FR-IDN-05 FR-POL-02 user rule and single sign-on into a second application", func(t *testing.T) {
		subject, err := harness.SubjectOf(ctx, sys, bob)
		if err != nil {
			t.Fatal(err)
		}
		userPolicy, err := harness.CreatePolicy(ctx, sys, "e2e-user-"+run, harness.UserRule(idp, subject))
		if err != nil {
			t.Fatal(err)
		}
		if err := harness.AssignPolicy(ctx, sys, personal, userPolicy); err != nil {
			t.Fatal(err)
		}
		requireListed(t, sys, bob, personal.ID, true)
		requireListed(t, sys, carol, personal.ID, false)

		// Opening the application URL directly goes through the portal
		// handoff without visiting the identity provider.
		var page *harness.Page
		err = harness.Eventually(ctx, sys.Timeout(), func(ctx context.Context) (bool, error) {
			var err error
			if page, err = bob.Open(ctx, personal.URL); err != nil {
				return false, err
			}
			return page.Status == http.StatusOK && strings.Contains(page.Body, expect), nil
		})
		if err != nil {
			t.Fatalf("second application never showed the target: %v", err)
		}
		if err := harness.SameHostOnly(page, sys.PortalURL(), personal.URL); err != nil {
			t.Error(err)
		}
	})

	t.Run("FR-AUD-01 FR-POL-02 non-member is denied", func(t *testing.T) {
		res, err := carol.Launch(ctx, web.ID)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode() != http.StatusForbidden {
			t.Fatalf("launch by non-member: status %d, want 403", res.StatusCode())
		}
		page, err := carol.Open(ctx, web.URL)
		if err != nil {
			t.Fatal(err)
		}
		requireDenied(t, page, web, "policy_denied", expect)
		sess := carol.Me.Session.Id
		if _, err := harness.FindAudit(ctx, sys, harness.AuditQuery{Class: adminapi.ListAuditEventsParamsClassAccess, Action: "deny",
			SessionID: &sess, TargetID: &web.ID, Since: start}); err != nil {
			t.Error(err)
		}
	})

	// The ray's own allow-list (FR-CON-04) is tested by WS5; this only
	// checks that the data plane does not route an application through a
	// ray of another group: the application is allowed, so the edge
	// opens a stream to its group, finds no tunnel and answers with its own
	// target_unreachable error page (502), whatever other groups are
	// connected. IF-6 does not define this page yet (raised on #39), so only
	// the status and the host are checked.
	t.Run("application of a group without ray is not served through another group", func(t *testing.T) {
		other, err := harness.CreateRayGroup(ctx, sys, "e2e-empty-"+run)
		if err != nil {
			t.Fatal(err)
		}
		orphan, err := harness.CreateHTTPApp(ctx, sys, other, "e2e-orphan-"+run, "E2E orphan "+run)
		if err != nil {
			t.Fatal(err)
		}
		if err := harness.AssignPolicy(ctx, sys, orphan, groupPolicy); err != nil {
			t.Fatal(err)
		}
		// Positive control: the application is known and allowed, so a
		// failure below is about routing, not an unknown hostname.
		requireListed(t, sys, bob, orphan.ID, true)
		err = harness.Eventually(ctx, sys.Timeout(), func(ctx context.Context) (bool, error) {
			res, err := bob.Launch(ctx, orphan.ID)
			return err == nil && res.StatusCode() == http.StatusOK, err
		})
		if err != nil {
			t.Fatalf("orphan application never became launchable: %v", err)
		}
		page, err := bob.Open(ctx, orphan.URL)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(page.Body, expect) {
			t.Fatalf("application of a group without ray was served (status %d)", page.Status)
		}
		if page.Status != http.StatusBadGateway {
			t.Errorf("application of a group without ray: status %d, want 502; body: %.300s", page.Status, page.Body)
		}
		if !strings.EqualFold(page.URL.Hostname(), hostOf(orphan.URL)) {
			t.Errorf("error answered on %s, want the application host %s", page.URL.Hostname(), hostOf(orphan.URL))
		}
	})

	t.Run("FR-AUD-01 FR-IDN-06 logout ends the session and its application sessions", func(t *testing.T) {
		if err := bob.Logout(ctx); err != nil {
			t.Fatal(err)
		}
		if st, err := bob.MeStatus(ctx); err != nil || st != http.StatusUnauthorized {
			t.Errorf("GET /me after logout: status %d (%v), want 401", st, err)
		}
		sess := bob.Me.Session.Id
		if _, err := harness.FindAudit(ctx, sys, harness.AuditQuery{Class: adminapi.ListAuditEventsParamsClassAuth, Action: "logout",
			SessionID: &sess, Since: start}); err != nil {
			t.Error(err)
		}
		// The old application cookie is refused: the first response is not
		// the target. Redirects are not followed, so an identity provider
		// session cannot log the user in again and hide the result.
		page, err := bob.Browser.GetNoFollow(ctx, web.URL)
		if err != nil {
			t.Fatal(err)
		}
		if page.Status == http.StatusOK || strings.Contains(page.Body, expect) {
			t.Errorf("application still served after logout (status %d)", page.Status)
		}
	})
}

// requireDenied checks that a navigation to app ended on the data plane's
// denied page of the application host with the given reason (IF-6) and
// never showed the target.
func requireDenied(t *testing.T, page *harness.Page, app *harness.HTTPApp, reason, expect string) {
	t.Helper()
	if strings.Contains(page.Body, expect) {
		t.Fatalf("denied user reached the target (status %d)", page.Status)
	}
	if page.Status != http.StatusForbidden {
		t.Errorf("denied page: status %d, want 403", page.Status)
	}
	if !strings.EqualFold(page.URL.Hostname(), hostOf(app.URL)) || page.URL.Path != "/.zeroray/denied" {
		t.Errorf("denied navigation ended on %s, want %s/.zeroray/denied", page.URL.Redacted(), hostOf(app.URL))
	}
	if got := page.URL.Query().Get("reason"); got != reason {
		t.Errorf("denied reason %q, want %q", got, reason)
	}
}

func requireListed(t *testing.T, sys harness.System, s *harness.PortalSession, app uuid.UUID, want bool) {
	t.Helper()
	if err := s.WaitListed(t.Context(), sys.Timeout(), app, want); err != nil {
		t.Errorf("launcher of %s, application %s, want listed %v: %v", s.User.Username, app, want, err)
	}
}

func launchErr(res *portalapi.LaunchApplicationResponse, err error) error {
	if err != nil {
		return err
	}
	return fmt.Errorf("launch: status %d", res.StatusCode())
}

func hostOf(raw string) string {
	h := strings.TrimPrefix(strings.TrimPrefix(raw, "https://"), "http://")
	h, _, _ = strings.Cut(h, "/")
	if i := strings.LastIndex(h, ":"); i >= 0 {
		h = h[:i]
	}
	return h
}
