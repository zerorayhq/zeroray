package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	portalapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/portal"
	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

const e2eJustification = "End-to-end suite: checking time-limited access (ADR-0069)."

// TestAccessRequest_RequestApproveUseRevoke runs the time-limited access
// workflow of ADR-0069 end to end on the real components: a user who is not
// allowed requests access in the portal API (FR-POL-09), API tokens cannot
// approve (FR-ADM-05), a token rejects with a comment the user sees, the user
// cancels a request, nobody decides their own request (FR-ADM-05), a person
// with the Access Approver role approves with a shorter duration, the user
// reaches the application through the ray with the time access ends on the
// launcher (FR-POL-08), revocation ends access within 10 seconds (FR-POL-10),
// and every step is audited (FR-AUD-05). With ZERORAY_E2E_ACCESS_EXPIRY=1 a
// 15-minute grant is also left to expire (FR-POL-10); give go test a
// -timeout of 30m then.
//
// The approver logs in to the admin UI through the identity provider's
// admin_client (ZERORAY_E2E_APPROVER_*, default the allowed user), and the
// scenario maps the approver's group to Access Approver for its run. Without
// an admin_client the steps that need a person skip and say so.
//
// The simulated control plane has no access request model, so the scenario
// runs against a live installation only.
func TestAccessRequest_RequestApproveUseRevoke(t *testing.T) {
	sys := newSystem(t)
	if sys.Mode() != harness.ModeLive {
		t.Skip("the simulated control plane has no access request model (ADR-0069); runs with ZERORAY_E2E_TARGET=live")
	}
	expiry := os.Getenv("ZERORAY_E2E_ACCESS_EXPIRY") == "1"
	budget := 8 * time.Minute
	if expiry {
		budget = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	t.Cleanup(cancel)
	run := harness.RunID()
	start := time.Now()
	allowedUser, deniedUser := sys.Users()
	_, _, expect := sys.Target()

	idp, err := sys.IdPID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := harness.EnrollRay(ctx, sys, "e2e-ar-"+run)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Stop)

	// app: the allowed group has standing access, everybody else may request
	// at most one hour. open: nobody has standing access, everybody may
	// request (for the rejection, the cancellation and the self-decision).
	app, err := harness.CreateHTTPApp(ctx, sys, conn.GroupID, "e2e-ar-"+run, "E2E access request "+run)
	if err != nil {
		t.Fatal(err)
	}
	open, err := harness.CreateHTTPApp(ctx, sys, conn.GroupID, "e2e-ar-open-"+run, "E2E access request open "+run)
	if err != nil {
		t.Fatal(err)
	}
	temporary := map[string]any{"rule": "temporary_access", "max_hours": 1}
	appPolicy, err := harness.CreatePolicy(ctx, sys, "e2e-ar-"+run, map[string]any{"any": []any{harness.GroupRule(idp, sys.AllowedGroup()), temporary}})
	if err != nil {
		t.Fatal(err)
	}
	if err := harness.AssignPolicy(ctx, sys, app, appPolicy); err != nil {
		t.Fatal(err)
	}
	openPolicy, err := harness.CreatePolicy(ctx, sys, "e2e-ar-open-"+run, temporary)
	if err != nil {
		t.Fatal(err)
	}
	if err := harness.AssignPolicy(ctx, sys, open, openPolicy); err != nil {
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

	var requestID uuid.UUID
	t.Run("FR-POL-09 FR-AUD-05 eligible user requests access, refusals follow the order", func(t *testing.T) {
		requireListed(t, sys, bob, app.ID, true) // positive control: the policy is in force
		requireListed(t, sys, carol, app.ID, false)
		page, err := carol.Open(ctx, app.URL)
		if err != nil {
			t.Fatal(err)
		}
		requireDenied(t, page, app, "policy_denied", expect)

		req, err := requestable(ctx, carol, app.ID)
		if err != nil {
			t.Fatal(err)
		}
		if req == nil {
			t.Fatal("the application is not requestable for the denied user")
		}
		if req.MaxDurationSeconds != 3600 || req.MinDurationSeconds != 900 {
			t.Errorf("requestable durations %d..%d s, want 900..3600", req.MinDurationSeconds, req.MaxDurationSeconds)
		}
		if r, err := requestable(ctx, bob, app.ID); err != nil || r != nil {
			t.Errorf("the application is requestable for a user who is allowed anyway (%v)", err)
		}

		// Already allowed: 409 access_allowed (ADR-0069 decision 4).
		wantRefusal(t, ctx, bob, app.ID, 3600, http.StatusConflict, "access_allowed")
		// Above the maximum: 422 duration_out_of_range.
		wantRefusal(t, ctx, carol, app.ID, 7200, http.StatusUnprocessableEntity, "duration_out_of_range")

		created, err := carol.API.CreateAccessRequestWithResponse(ctx, portalapi.CreateAccessRequestJSONRequestBody{
			ApplicationId: app.ID, DurationSeconds: 3600, Justification: e2eJustification,
		})
		if err != nil {
			t.Fatal(err)
		}
		if created.JSON201 == nil {
			t.Fatalf("create access request: status %d: %s", created.StatusCode(), created.Body)
		}
		if created.JSON201.Status != portalapi.AccessRequestStatusPending {
			t.Errorf("new request status %s, want pending", created.JSON201.Status)
		}
		requestID = created.JSON201.Id
		// One open request per user and application.
		wantRefusal(t, ctx, carol, app.ID, 3600, http.StatusConflict, "request_pending")
		if _, err := harness.FindAudit(ctx, sys, harness.AuditQuery{Class: adminapi.ListAuditEventsParamsClassAccess, Action: "request_create",
			TargetID: &app.ID, Since: start}); err != nil {
			t.Error(err)
		}
	})
	if requestID == uuid.Nil {
		t.Fatal("no access request to decide")
	}

	t.Run("FR-ADM-05 the request is queued and API tokens cannot approve it", func(t *testing.T) {
		pending := adminapi.ListAccessRequestsParamsStatusPending
		list, err := sys.Admin().ListAccessRequestsWithResponse(ctx, &adminapi.ListAccessRequestsParams{Status: &pending, ApplicationId: &app.ID})
		if err != nil {
			t.Fatal(err)
		}
		if list.JSON200 == nil {
			t.Fatalf("list access requests: status %d", list.StatusCode())
		}
		if !slices.ContainsFunc(list.JSON200.Items, func(r adminapi.AccessRequest) bool { return r.Id == requestID }) {
			t.Error("the pending queue does not hold the request")
		}
		if list.JSON200.PendingCount < 1 {
			t.Errorf("pending_count %d, want at least 1", list.JSON200.PendingCount)
		}
		for name, client := range map[string]*adminapi.ClientWithResponses{"System Administrator token": sys.Admin(), "Policy Administrator token": sys.PolicyAdmin()} {
			res, err := client.ApproveAccessRequestWithResponse(ctx, requestID, &adminapi.ApproveAccessRequestParams{}, adminapi.ApproveAccessRequestJSONRequestBody{})
			if err != nil {
				t.Fatal(err)
			}
			if res.StatusCode() != http.StatusForbidden {
				t.Errorf("approval by %s: status %d, want 403", name, res.StatusCode())
			}
		}
		res, err := sys.PolicyAdmin().ApproveAccessRequestWithResponse(ctx, requestID, &adminapi.ApproveAccessRequestParams{}, adminapi.ApproveAccessRequestJSONRequestBody{})
		if err != nil {
			t.Fatal(err)
		}
		if code := problemCode(res.Body); code != "approval_requires_user" {
			t.Errorf("approval by a Policy Administrator token: code %q, want approval_requires_user", code)
		}
		got, err := sys.PolicyAdmin().GetAccessRequestWithResponse(ctx, requestID)
		if err != nil {
			t.Fatal(err)
		}
		if got.JSON200 == nil || got.JSON200.Status != adminapi.AccessRequestStatusPending {
			t.Fatalf("request after refused approvals: status %d, want it pending", got.StatusCode())
		}
		if slices.Contains(got.JSON200.AllowedActions, adminapi.Approve) || !slices.Contains(got.JSON200.AllowedActions, adminapi.Reject) {
			t.Errorf("allowed_actions for a Policy Administrator token %v, want reject without approve", got.JSON200.AllowedActions)
		}
	})

	t.Run("FR-ADM-05 FR-AUD-05 a rejection with a comment reaches the user, a cancelled request ends", func(t *testing.T) {
		comment := "Rejected by the end-to-end suite."
		rejected := createRequest(t, ctx, carol, open.ID, 900)
		res, err := sys.PolicyAdmin().RejectAccessRequestWithResponse(ctx, rejected, &adminapi.RejectAccessRequestParams{},
			adminapi.RejectAccessRequestJSONRequestBody{Comment: &comment})
		if err != nil {
			t.Fatal(err)
		}
		if res.JSON200 == nil || res.JSON200.Status != adminapi.AccessRequestStatusRejected {
			t.Fatalf("reject by a Policy Administrator token: status %d: %s", res.StatusCode(), res.Body)
		}
		own := ownRequest(t, ctx, carol, rejected)
		if own.Status != portalapi.AccessRequestStatusRejected || own.DecisionComment == nil || *own.DecisionComment != comment || own.Grant != nil {
			t.Errorf("portal shows status %s, comment %v, grant %v; want rejected with the comment and no grant", own.Status, own.DecisionComment, own.Grant)
		}
		if _, err := harness.FindAudit(ctx, sys, harness.AuditQuery{Class: adminapi.ListAuditEventsParamsClassAccess, Action: "request_reject",
			TargetID: &open.ID, Since: start}); err != nil {
			t.Error(err)
		}

		cancelled := createRequest(t, ctx, carol, open.ID, 900)
		c, err := carol.API.CancelAccessRequestWithResponse(ctx, cancelled)
		if err != nil {
			t.Fatal(err)
		}
		if c.JSON200 == nil || c.JSON200.Status != portalapi.AccessRequestStatusCancelled {
			t.Fatalf("cancel: status %d: %s", c.StatusCode(), c.Body)
		}
		// Another user cannot cancel it, and a cancelled request is final.
		if again, err := bob.API.CancelAccessRequestWithResponse(ctx, cancelled); err != nil || again.StatusCode() != http.StatusNotFound {
			t.Errorf("cancel of another user's request: %v, want 404", statusOf(again, err))
		}
		late, err := sys.PolicyAdmin().RejectAccessRequestWithResponse(ctx, cancelled, &adminapi.RejectAccessRequestParams{}, adminapi.RejectAccessRequestJSONRequestBody{})
		if err != nil {
			t.Fatal(err)
		}
		if late.StatusCode() != http.StatusConflict || problemCode(late.Body) != "request_not_pending" {
			t.Errorf("reject of a cancelled request: status %d code %q, want 409 request_not_pending", late.StatusCode(), problemCode(late.Body))
		}
		if _, err := harness.FindAudit(ctx, sys, harness.AuditQuery{Class: adminapi.ListAuditEventsParamsClassAccess, Action: "request_cancel",
			TargetID: &open.ID, Since: start}); err != nil {
			t.Error(err)
		}
	})

	approver, approverPortal, skip := approverSessions(t, ctx, sys, idp, run, bob)

	t.Run("FR-ADM-05 nobody decides their own request", func(t *testing.T) {
		if approver == nil {
			t.Skip(skip)
		}
		own := createRequest(t, ctx, approverPortal, open.ID, 900)
		t.Cleanup(func() { _, _ = approverPortal.API.CancelAccessRequestWithResponse(context.Background(), own) })
		got, err := approver.API.GetAccessRequestWithResponse(ctx, own)
		if err != nil {
			t.Fatal(err)
		}
		if got.JSON200 == nil || len(got.JSON200.AllowedActions) != 0 {
			t.Errorf("allowed_actions on the approver's own request: status %d %v, want none", got.StatusCode(), got.JSON200)
		}
		a, err := approver.API.ApproveAccessRequestWithResponse(ctx, own, &adminapi.ApproveAccessRequestParams{}, adminapi.ApproveAccessRequestJSONRequestBody{})
		if err != nil {
			t.Fatal(err)
		}
		if a.StatusCode() != http.StatusForbidden || problemCode(a.Body) != "self_decision_forbidden" {
			t.Errorf("approval of one's own request: status %d code %q, want 403 self_decision_forbidden", a.StatusCode(), problemCode(a.Body))
		}
		r, err := approver.API.RejectAccessRequestWithResponse(ctx, own, &adminapi.RejectAccessRequestParams{}, adminapi.RejectAccessRequestJSONRequestBody{})
		if err != nil {
			t.Fatal(err)
		}
		if r.StatusCode() != http.StatusForbidden || problemCode(r.Body) != "self_decision_forbidden" {
			t.Errorf("rejection of one's own request: status %d code %q, want 403 self_decision_forbidden", r.StatusCode(), problemCode(r.Body))
		}
	})

	var grant uuid.UUID
	t.Run("FR-POL-08 FR-POL-09 FR-AUD-05 approved user reaches the application until the grant ends", func(t *testing.T) {
		if approver == nil {
			t.Skip(skip)
		}
		comment := "Approved for 30 minutes by the end-to-end suite."
		res, err := approver.API.ApproveAccessRequestWithResponse(ctx, requestID, &adminapi.ApproveAccessRequestParams{},
			adminapi.ApproveAccessRequestJSONRequestBody{DurationSeconds: ptr(1800), Comment: &comment})
		if err != nil {
			t.Fatal(err)
		}
		if res.JSON200 == nil || res.JSON200.TemporaryGrantId == nil {
			t.Fatalf("approve: status %d: %s", res.StatusCode(), res.Body)
		}
		grant = *res.JSON200.TemporaryGrantId
		if d := res.JSON200.DecidedBy; d == nil || d.Type != adminapi.DecisionActorTypeAdminUser {
			t.Errorf("decided_by %v, want an admin user", d)
		}
		own := ownRequest(t, ctx, carol, requestID)
		if own.Grant == nil || own.Grant.Status != portalapi.AccessRequestGrantStatusActive {
			t.Fatalf("portal grant %v, want active", own.Grant)
		}
		if w := own.Grant.NotAfter.Sub(own.Grant.NotBefore); w != 30*time.Minute {
			t.Errorf("grant window %s, want the shortened 30m", w)
		}
		requireListed(t, sys, carol, app.ID, true)
		apps, err := carol.Applications(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range apps {
			if a.Id == app.ID && (a.TemporaryAccessUntil == nil || a.TemporaryAccessUntil.Sub(own.Grant.NotAfter).Abs() > time.Second) {
				t.Errorf("launcher temporary_access_until %v, want %s", a.TemporaryAccessUntil, own.Grant.NotAfter)
			}
		}
		requireReaches(t, ctx, sys, carol, app, expect)
		for _, action := range []string{"request_approve", "grant_use"} {
			if _, err := harness.FindAudit(ctx, sys, harness.AuditQuery{Class: adminapi.ListAuditEventsParamsClassAccess, Action: action,
				TargetID: &app.ID, Since: start}); err != nil {
				t.Error(err)
			}
		}
	})

	t.Run("FR-POL-10 FR-AUD-05 revocation ends the user's access within 10 seconds", func(t *testing.T) {
		if grant == uuid.Nil {
			t.Skip("no approved grant: " + skip)
		}
		reason := "Revoked by the end-to-end suite."
		res, err := approver.API.RevokeTemporaryGrantWithResponse(ctx, grant, &adminapi.RevokeTemporaryGrantParams{}, adminapi.RevokeTemporaryGrantJSONRequestBody{Reason: reason})
		if err != nil {
			t.Fatal(err)
		}
		if res.JSON200 == nil || res.JSON200.Status != adminapi.TemporaryGrantStatusRevoked {
			t.Fatalf("revoke: status %d: %s", res.StatusCode(), res.Body)
		}
		revokedAt := time.Now()
		requireRefusedWithin(t, ctx, carol, app, expect, 10*time.Second)
		t.Logf("access ended %s after the revocation", time.Since(revokedAt).Round(time.Millisecond))
		requireListed(t, sys, carol, app.ID, false)
		if own := ownRequest(t, ctx, carol, requestID); own.Grant == nil || own.Grant.Status != portalapi.AccessRequestGrantStatusRevoked {
			t.Errorf("portal grant %v, want revoked", own.Grant)
		}
		if _, err := harness.FindAudit(ctx, sys, harness.AuditQuery{Class: adminapi.ListAuditEventsParamsClassAccess, Action: "grant_revoke",
			TargetID: &app.ID, Since: start}); err != nil {
			t.Error(err)
		}
	})

	t.Run("FR-POL-10 FR-AUD-05 a grant expires on its own", func(t *testing.T) {
		if !expiry {
			t.Skip("waits 15 minutes; set ZERORAY_E2E_ACCESS_EXPIRY=1 and go test -timeout 30m")
		}
		if approver == nil {
			t.Skip(skip)
		}
		id := createRequest(t, ctx, carol, app.ID, 900)
		res, err := approver.API.ApproveAccessRequestWithResponse(ctx, id, &adminapi.ApproveAccessRequestParams{}, adminapi.ApproveAccessRequestJSONRequestBody{})
		if err != nil {
			t.Fatal(err)
		}
		if res.JSON200 == nil {
			t.Fatalf("approve: status %d: %s", res.StatusCode(), res.Body)
		}
		own := ownRequest(t, ctx, carol, id)
		if own.Grant == nil {
			t.Fatal("approved request without grant")
		}
		requireReaches(t, ctx, sys, carol, app, expect)
		for time.Now().Before(own.Grant.NotAfter) {
			// Keep the portal session alive while waiting.
			if _, err := carol.MeStatus(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(min(time.Minute, time.Until(own.Grant.NotAfter)+100*time.Millisecond)):
			}
		}
		// The expiry job runs every 5 seconds, and every IF-5 grant is
		// capped at not_after, so access ends at not_after at the latest.
		requireRefusedWithin(t, ctx, carol, app, expect, 10*time.Second)
		if g := ownRequest(t, ctx, carol, id).Grant; g == nil || g.Status != portalapi.AccessRequestGrantStatusExpired {
			t.Errorf("portal grant %v, want expired", g)
		}
		if _, err := harness.FindAudit(ctx, sys, harness.AuditQuery{Class: adminapi.ListAuditEventsParamsClassAccess, Action: "grant_expire",
			TargetID: &app.ID, Since: start}); err != nil {
			t.Error(err)
		}
	})
}

// approverSessions maps the approver's group to Access Approver for this run
// and logs the approver in to the admin UI and to the portal. It returns a
// skip reason instead when the installation offers no admin login.
func approverSessions(t *testing.T, ctx context.Context, sys harness.System, idp uuid.UUID, run string, allowed *harness.PortalSession) (*harness.AdminSession, *harness.PortalSession, string) {
	t.Helper()
	src, ok := sys.(interface {
		AdminURL() string
		Approver() (harness.User, string)
	})
	if !ok {
		return nil, nil, "the system under test has no admin login"
	}
	user, group := src.Approver()
	p, err := sys.Admin().GetIdentityProviderWithResponse(ctx, idp)
	if err != nil {
		t.Fatal(err)
	}
	if p.JSON200 == nil {
		t.Fatalf("get identity provider: status %d", p.StatusCode())
	}
	if p.JSON200.AdminClient == nil {
		return nil, nil, "the identity provider has no admin_client, so no person can log in to the admin UI to approve (ADR-0069: API tokens cannot approve)"
	}
	display := "e2e access approvers " + run
	m, err := sys.Admin().CreateAdminRoleMappingWithResponse(ctx, adminapi.CreateAdminRoleMappingJSONRequestBody{
		IdpId: idp, GroupId: group, GroupDisplayName: &display, Role: adminapi.AdminRoleMappingCreateRoleAccessApprover,
	})
	if err != nil {
		t.Fatal(err)
	}
	if m.JSON201 == nil || m.JSON201.Id == nil {
		t.Fatalf("map group %s to Access Approver: status %d: %s", group, m.StatusCode(), m.Body)
	}
	mapping := *m.JSON201.Id
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cur, err := sys.Admin().GetAdminRoleMappingWithResponse(ctx, mapping)
		if err != nil || cur.HTTPResponse == nil {
			t.Errorf("read the Access Approver mapping for removal: %v", err)
			return
		}
		res, err := sys.Admin().DeleteAdminRoleMappingWithResponse(ctx, mapping, &adminapi.DeleteAdminRoleMappingParams{IfMatch: cur.HTTPResponse.Header.Get("ETag")})
		if err != nil || res.StatusCode() >= 300 {
			t.Errorf("remove the Access Approver mapping %s: %v", mapping, statusOf(res, err))
		}
	})
	admin, err := harness.AdminLoginAs(ctx, sys, src.AdminURL(), idp, user)
	if errors.Is(err, harness.ErrNoAdminClient) {
		return nil, nil, err.Error()
	}
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(admin.Me.Roles, adminapi.PrincipalRoles(adminapi.AdminRoleMappingCreateRoleAccessApprover)) {
		t.Fatalf("approver %s holds %v after the mapping, want Access Approver", user.Username, admin.Me.Roles)
	}
	t.Cleanup(func() { _ = admin.Logout(context.Background()) })
	if user.Username == allowed.User.Username {
		return admin, allowed, ""
	}
	portal, err := harness.LoginAs(ctx, sys, user)
	if err != nil {
		t.Fatal(err)
	}
	return admin, portal, ""
}

func requestable(ctx context.Context, s *harness.PortalSession, app uuid.UUID) (*portalapi.RequestableApplication, error) {
	res, err := s.API.ListRequestableApplicationsWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, errors.New("list requestable applications: " + http.StatusText(res.StatusCode()))
	}
	for _, a := range res.JSON200.Items {
		if a.Id == app {
			return &a, nil
		}
	}
	return nil, nil
}

func createRequest(t *testing.T, ctx context.Context, s *harness.PortalSession, app uuid.UUID, seconds int) uuid.UUID {
	t.Helper()
	res, err := s.API.CreateAccessRequestWithResponse(ctx, portalapi.CreateAccessRequestJSONRequestBody{
		ApplicationId: app, DurationSeconds: seconds, Justification: e2eJustification,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.JSON201 == nil {
		t.Fatalf("create access request as %s: status %d: %s", s.User.Username, res.StatusCode(), res.Body)
	}
	return res.JSON201.Id
}

func wantRefusal(t *testing.T, ctx context.Context, s *harness.PortalSession, app uuid.UUID, seconds, status int, code string) {
	t.Helper()
	res, err := s.API.CreateAccessRequestWithResponse(ctx, portalapi.CreateAccessRequestJSONRequestBody{
		ApplicationId: app, DurationSeconds: seconds, Justification: e2eJustification,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode() != status || problemCode(res.Body) != code {
		t.Errorf("request by %s for %d s: status %d code %q, want %d %s", s.User.Username, seconds, res.StatusCode(), problemCode(res.Body), status, code)
	}
}

func ownRequest(t *testing.T, ctx context.Context, s *harness.PortalSession, id uuid.UUID) portalapi.AccessRequest {
	t.Helper()
	res, err := s.API.ListAccessRequestsWithResponse(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.JSON200 == nil {
		t.Fatalf("list own access requests: status %d", res.StatusCode())
	}
	for _, r := range res.JSON200.Items {
		if r.Id == id {
			return r
		}
	}
	t.Fatalf("the portal of %s does not list request %s", s.User.Username, id)
	return portalapi.AccessRequest{}
}

// requireReaches waits until the user's browser shows the target through the
// application's hostname.
func requireReaches(t *testing.T, ctx context.Context, sys harness.System, s *harness.PortalSession, app *harness.HTTPApp, expect string) {
	t.Helper()
	err := harness.Eventually(ctx, sys.Timeout(), func(ctx context.Context) (bool, error) {
		page, err := s.Open(ctx, app.URL)
		if err != nil {
			return false, err
		}
		return page.Status == http.StatusOK && strings.Contains(page.Body, expect) && strings.EqualFold(page.URL.Hostname(), hostOf(app.URL)), nil
	})
	if err != nil {
		t.Fatalf("%s never reached the application: %v", s.User.Username, err)
	}
}

// requireRefusedWithin polls until the data plane refuses the user on the
// application host, for at most limit.
func requireRefusedWithin(t *testing.T, ctx context.Context, s *harness.PortalSession, app *harness.HTTPApp, expect string, limit time.Duration) {
	t.Helper()
	err := harness.Eventually(ctx, limit, func(ctx context.Context) (bool, error) {
		page, err := s.Open(ctx, app.URL)
		if err != nil {
			return false, err
		}
		return !strings.Contains(page.Body, expect) && (page.Status == http.StatusForbidden || page.URL.Path == "/.zeroray/denied"), nil
	})
	if err != nil {
		t.Fatalf("%s still reaches the application: %v", s.User.Username, err)
	}
}

func problemCode(body []byte) string {
	var p struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &p)
	return p.Code
}

func statusOf(res interface{ StatusCode() int }, err error) any {
	if err != nil {
		return err
	}
	return res.StatusCode()
}

func ptr[T any](v T) *T { return &v }
