package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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

// approverMappingPrefix starts the display name of the Access Approver role
// mapping the approval scenario creates; leftovers of crashed runs are
// removed by it.
const approverMappingPrefix = "e2e access approvers"

// accessApps publishes the two applications of the time-limited access
// scenarios (ADR-0069): app, which the allowed group may open and everybody
// else may request for at most one hour, and open, which nobody may open
// without an approved request and everybody may request for at most one
// hour.
type accessApps struct {
	idp       uuid.UUID
	app, open *harness.HTTPApp
}

func setupAccessApps(t *testing.T, ctx context.Context, sys harness.System, run string) accessApps {
	t.Helper()
	idp, err := sys.IdPID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := harness.EnrollRay(ctx, sys, "e2e-ar-"+run)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Stop)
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
	return accessApps{idp: idp, app: app, open: open}
}

func liveOnly(t *testing.T, sys harness.System) {
	t.Helper()
	if sys.Mode() != harness.ModeLive {
		t.Skip("the simulated control plane has no access request model (ADR-0069); runs with ZERORAY_E2E_TARGET=live")
	}
}

// TestAccessRequest_RequestRejectCancel runs the part of the time-limited
// access workflow of ADR-0069 that needs no approver: a user who is not
// allowed requests access in the portal API and gets the refusals in the
// order of ADR-0069 decision 4 (FR-POL-09); a Policy Administrator API token
// is refused approval and rejects a request with a comment the user reads;
// the user cancels a request; each step is audited (FR-AUD-05). Live only.
func TestAccessRequest_RequestRejectCancel(t *testing.T) {
	sys := newSystem(t)
	liveOnly(t, sys)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	run := harness.RunID()
	start := time.Now()
	allowedUser, deniedUser := sys.Users()
	_, _, expect := sys.Target()
	apps := setupAccessApps(t, ctx, sys, run)
	app, open := apps.app, apps.open

	bob, err := harness.LoginAs(ctx, sys, allowedUser)
	if err != nil {
		t.Fatal(err)
	}
	carol, err := harness.LoginAs(ctx, sys, deniedUser)
	if err != nil {
		t.Fatal(err)
	}

	var requestID uuid.UUID
	t.Run("FR-POL-09 FR-AUD-05 eligible user requests access and refusals follow ADR-0069 decision 4", func(t *testing.T) {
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

		// Order: not requestable, access_active, request_pending,
		// access_allowed, duration_out_of_range. Each refusal below is sent
		// with an out-of-range duration too, so a check that came later in
		// the order would show.
		// The control plane accepts only version 7 resource IDs; a version 4
		// ID would be refused as malformed (422) instead of not requestable.
		wantRefusal(t, ctx, carol, uuid.Must(uuid.NewV7()), 7200, http.StatusNotFound, "not_found")
		wantRefusal(t, ctx, bob, app.ID, 7200, http.StatusConflict, "access_allowed")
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
		// A pending request comes before the duration check.
		wantRefusal(t, ctx, carol, app.ID, 7200, http.StatusConflict, "request_pending")
		wantRefusal(t, ctx, carol, app.ID, 3600, http.StatusConflict, "request_pending")
		if _, err := harness.FindAudit(ctx, sys, harness.AuditQuery{Class: adminapi.ListAuditEventsParamsClassAccess, Action: "request_create",
			TargetID: &app.ID, Since: start}); err != nil {
			t.Error(err)
		}
	})
	if requestID == uuid.Nil {
		t.Fatal("no access request to decide")
	}

	t.Run("FR-POL-09 the request is queued and a Policy Administrator token cannot approve it", func(t *testing.T) {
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
		// A System Administrator token gets the generic 403 of the role
		// matrix; a token of a deciding role gets approval_requires_user.
		sa, err := sys.Admin().ApproveAccessRequestWithResponse(ctx, requestID, &adminapi.ApproveAccessRequestParams{}, adminapi.ApproveAccessRequestJSONRequestBody{})
		if err != nil {
			t.Fatal(err)
		}
		if sa.StatusCode() != http.StatusForbidden {
			t.Errorf("approval by a System Administrator token: status %d, want 403", sa.StatusCode())
		}
		res, err := sys.PolicyAdmin().ApproveAccessRequestWithResponse(ctx, requestID, &adminapi.ApproveAccessRequestParams{}, adminapi.ApproveAccessRequestJSONRequestBody{})
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode() != http.StatusForbidden || problemCode(res.Body) != "approval_requires_user" {
			t.Errorf("approval by a Policy Administrator token: status %d code %q, want 403 approval_requires_user", res.StatusCode(), problemCode(res.Body))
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

	t.Run("FR-POL-09 FR-AUD-05 a rejection with a comment reaches the user, a cancelled request ends", func(t *testing.T) {
		comment := "Rejected by the end-to-end suite."
		res, err := sys.PolicyAdmin().RejectAccessRequestWithResponse(ctx, requestID, &adminapi.RejectAccessRequestParams{},
			adminapi.RejectAccessRequestJSONRequestBody{Comment: &comment})
		if err != nil {
			t.Fatal(err)
		}
		if res.JSON200 == nil || res.JSON200.Status != adminapi.AccessRequestStatusRejected {
			t.Fatalf("reject by a Policy Administrator token: status %d: %s", res.StatusCode(), res.Body)
		}
		own := ownRequest(t, ctx, carol, requestID)
		if own.Status != portalapi.AccessRequestStatusRejected || own.DecisionComment == nil || *own.DecisionComment != comment || own.Grant != nil {
			t.Errorf("portal shows status %s, comment %v, grant %v; want rejected with the comment and no grant", own.Status, own.DecisionComment, own.Grant)
		}
		requireListed(t, sys, carol, app.ID, false)
		if _, err := harness.FindAudit(ctx, sys, harness.AuditQuery{Class: adminapi.ListAuditEventsParamsClassAccess, Action: "request_reject",
			TargetID: &app.ID, Since: start}); err != nil {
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
}

// TestAccessRequest_ApproveUseRevoke runs the part of the workflow that
// needs a person as approver (ADR-0069 decision 5): the approver logs in to
// the admin UI through the identity provider's admin_client
// (ZERORAY_E2E_APPROVER_*, default the allowed user) with a role mapping the
// test creates for its run, is refused a decision on their own request
// (FR-ADM-05), is refused every decision with approver_idp_not_configured
// while Settings.policy.access_approver_idp_id names a disabled provider
// (FR-ADM-05, amendment #147; restored at once), approves a user's request
// with a shorter duration, the user reaches the application through the ray
// with the end time on the launcher (FR-POL-08, FR-POL-09), a second request
// is refused while the grant is active, revocation ends access within 10
// seconds (FR-POL-10), and every step is audited (FR-AUD-05). With ZERORAY_E2E_ACCESS_EXPIRY=1 a 15-minute
// grant is also left to expire (FR-POL-10); give go test -timeout 30m then.
// The whole test skips when the installation offers no admin login.
func TestAccessRequest_ApproveUseRevoke(t *testing.T) {
	sys := newSystem(t)
	liveOnly(t, sys)
	expiry := os.Getenv("ZERORAY_E2E_ACCESS_EXPIRY") == "1"
	budget := 4 * time.Minute
	if expiry {
		budget = 25 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	t.Cleanup(cancel)
	src, ok := sys.(approverSource)
	if !ok {
		t.Skip("the system under test has no admin login")
	}
	idp, err := sys.IdPID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p, err := sys.Admin().GetIdentityProviderWithResponse(ctx, idp)
	if err != nil {
		t.Fatal(err)
	}
	if p.JSON200 == nil {
		t.Fatalf("get identity provider: status %d", p.StatusCode())
	}
	if p.JSON200.AdminClient == nil {
		t.Skip("the identity provider has no admin_client, so no person can log in to the admin UI to approve (ADR-0069: API tokens cannot approve)")
	}
	run := harness.RunID()
	start := time.Now()
	allowedUser, deniedUser := sys.Users()
	_, _, expect := sys.Target()
	apps := setupAccessApps(t, ctx, sys, run)
	app, open := apps.app, apps.open

	bob, err := harness.LoginAs(ctx, sys, allowedUser)
	if err != nil {
		t.Fatal(err)
	}
	carol, err := harness.LoginAs(ctx, sys, deniedUser)
	if err != nil {
		t.Fatal(err)
	}
	approver, approverPortal := approverSessions(t, ctx, sys, src, idp, run, bob)
	requestID := createRequest(t, ctx, carol, app.ID, 3600)

	t.Run("FR-ADM-05 nobody decides their own request", func(t *testing.T) {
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

	t.Run("FR-ADM-05 decisions fail closed while the approver identity provider cannot approve", func(t *testing.T) {
		checkApproverIdpRule(t, ctx, sys, approver, idp, run, requestID)
	})

	var grant uuid.UUID
	t.Run("FR-POL-08 FR-POL-09 FR-ADM-05 FR-AUD-05 approved user reaches the application", func(t *testing.T) {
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
		// An active grant comes before the pending and duration checks.
		wantRefusal(t, ctx, carol, app.ID, 7200, http.StatusConflict, "access_active")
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
			t.Skip("no approved grant")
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

// approverSource is implemented by a live system: the Admin API URL and the
// approver of the access request scenario.
type approverSource interface {
	AdminURL() string
	Approver() (harness.User, string)
}

// approverSessions removes leftover approver mappings of earlier runs, maps
// the approver's group to Access Approver for this run and logs the approver
// in to the admin UI and to the portal.
func approverSessions(t *testing.T, ctx context.Context, sys harness.System, src approverSource, idp uuid.UUID, run string, allowed *harness.PortalSession) (*harness.AdminSession, *harness.PortalSession) {
	t.Helper()
	user, group := src.Approver()
	removeApproverMappings(t, ctx, sys, "")
	display := approverMappingPrefix + " " + run
	m, err := sys.Admin().CreateAdminRoleMappingWithResponse(ctx, adminapi.CreateAdminRoleMappingJSONRequestBody{
		IdpId: idp, GroupId: group, GroupDisplayName: &display, Role: adminapi.AdminRoleMappingCreateRoleAccessApprover,
	})
	if err != nil {
		t.Fatal(err)
	}
	if m.JSON201 == nil || m.JSON201.Id == nil {
		t.Fatalf("map group %s to Access Approver: status %d: %s", group, m.StatusCode(), m.Body)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		removeApproverMappings(t, ctx, sys, display)
	})
	admin, err := harness.AdminLoginAs(ctx, sys, src.AdminURL(), idp, user)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(admin.Me.Roles, adminapi.PrincipalRoles(adminapi.AdminRoleMappingCreateRoleAccessApprover)) {
		t.Fatalf("approver %s holds %v after the mapping, want Access Approver", user.Username, admin.Me.Roles)
	}
	t.Cleanup(func() { _ = admin.Logout(context.Background()) })
	if user.Username == allowed.User.Username {
		return admin, allowed
	}
	portal, err := harness.LoginAs(ctx, sys, user)
	if err != nil {
		t.Fatal(err)
	}
	return admin, portal
}

// removeApproverMappings deletes the Access Approver mappings whose display
// name is name, or, with an empty name, every one this scenario created
// (left over by an earlier run that did not clean up).
func removeApproverMappings(t *testing.T, ctx context.Context, sys harness.System, name string) {
	t.Helper()
	res, err := sys.Admin().ListAdminRoleMappingsWithResponse(ctx, &adminapi.ListAdminRoleMappingsParams{})
	if err != nil || res.JSON200 == nil {
		t.Errorf("list admin role mappings: %v", statusOf(res, err))
		return
	}
	for _, m := range res.JSON200.Items {
		if m.Id == nil || m.GroupDisplayName == nil || m.Role != adminapi.AdminRoleMappingRoleAccessApprover {
			continue
		}
		if (name != "" && *m.GroupDisplayName != name) || (name == "" && !strings.HasPrefix(*m.GroupDisplayName, approverMappingPrefix)) {
			continue
		}
		cur, err := sys.Admin().GetAdminRoleMappingWithResponse(ctx, *m.Id)
		if err != nil || cur.HTTPResponse == nil {
			t.Errorf("read Access Approver mapping %s for removal: %v", *m.Id, err)
			continue
		}
		del, err := sys.Admin().DeleteAdminRoleMappingWithResponse(ctx, *m.Id, &adminapi.DeleteAdminRoleMappingParams{IfMatch: cur.HTTPResponse.Header.Get("ETag")})
		if err != nil || del.StatusCode() >= 300 {
			t.Errorf("remove Access Approver mapping %s: %v", *m.Id, statusOf(del, err))
		}
	}
}

// approverIdpPrefix starts the display name of the disabled identity
// provider the approver identity provider check creates; leftovers of
// crashed runs are removed by it.
const approverIdpPrefix = "e2e approver idp"

// checkApproverIdpRule checks the approver identity provider rule of
// ADR-0069 decision 5 (amendment #147, FR-ADM-05) on a live installation.
// It creates a disabled run-scoped identity provider, points
// Settings.policy.access_approver_idp_id at it and expects every decision by
// the approver to fail closed with 403 approver_idp_not_configured (approve
// and reject, allowed_actions, decisions_blocked_reason) and the provider to
// be undeletable while the setting names it (409 in_use). It then names the
// approver's own provider (decisions allowed again) and restores the
// original value. The setting is global, so it is changed only for a few
// seconds, never while another test of this package runs (the package has no
// parallel tests), and a cleanup registered before the first change restores
// it even when the check fails. The disabled provider is offered on no login
// page. The check skips when the control plane does not apply the rule yet.
func checkApproverIdpRule(t *testing.T, ctx context.Context, sys harness.System, approver *harness.AdminSession, ownIdp uuid.UUID, run string, requestID uuid.UUID) {
	t.Helper()
	removeApproverIdps(t, ctx, sys)
	orig, err := approverIdpSetting(ctx, sys)
	if err != nil {
		t.Fatal(err)
	}
	// Logged so that an operator can restore it by hand if the process is
	// killed before the cleanup runs (the next run clears it to null).
	if orig == nil {
		t.Logf("access_approver_idp_id before the check: null")
	} else {
		t.Logf("access_approver_idp_id before the check: %s", orig)
	}
	disabled := createDisabledIdp(t, ctx, sys, approverIdpPrefix+" "+run)
	t.Cleanup(func() {
		// Restore first: the provider cannot be deleted while the setting names it.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if status, body, err := setApproverIdp(ctx, sys, orig); err != nil || status != http.StatusOK {
			t.Errorf("restore access_approver_idp_id to %v: status %d, %v: %s", orig, status, err, body)
		}
		if err := deleteIdp(ctx, sys, disabled); err != nil {
			t.Errorf("delete identity provider %s: %v", disabled, err)
		}
	})

	status, body, err := setApproverIdp(ctx, sys, &disabled)
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case status == http.StatusOK:
	case (status == http.StatusBadRequest || status == http.StatusUnprocessableEntity) && bytes.Contains(body, []byte("/policy/access_approver_idp_id")):
		t.Skipf("the control plane does not accept access_approver_idp_id (status %d: %s); needs the WS1 and WS3 change of #147", status, body)
	default:
		t.Fatalf("set access_approver_idp_id to the disabled provider: status %d: %s", status, body)
	}
	reason := decisionsBlockedReason(t, ctx, approver)
	if reason == "" {
		t.Skip("the control plane does not apply the approver identity provider rule yet (decisions_blocked_reason absent); needs #150")
	}
	if reason != problemApproverIdpNotConfigured {
		t.Errorf("decisions_blocked_reason %q with a disabled approver identity provider, want %s", reason, problemApproverIdpNotConfigured)
	}
	a, err := approver.API.ApproveAccessRequestWithResponse(ctx, requestID, &adminapi.ApproveAccessRequestParams{}, adminapi.ApproveAccessRequestJSONRequestBody{})
	if err != nil {
		t.Fatal(err)
	}
	if a.StatusCode() != http.StatusForbidden || problemCode(a.Body) != problemApproverIdpNotConfigured {
		t.Errorf("approval with a disabled approver identity provider: status %d code %q, want 403 %s", a.StatusCode(), problemCode(a.Body), problemApproverIdpNotConfigured)
	}
	r, err := approver.API.RejectAccessRequestWithResponse(ctx, requestID, &adminapi.RejectAccessRequestParams{}, adminapi.RejectAccessRequestJSONRequestBody{})
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode() != http.StatusForbidden || problemCode(r.Body) != problemApproverIdpNotConfigured {
		t.Errorf("rejection with a disabled approver identity provider: status %d code %q, want 403 %s", r.StatusCode(), problemCode(r.Body), problemApproverIdpNotConfigured)
	}
	got, err := approver.API.GetAccessRequestWithResponse(ctx, requestID)
	if err != nil {
		t.Fatal(err)
	}
	if got.JSON200 == nil || got.JSON200.Status != adminapi.AccessRequestStatusPending {
		t.Fatalf("request after refused decisions: status %d, want it pending", got.StatusCode())
	}
	if slices.Contains(got.JSON200.AllowedActions, adminapi.Approve) || slices.Contains(got.JSON200.AllowedActions, adminapi.Reject) {
		t.Errorf("allowed_actions %v while decisions fail closed, want neither approve nor reject", got.JSON200.AllowedActions)
	}
	// The setting is never changed implicitly: the provider it names cannot be deleted.
	if cur, err := sys.Admin().GetIdentityProviderWithResponse(ctx, disabled); err != nil || cur.HTTPResponse == nil {
		t.Errorf("read identity provider %s: %v", disabled, err)
	} else {
		del, err := sys.Admin().DeleteIdentityProviderWithResponse(ctx, disabled, &adminapi.DeleteIdentityProviderParams{IfMatch: cur.HTTPResponse.Header.Get("ETag")})
		if err != nil {
			t.Fatal(err)
		}
		if del.StatusCode() != http.StatusConflict || problemCode(del.Body) != "in_use" {
			t.Errorf("delete of the approver identity provider: status %d code %q, want 409 in_use", del.StatusCode(), problemCode(del.Body))
		}
	}

	// Naming the approver's own provider allows decisions again.
	if status, body, err := setApproverIdp(ctx, sys, &ownIdp); err != nil || status != http.StatusOK {
		t.Fatalf("set access_approver_idp_id to the approver's provider: status %d, %v: %s", status, err, body)
	}
	if reason := decisionsBlockedReason(t, ctx, approver); reason != "" {
		t.Errorf("decisions_blocked_reason %q with the approver's own provider chosen, want none", reason)
	}
	got, err = approver.API.GetAccessRequestWithResponse(ctx, requestID)
	if err != nil {
		t.Fatal(err)
	}
	if got.JSON200 == nil || !slices.Contains(got.JSON200.AllowedActions, adminapi.Approve) || !slices.Contains(got.JSON200.AllowedActions, adminapi.Reject) {
		t.Errorf("allowed_actions with the approver's own provider chosen: status %d %v, want approve and reject", got.StatusCode(), got.JSON200)
	}
}

// problemApproverIdpNotConfigured is
// contracts.ProblemApproverIdpNotConfigured; the black-box suite does not
// import the control plane's contracts package.
const problemApproverIdpNotConfigured = "approver_idp_not_configured"

// decisionsBlockedReason returns AccessRequestList.decisions_blocked_reason
// for the admin session, "" when null or absent.
func decisionsBlockedReason(t *testing.T, ctx context.Context, s *harness.AdminSession) string {
	t.Helper()
	pending := adminapi.ListAccessRequestsParamsStatusPending
	list, err := s.API.ListAccessRequestsWithResponse(ctx, &adminapi.ListAccessRequestsParams{Status: &pending})
	if err != nil {
		t.Fatal(err)
	}
	if list.JSON200 == nil {
		t.Fatalf("list access requests as %s: status %d", s.User.Username, list.StatusCode())
	}
	if list.JSON200.DecisionsBlockedReason == nil {
		return ""
	}
	return string(*list.JSON200.DecisionsBlockedReason)
}

// approverIdpSetting reads Settings.policy.access_approver_idp_id (nil when unset).
func approverIdpSetting(ctx context.Context, sys harness.System) (*uuid.UUID, error) {
	res, err := sys.Admin().GetSettingsWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("get settings: status %d", res.StatusCode())
	}
	return res.JSON200.Policy.AccessApproverIdpId, nil
}

// setApproverIdp sets Settings.policy.access_approver_idp_id to id, or clears
// it when id is nil, with a fresh entity tag; it retries a lost race (412).
func setApproverIdp(ctx context.Context, sys harness.System, id *uuid.UUID) (int, []byte, error) {
	value := "null"
	if id != nil {
		value = `"` + id.String() + `"`
	}
	patch := []byte(`{"policy":{"access_approver_idp_id":` + value + `}}`)
	var (
		status int
		body   []byte
	)
	for range 3 {
		cur, err := sys.Admin().GetSettingsWithResponse(ctx)
		if err != nil {
			return 0, nil, err
		}
		if cur.JSON200 == nil || cur.HTTPResponse == nil {
			return 0, nil, fmt.Errorf("get settings: status %d: %s", cur.StatusCode(), cur.Body)
		}
		etag := cur.HTTPResponse.Header.Get("ETag")
		if etag == "" && cur.JSON200.Etag != nil {
			etag = *cur.JSON200.Etag
		}
		res, err := sys.Admin().UpdateSettingsWithBodyWithResponse(ctx, &adminapi.UpdateSettingsParams{IfMatch: etag},
			"application/merge-patch+json", bytes.NewReader(patch))
		if err != nil {
			return 0, nil, err
		}
		status, body = res.StatusCode(), res.Body
		if status != http.StatusPreconditionFailed {
			break
		}
	}
	return status, body, nil
}

// createDisabledIdp registers a disabled identity provider with a placeholder
// issuer that never resolves; it allows no login. The client secret is
// random per run and never used.
func createDisabledIdp(t *testing.T, ctx context.Context, sys harness.System, name string) uuid.UUID {
	t.Helper()
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := hex.EncodeToString(raw)
	res, err := sys.Admin().CreateIdentityProviderWithResponse(ctx, adminapi.CreateIdentityProviderJSONRequestBody{
		DisplayName:  name,
		Type:         adminapi.IdentityProviderCreateTypeKeycloak,
		Issuer:       "https://idp.e2e.invalid/realms/" + strings.ReplaceAll(name, " ", "-"),
		ClientId:     "e2e-approver-idp",
		ClientSecret: &secret,
		Enabled:      ptr(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.JSON201 == nil || res.JSON201.Id == nil {
		t.Fatalf("create identity provider %q: status %d: %s", name, res.StatusCode(), res.Body)
	}
	return *res.JSON201.Id
}

// deleteIdp deletes an identity provider; a provider that is already gone is fine.
func deleteIdp(ctx context.Context, sys harness.System, id uuid.UUID) error {
	cur, err := sys.Admin().GetIdentityProviderWithResponse(ctx, id)
	if err != nil {
		return err
	}
	if cur.StatusCode() == http.StatusNotFound {
		return nil
	}
	if cur.HTTPResponse == nil || cur.JSON200 == nil {
		return fmt.Errorf("read: status %d", cur.StatusCode())
	}
	del, err := sys.Admin().DeleteIdentityProviderWithResponse(ctx, id, &adminapi.DeleteIdentityProviderParams{IfMatch: cur.HTTPResponse.Header.Get("ETag")})
	if err != nil {
		return err
	}
	if del.StatusCode() >= 300 && del.StatusCode() != http.StatusNotFound {
		return fmt.Errorf("status %d: %s", del.StatusCode(), del.Body)
	}
	return nil
}

// approverIdpStaleAfter is the age after which a disabled "e2e approver idp"
// provider counts as left over by a crashed run rather than in use by a
// concurrent one; the check itself takes seconds.
const approverIdpStaleAfter = time.Hour

// removeApproverIdps removes the disabled providers of earlier runs that did
// not clean up (created more than approverIdpStaleAfter ago), and first
// clears the setting to null when it names one of them: a run killed or timed
// out before its cleanup leaves the setting naming its provider.
func removeApproverIdps(t *testing.T, ctx context.Context, sys harness.System) {
	t.Helper()
	var leftovers []uuid.UUID
	params := &adminapi.ListIdentityProvidersParams{}
	for {
		res, err := sys.Admin().ListIdentityProvidersWithResponse(ctx, params)
		if err != nil || res.JSON200 == nil {
			t.Fatalf("list identity providers: %v", statusOf(res, err))
		}
		for _, p := range res.JSON200.Items {
			if p.Id != nil && !p.Enabled && strings.HasPrefix(p.DisplayName, approverIdpPrefix) &&
				p.CreatedAt != nil && time.Since(*p.CreatedAt) > approverIdpStaleAfter {
				leftovers = append(leftovers, *p.Id)
			}
		}
		if res.JSON200.NextCursor == nil || *res.JSON200.NextCursor == "" {
			break
		}
		params = &adminapi.ListIdentityProvidersParams{Cursor: res.JSON200.NextCursor}
	}
	if len(leftovers) == 0 {
		return
	}
	cur, err := approverIdpSetting(ctx, sys)
	if err != nil {
		t.Fatal(err)
	}
	if cur != nil && slices.Contains(leftovers, *cur) {
		if status, body, err := setApproverIdp(ctx, sys, nil); err != nil || status != http.StatusOK {
			t.Fatalf("clear access_approver_idp_id left by an earlier run: status %d, %v: %s", status, err, body)
		}
		t.Logf("cleared access_approver_idp_id, which named provider %s left by an earlier run", *cur)
	}
	for _, id := range leftovers {
		if err := deleteIdp(ctx, sys, id); err != nil {
			t.Errorf("delete identity provider %s left by an earlier run: %v", id, err)
		}
	}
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
