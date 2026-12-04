package edge_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

const (
	ledgerID  = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a90"
	requestID = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e01"
	validBody = `{"application_id":"` + ledgerID + `","duration_seconds":14400,"justification":"Month-end close (ticket FIN-2211)."}`
)

// portalCall sends one Portal API request with the session cookie of token
// and, when csrf is set, its CSRF header.
func portalCall(t *testing.T, c *http.Client, method, path, token string, csrf bool, body string) (int, http.Header, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, "https://"+portalHost+"/api/portal/v1"+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.AddCookie(&http.Cookie{Name: edge.CookiePortal, Value: token})
	}
	if csrf {
		req.Header.Set(edge.HeaderCSRF, edge.CSRFToken(token))
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%s %s: body %q is not JSON: %v", method, path, raw, err)
		}
	}
	return resp.StatusCode, resp.Header, out
}

func accessRequestClient(h *harness) *http.Client {
	c := h.client(false)
	c.Jar = nil
	return c
}

// pendingRequest is a UserAccessRequest as the control plane returns a new
// request.
func pendingRequest() *edgev1.UserAccessRequest {
	created := time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)
	return &edgev1.UserAccessRequest{
		AccessRequestId: requestID, ApplicationId: ledgerID, ApplicationName: "Finance ledger",
		Status: edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_PENDING, RequestedDuration: durationpb.New(4 * time.Hour),
		Justification: "Month-end close (ticket FIN-2211).", CreatedAt: timestamppb.New(created),
		DecisionDeadline: timestamppb.New(created.Add(24 * time.Hour)),
	}
}

// TestRequestableApplicationsRelay covers FR-POL-09 (IF-6
// listRequestableApplications): the data plane relays the session and its
// context, maps kind, protocol and the duration bounds, and leaves out an
// application it cannot represent (unknown protocol or a maximum that is not
// a whole number of hours within 1 to 720) instead of offering it.
func TestRequestableApplicationsRelay(t *testing.T) {
	h := newHarness(t)
	var got atomic.Pointer[edgev1.ListRequestableApplicationsRequest]
	h.api.Handle(edgev1.AccessRequestService_ListRequestableApplications_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.ListRequestableApplicationsRequest) (*edgev1.ListRequestableApplicationsResponse, error) {
			got.Store(r)
			return &edgev1.ListRequestableApplicationsResponse{Applications: []*edgev1.RequestableApplication{
				{ApplicationId: ledgerID, Name: "Finance ledger", Description: "Ledger", Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTPS, MaxDuration: durationpb.New(8 * time.Hour)},
				{ApplicationId: remoteID, Name: "Ops bastion", Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, MaxDuration: durationpb.New(720 * time.Hour)},
				{ApplicationId: wikiID, Name: "Odd maximum", Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTP, MaxDuration: durationpb.New(90 * time.Minute)},
				{ApplicationId: crmID, Name: "Too long", Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTP, MaxDuration: durationpb.New(721 * time.Hour)},
				{ApplicationId: telnetID, Name: "Unknown protocol", MaxDuration: durationpb.New(time.Hour)},
			}}, nil
		}))
	c := accessRequestClient(h)
	code, _, body := portalCall(t, c, http.MethodGet, "/requestable-applications", aliceToken, false, "")
	if code != http.StatusOK {
		t.Fatalf("status %d: %v", code, body)
	}
	if r := got.Load(); r.GetSessionToken() != aliceToken || r.GetContext().GetClientIp() == "" {
		t.Fatalf("relayed request %v, want the session token and the client context", r)
	}
	items, _ := body["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("items %v, want the two representable applications", items)
	}
	first, second := items[0].(map[string]any), items[1].(map[string]any)
	if first["id"] != ledgerID || first["kind"] != "http" || first["min_duration_seconds"] != 900.0 || first["max_duration_seconds"] != 28800.0 {
		t.Fatalf("first item %v", first)
	}
	if _, ok := first["protocol"]; ok {
		t.Fatalf("http item carries a protocol: %v", first)
	}
	if second["kind"] != "remote" || second["protocol"] != "ssh" || second["max_duration_seconds"] != 2592000.0 {
		t.Fatalf("second item %v", second)
	}

	if code, _, _ := portalCall(t, c, http.MethodGet, "/requestable-applications", "", false, ""); code != http.StatusUnauthorized {
		t.Fatalf("without a session: status %d, want 401", code)
	}
}

// TestAccessRequestListRelay covers FR-POL-09 and FR-POL-10 (IF-6
// listAccessRequests): statuses, the decision comment and the grant window
// of an approved request are passed through; requests that are not
// approved carry no grant, and an empty comment is null.
func TestAccessRequestListRelay(t *testing.T) {
	h := newHarness(t)
	notBefore := time.Date(2026, 12, 3, 8, 12, 0, 0, time.UTC)
	approved := pendingRequest()
	approved.Status = edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_APPROVED
	approved.DecidedAt = timestamppb.New(notBefore)
	approved.DecisionComment = "Two hours."
	approved.TemporaryGrant = &edgev1.TemporaryGrant{TemporaryGrantId: "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e10", NotBefore: timestamppb.New(notBefore),
		NotAfter: timestamppb.New(notBefore.Add(2 * time.Hour)), Status: edgev1.TemporaryGrantStatus_TEMPORARY_GRANT_STATUS_REVOKED, RevokedAt: timestamppb.New(notBefore.Add(time.Hour))}
	rejected := pendingRequest()
	rejected.AccessRequestId = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e03"
	rejected.Status = edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_REJECTED
	rejected.DecidedAt = timestamppb.New(notBefore)
	unknown := pendingRequest()
	unknown.AccessRequestId = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e04"
	unknown.Status = edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_UNSPECIFIED
	h.api.Handle(edgev1.AccessRequestService_ListAccessRequests_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.ListAccessRequestsRequest) (*edgev1.ListAccessRequestsResponse, error) {
			if r.GetSessionToken() != aliceToken {
				return nil, status.Error(codes.Unauthenticated, "unknown session")
			}
			return &edgev1.ListAccessRequestsResponse{AccessRequests: []*edgev1.UserAccessRequest{approved, pendingRequest(), rejected, unknown}}, nil
		}))
	c := accessRequestClient(h)
	code, _, body := portalCall(t, c, http.MethodGet, "/access-requests", aliceToken, false, "")
	if code != http.StatusOK {
		t.Fatalf("status %d: %v", code, body)
	}
	items, _ := body["items"].([]any)
	if len(items) != 4 {
		t.Fatalf("items %v", items)
	}
	a := items[0].(map[string]any)
	g, _ := a["grant"].(map[string]any)
	if a["status"] != "approved" || a["decision_comment"] != "Two hours." || a["decided_at"] != "2026-12-03T08:12:00Z" || a["duration_seconds"] != 14400.0 ||
		g["not_before"] != "2026-12-03T08:12:00Z" || g["not_after"] != "2026-12-03T10:12:00Z" || g["status"] != "revoked" || g["revoked_at"] != "2026-12-03T09:12:00Z" {
		t.Fatalf("approved item %v", a)
	}
	p := items[1].(map[string]any)
	if p["status"] != "pending" || p["decided_at"] != nil || p["decision_comment"] != nil || p["grant"] != nil || p["decision_deadline"] != "2026-12-04T08:00:00Z" {
		t.Fatalf("pending item %v", p)
	}
	if r := items[2].(map[string]any); r["status"] != "rejected" || r["grant"] != nil {
		t.Fatalf("rejected item %v", r)
	}
	if u := items[3].(map[string]any); u["status"] != "expired" {
		t.Fatalf("unset status %v, want a final state without actions (expired)", u)
	}
	if code, _, body := portalCall(t, c, http.MethodGet, "/access-requests", bobToken, false, ""); code != http.StatusUnauthorized {
		t.Fatalf("Edge API UNAUTHENTICATED: status %d %v, want 401", code, body)
	}
}

// TestCreateAccessRequestRelay covers FR-POL-09 (IF-6 createAccessRequest,
// ADR-0069 decision 4): a valid body is relayed with the session, the
// duration and the client context and answers 201; each control plane
// refusal maps to its IF-6 problem; a malformed body is refused by the data
// plane before the control plane is asked, so validation comes first in the
// refusal order; a duration below 15 minutes or in part minutes is not the
// data plane's to refuse, so that eligibility (404) is decided before it.
func TestCreateAccessRequestRelay(t *testing.T) {
	h := newHarness(t)
	// Every rate limiter look-up is a second later, so the many requests
	// of this test stay within the limits.
	var tick atomic.Int64
	start := time.Now()
	h.edge.SetClock(func() time.Time { return start.Add(time.Duration(tick.Add(1)) * time.Second) })
	var refusal atomic.Int32
	var rpcErr atomic.Pointer[error]
	var calls atomic.Int32
	var last atomic.Pointer[edgev1.CreateAccessRequestRequest]
	h.api.Handle(edgev1.AccessRequestService_CreateAccessRequest_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.CreateAccessRequestRequest) (*edgev1.CreateAccessRequestResponse, error) {
			calls.Add(1)
			last.Store(r)
			if e := rpcErr.Load(); e != nil {
				return nil, *e
			}
			if v := refusal.Load(); v != 0 {
				return &edgev1.CreateAccessRequestResponse{Result: &edgev1.CreateAccessRequestResponse_Refusal{Refusal: edgev1.AccessRequestRefusal(v)}}, nil
			}
			return &edgev1.CreateAccessRequestResponse{Result: &edgev1.CreateAccessRequestResponse_AccessRequest{AccessRequest: pendingRequest()}}, nil
		}))
	c := accessRequestClient(h)

	code, _, body := portalCall(t, c, http.MethodPost, "/access-requests", aliceToken, true, validBody)
	if code != http.StatusCreated || body["id"] != requestID || body["status"] != "pending" || body["grant"] != nil {
		t.Fatalf("valid request: status %d %v, want 201 with the pending request", code, body)
	}
	r := last.Load()
	if r.GetSessionToken() != aliceToken || r.GetApplicationId() != ledgerID || r.GetRequestedDuration().AsDuration() != 4*time.Hour ||
		r.GetJustification() != "Month-end close (ticket FIN-2211)." || r.GetContext().GetClientIp() == "" {
		t.Fatalf("relayed request %v", r)
	}

	for _, tc := range []struct {
		refusal edgev1.AccessRequestRefusal
		status  int
		code    string
	}{
		{edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_NOT_REQUESTABLE, http.StatusNotFound, "not_found"},
		{edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_ACCESS_ACTIVE, http.StatusConflict, "access_active"},
		{edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_REQUEST_PENDING, http.StatusConflict, "request_pending"},
		{edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_ACCESS_ALLOWED, http.StatusConflict, "access_allowed"},
		{edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_DURATION_OUT_OF_RANGE, http.StatusUnprocessableEntity, "duration_out_of_range"},
	} {
		refusal.Store(int32(tc.refusal))
		code, _, body := portalCall(t, c, http.MethodPost, "/access-requests", aliceToken, true, validBody)
		if code != tc.status || body["code"] != tc.code || !strings.HasPrefix(body["type"].(string), "urn:zeroray:problem:") {
			t.Errorf("refusal %v: status %d %v, want %d %s", tc.refusal, code, body, tc.status, tc.code)
		}
	}

	// Below the minimum and in part minutes: the control plane decides,
	// eligibility first (here: not requestable, 404).
	refusal.Store(int32(edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_NOT_REQUESTABLE))
	for _, d := range []string{"600", "930"} {
		code, _, body := portalCall(t, c, http.MethodPost, "/access-requests", aliceToken, true,
			`{"application_id":"`+ledgerID+`","duration_seconds":`+d+`,"justification":"x"}`)
		if code != http.StatusNotFound || body["code"] != "not_found" {
			t.Errorf("duration %s for an application the user may not request: status %d %v, want 404 before the duration check", d, code, body)
		}
	}

	before := calls.Load()
	long := strings.Repeat("a", 1001)
	for name, b := range map[string]string{
		"missing application":        `{"duration_seconds":3600,"justification":"x"}`,
		"application not a UUID":     `{"application_id":"ledger","duration_seconds":3600,"justification":"x"}`,
		"missing duration":           `{"application_id":"` + ledgerID + `","justification":"x"}`,
		"duration not an integer":    `{"application_id":"` + ledgerID + `","duration_seconds":3600.5,"justification":"x"}`,
		"duration a string":          `{"application_id":"` + ledgerID + `","duration_seconds":"3600","justification":"x"}`,
		"duration zero":              `{"application_id":"` + ledgerID + `","duration_seconds":0,"justification":"x"}`,
		"duration over 30 days":      `{"application_id":"` + ledgerID + `","duration_seconds":2592060,"justification":"x"}`,
		"missing justification":      `{"application_id":"` + ledgerID + `","duration_seconds":3600}`,
		"empty justification":        `{"application_id":"` + ledgerID + `","duration_seconds":3600,"justification":""}`,
		"only spaces":                `{"application_id":"` + ledgerID + `","duration_seconds":3600,"justification":"   \n"}`,
		"only no-break spaces":       `{"application_id":"` + ledgerID + `","duration_seconds":3600,"justification":"\u00a0\u00a0"}`,
		"control character":          `{"application_id":"` + ledgerID + `","duration_seconds":3600,"justification":"a\tb"}`,
		"C1 control character":       `{"application_id":"` + ledgerID + `","duration_seconds":3600,"justification":"a\u0085b"}`,
		"justification too long":     `{"application_id":"` + ledgerID + `","duration_seconds":3600,"justification":"` + long + `"}`,
		"unknown member":             `{"application_id":"` + ledgerID + `","duration_seconds":3600,"justification":"x","start":"now"}`,
		"null application":           `{"application_id":null,"duration_seconds":3600,"justification":"x"}`,
		"body not an object":         `[1]`,
		"application not a string":   `{"application_id":7,"duration_seconds":3600,"justification":"x"}`,
		"justification not a string": `{"application_id":"` + ledgerID + `","duration_seconds":3600,"justification":true}`,
	} {
		code, _, body := portalCall(t, c, http.MethodPost, "/access-requests", aliceToken, true, b)
		if code != http.StatusUnprocessableEntity || body["code"] != "validation_failed" {
			t.Errorf("%s: status %d %v, want 422 validation_failed", name, code, body)
		}
	}
	if n := calls.Load() - before; n != 0 {
		t.Fatalf("%d malformed requests reached the control plane, want 0 (validation comes first)", n)
	}
	// A line feed and non-Latin text are allowed; 1000 characters are.
	for name, j := range map[string]string{"line feed": `line one\nline two`, "1000 characters": strings.Repeat("ž", 1000)} {
		refusal.Store(0)
		code, _, body := portalCall(t, c, http.MethodPost, "/access-requests", aliceToken, true,
			`{"application_id":"`+ledgerID+`","duration_seconds":3600,"justification":"`+j+`"}`)
		if code != http.StatusCreated {
			t.Errorf("%s: status %d %v, want 201", name, code, body)
		}
	}

	if code, _, body := portalCall(t, c, http.MethodPost, "/access-requests", aliceToken, true, `{"application_id": [`); code != http.StatusBadRequest || body["code"] != "invalid_body" {
		t.Errorf("malformed JSON: status %d %v, want 400", code, body)
	}
	before = calls.Load()
	if code, _, body := portalCall(t, c, http.MethodPost, "/access-requests", aliceToken, false, validBody); code != http.StatusForbidden || body["code"] != "csrf_token_invalid" {
		t.Errorf("without CSRF: status %d %v, want 403", code, body)
	}
	if code, _, _ := portalCall(t, c, http.MethodPost, "/access-requests", "", false, validBody); code != http.StatusUnauthorized {
		t.Errorf("without a session: status %d, want 401", code)
	}
	if n := calls.Load() - before; n != 0 {
		t.Fatalf("%d requests without CSRF or session reached the control plane", n)
	}

	invalid := status.Error(codes.InvalidArgument, "justification has a control character")
	rpcErr.Store(&invalid)
	if code, _, body := portalCall(t, c, http.MethodPost, "/access-requests", aliceToken, true, validBody); code != http.StatusUnprocessableEntity || body["code"] != "validation_failed" {
		t.Errorf("Edge API INVALID_ARGUMENT: status %d %v, want 422 validation_failed", code, body)
	}
	unauth := status.Error(codes.Unauthenticated, "session ended")
	rpcErr.Store(&unauth)
	if code, _, _ := portalCall(t, c, http.MethodPost, "/access-requests", aliceToken, true, validBody); code != http.StatusUnauthorized {
		t.Errorf("Edge API UNAUTHENTICATED: status %d, want 401", code)
	}
	if code, _, _ := portalCall(t, c, http.MethodPost, "/access-requests", "unknown-session-token-0123456789abcdefghijk", true, validBody); code != http.StatusUnauthorized {
		t.Errorf("unknown session: status %d, want 401", code)
	}
}

// TestCancelAccessRequestRelay covers FR-POL-09 (IF-6 cancelAccessRequest):
// the user's own pending request is cancelled; Edge API NOT_FOUND (an
// unknown request or another user's) answers 404, FAILED_PRECONDITION (no
// longer pending, also past the decision deadline) answers 409
// request_not_pending; an ID that is not a UUID never reaches the control
// plane; CSRF is required.
func TestCancelAccessRequestRelay(t *testing.T) {
	h := newHarness(t)
	var calls atomic.Int32
	h.api.Handle(edgev1.AccessRequestService_CancelAccessRequest_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.CancelAccessRequestRequest) (*edgev1.CancelAccessRequestResponse, error) {
			calls.Add(1)
			switch {
			case r.GetSessionToken() == bobToken:
				// Alice's request seen from Bob's session.
				return nil, status.Error(codes.NotFound, "no such request")
			case r.GetAccessRequestId() != requestID:
				return nil, status.Error(codes.FailedPrecondition, "request is not pending")
			}
			a := pendingRequest()
			a.Status = edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_CANCELLED
			a.DecidedAt = timestamppb.New(a.GetCreatedAt().AsTime().Add(2 * time.Minute))
			return &edgev1.CancelAccessRequestResponse{AccessRequest: a}, nil
		}))
	c := accessRequestClient(h)
	path := "/access-requests/" + requestID + ":cancel"
	code, _, body := portalCall(t, c, http.MethodPost, path, aliceToken, true, "")
	if code != http.StatusOK || body["status"] != "cancelled" || body["decided_at"] != "2026-12-03T08:02:00Z" {
		t.Fatalf("own pending request: status %d %v, want 200 cancelled", code, body)
	}
	if code, _, body := portalCall(t, c, http.MethodPost, path, bobToken, true, ""); code != http.StatusNotFound || body["code"] != "not_found" {
		t.Errorf("another user's request: status %d %v, want 404", code, body)
	}
	if code, _, body := portalCall(t, c, http.MethodPost, "/access-requests/0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e05:cancel", aliceToken, true, ""); code != http.StatusConflict || body["code"] != "request_not_pending" {
		t.Errorf("request no longer pending: status %d %v, want 409 request_not_pending", code, body)
	}
	before := calls.Load()
	if code, _, _ := portalCall(t, c, http.MethodPost, "/access-requests/not-a-uuid:cancel", aliceToken, true, ""); code != http.StatusNotFound {
		t.Errorf("malformed ID: status %d, want 404", code)
	}
	if code, _, body := portalCall(t, c, http.MethodPost, path, aliceToken, false, ""); code != http.StatusForbidden || body["code"] != "csrf_token_invalid" {
		t.Errorf("without CSRF: status %d %v, want 403", code, body)
	}
	if code, _, _ := portalCall(t, c, http.MethodPost, path, "", false, ""); code != http.StatusUnauthorized {
		t.Errorf("without a session: status %d, want 401", code)
	}
	if code, _, _ := portalCall(t, c, http.MethodGet, path, aliceToken, true, ""); code != http.StatusNotFound {
		t.Errorf("GET on the cancel path: status %d, want 404", code)
	}
	if n := calls.Load() - before; n != 0 {
		t.Fatalf("%d invalid cancel requests reached the control plane", n)
	}
}

// TestCreateAccessRequestRateLimitedPerUser covers FR-POL-09 and section
// 8.3: request creation is limited per user, across client addresses, and
// the lockout is audited once with the user; another user is not affected.
func TestCreateAccessRequestRateLimitedPerUser(t *testing.T) {
	sink := &auditSink{}
	h := newHarness(t, withTrustedLoopback(), func(h *harness, _ *edge.Options) { sink.install(h.api) })
	now := time.Now()
	h.edge.SetClock(func() time.Time { return now })
	refused := 0
	for i := range 40 {
		// A new client address per request, so the per-IP limit never applies.
		c := h.proxyClient("203.0.113." + strconv.Itoa(i+1))
		c.Jar = nil
		code, hdr, _ := portalCall(t, c, http.MethodPost, "/access-requests", aliceToken, true, validBody)
		if code == http.StatusTooManyRequests {
			refused++
			if hdr.Get("Retry-After") == "" {
				t.Fatal("429 without Retry-After")
			}
		}
	}
	if refused < 5 {
		t.Fatalf("%d of 40 requests from one user refused, want the per-user limit to apply", refused)
	}
	c := h.proxyClient("198.51.100.200")
	c.Jar = nil
	if code, _, body := portalCall(t, c, http.MethodPost, "/access-requests", bobToken, true, validBody); code == http.StatusTooManyRequests {
		t.Fatalf("another user refused: %v", body)
	}
	waitFor(t, 5*time.Second, func() bool { return sink.has(`"action":"lockout"`) })
	time.Sleep(100 * time.Millisecond)
	if n := sink.count(`"scope":"user"`); n != 1 {
		t.Fatalf("%d lockout events with scope user, want 1", n)
	}
	if !sink.has(`"operation":"create_access_request"`) || !sink.has(`"id":"`+aliceUserID+`"`) {
		t.Fatal("lockout event lacks the operation or the user")
	}
}

// TestLauncherTemporaryAccessUntil covers FR-POL-08 (IF-6
// PortalApplication.temporary_access_until): the end of a temporary grant
// reaches the launcher; an application with standing access has none.
func TestLauncherTemporaryAccessUntil(t *testing.T) {
	h := newHarness(t)
	until := time.Date(2026, 12, 3, 10, 12, 0, 0, time.UTC)
	h.api.Handle(edgev1.AccessService_ListApplications_FullMethodName, fakes.Unary(
		func(context.Context, *edgev1.ListApplicationsRequest) (*edgev1.ListApplicationsResponse, error) {
			return &edgev1.ListApplicationsResponse{Applications: []*edgev1.PortalApplication{
				{ApplicationId: crmID, Name: "CRM", Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTPS, LaunchUrl: "https://" + crmHost + "/", TemporaryAccessUntil: timestamppb.New(until)},
				{ApplicationId: wikiID, Name: "Wiki", Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTPS, LaunchUrl: "https://" + wikiHost + "/"},
			}}, nil
		}))
	code, _, body := portalCall(t, accessRequestClient(h), http.MethodGet, "/applications", aliceToken, false, "")
	if code != http.StatusOK {
		t.Fatalf("status %d %v", code, body)
	}
	items := body["items"].([]any)
	if a := items[0].(map[string]any); a["temporary_access_until"] != "2026-12-03T10:12:00Z" {
		t.Fatalf("temporary item %v", a)
	}
	if a := items[1].(map[string]any); a["temporary_access_until"] != nil {
		t.Fatalf("standing access item %v carries temporary_access_until", a)
	}
}
