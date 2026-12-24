package edge

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// Time-limited access requests (FR-POL-08 to FR-POL-10, priority L,
// ADR-0069). The data plane relays the four IF-6 operations to the Edge API
// AccessRequestService: it authenticates the portal session, checks CSRF on
// the state-changing calls, rate limits request creation per client IP and
// per user, validates the body against the IF-6 schema and maps the control
// plane's refusals and errors to problem details. Eligibility, the refusal
// order after validation and the audit events are the control plane's.

const (
	// minRequestSeconds is the shortest duration that may be requested
	// (IF-6 RequestableApplication.min_duration_seconds).
	minRequestSeconds = 900
	// maxRequestSeconds is the hard limit of a requested duration, 30 days
	// (IF-6 AccessRequestCreate.duration_seconds maximum).
	maxRequestSeconds = 30 * 24 * 3600
	// maxJustificationChars is the IF-6 maxLength of a justification.
	maxJustificationChars = 1000
)

var (
	probValidation = problemBody{Type: "validation-failed", Title: "Validation failed", Status: http.StatusUnprocessableEntity, Code: "validation_failed"}
	// probRequestPending and the other refusals of CreateAccessRequest
	// (ADR-0069 decision 4, IF-6 createAccessRequest).
	probRequestPending    = problemBody{Type: "conflict", Title: "Request already pending", Status: http.StatusConflict, Code: "request_pending", Detail: "You already have a pending request for this application."}
	probAccessActive      = problemBody{Type: "conflict", Title: "Temporary access already active", Status: http.StatusConflict, Code: "access_active", Detail: "You already have active temporary access to this application."}
	probAccessAllowed     = problemBody{Type: "conflict", Title: "Access already allowed", Status: http.StatusConflict, Code: "access_allowed", Detail: "You may already open this application."}
	probDurationRange     = problemBody{Type: "duration-out-of-range", Title: "Duration out of range", Status: http.StatusUnprocessableEntity, Code: "duration_out_of_range", Detail: "The requested duration is outside the allowed range for this application."}
	probRequestNotPending = problemBody{Type: "conflict", Title: "Request not pending", Status: http.StatusConflict, Code: "request_not_pending", Detail: "The request is no longer pending."}
)

func validationProblem(detail string) problemBody {
	p := probValidation
	p.Detail = detail
	return p
}

// refusalProblem maps a CreateAccessRequest refusal to its IF-6 problem
// (access_request.proto AccessRequestRefusal). An unknown value is treated
// as NOT_REQUESTABLE, as the proto prescribes, so ineligible users learn
// nothing about the application.
func refusalProblem(r edgev1.AccessRequestRefusal) problemBody {
	switch r {
	case edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_REQUEST_PENDING:
		return probRequestPending
	case edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_ACCESS_ACTIVE:
		return probAccessActive
	case edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_ACCESS_ALLOWED:
		return probAccessAllowed
	case edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_DURATION_OUT_OF_RANGE:
		return probDurationRange
	default:
		return probNotFound
	}
}

// accessRequestStatusName is the IF-6 AccessRequest.status of s. An unset
// value is an unknown, final state (proto); the portal shows it as expired,
// which offers no action.
func accessRequestStatusName(s edgev1.AccessRequestStatus) string {
	switch s {
	case edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_PENDING:
		return "pending"
	case edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_APPROVED:
		return "approved"
	case edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_REJECTED:
		return "rejected"
	case edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_CANCELLED:
		return "cancelled"
	default:
		return "expired"
	}
}

// temporaryGrantStatusName is the IF-6 grant status of s; an unset value is
// ended (proto), reported as expired.
func temporaryGrantStatusName(s edgev1.TemporaryGrantStatus) string {
	switch s {
	case edgev1.TemporaryGrantStatus_TEMPORARY_GRANT_STATUS_ACTIVE:
		return "active"
	case edgev1.TemporaryGrantStatus_TEMPORARY_GRANT_STATUS_REVOKED:
		return "revoked"
	default:
		return "expired"
	}
}

// optionalTime is the RFC 3339 form of t, or nil when t is unset.
func optionalTime(t interface{ AsTime() time.Time }, set bool) any {
	if !set {
		return nil
	}
	return timeString(t)
}

// accessRequestJSON is the IF-6 AccessRequest of a UserAccessRequest.
func accessRequestJSON(a *edgev1.UserAccessRequest) map[string]any {
	var comment any
	if c := a.GetDecisionComment(); c != "" {
		comment = c
	}
	var g any
	if tg := a.GetTemporaryGrant(); tg != nil && a.GetStatus() == edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_APPROVED {
		g = map[string]any{
			"not_before": timeString(tg.GetNotBefore()),
			"not_after":  timeString(tg.GetNotAfter()),
			"status":     temporaryGrantStatusName(tg.GetStatus()),
			"revoked_at": optionalTime(tg.GetRevokedAt(), tg.GetRevokedAt() != nil),
		}
	}
	return map[string]any{
		"id":                a.GetAccessRequestId(),
		"application_id":    a.GetApplicationId(),
		"application_name":  a.GetApplicationName(),
		"status":            accessRequestStatusName(a.GetStatus()),
		"duration_seconds":  int64(a.GetRequestedDuration().AsDuration() / time.Second),
		"justification":     a.GetJustification(),
		"created_at":        timeString(a.GetCreatedAt()),
		"decision_deadline": timeString(a.GetDecisionDeadline()),
		"decided_at":        optionalTime(a.GetDecidedAt(), a.GetDecidedAt() != nil),
		"decision_comment":  comment,
		"grant":             g,
	}
}

// requestableJSON is the IF-6 RequestableApplication of a, or nil when a
// cannot be represented: an unknown protocol, or a maximum that is not a
// whole number of hours between 1 and 720 (policy-evaluation.md section
// 4.3). Leaving such an application out fails closed.
func requestableJSON(a *edgev1.RequestableApplication) map[string]any {
	kind, proto := protocolName(a.GetProtocol())
	if kind == "" {
		return nil
	}
	maxD := a.GetMaxDuration().AsDuration()
	if maxD < time.Hour || maxD > maxRequestSeconds*time.Second || maxD%time.Hour != 0 {
		return nil
	}
	item := map[string]any{
		"id":                   a.GetApplicationId(),
		"name":                 a.GetName(),
		"description":          a.GetDescription(),
		"kind":                 kind,
		"min_duration_seconds": minRequestSeconds,
		"max_duration_seconds": int64(maxD / time.Second),
	}
	if kind == "remote" {
		item["protocol"] = proto
	}
	return item
}

// validJustification applies the IF-6 AccessRequestCreate.justification
// schema: 1 to 1000 characters, at least one that is not a space, no-break
// space or control character, and no control character other than line
// feed (U+000A).
func validJustification(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n := utf8.RuneCountInString(s)
	if n < 1 || n > maxJustificationChars {
		return false
	}
	visible := false
	for _, r := range s {
		control := r <= 0x1F || (r >= 0x7F && r <= 0x9F)
		if control && r != '\n' {
			return false
		}
		if r != ' ' && r != '\u00a0' && !control {
			visible = true
		}
	}
	return visible
}

// accessRequestCreate is the IF-6 AccessRequestCreate body; pointers tell a
// missing or null member from a zero value.
type accessRequestCreate struct {
	ApplicationID   *string         `json:"application_id"`
	DurationSeconds json.RawMessage `json:"duration_seconds"`
	Justification   *string         `json:"justification"`
}

// decodeAccessRequestCreate reads and validates the body. A body that is
// not JSON is a 400 problem like every malformed Portal API body; a JSON
// body that violates the schema is 422 validation_failed, the first step of
// the refusal order (ADR-0069 decision 4). The duration is checked here only
// for being an integer within the schema's hard limit: the 15 minute minimum,
// whole minutes and the application's maximum come after eligibility, from
// the control plane as DURATION_OUT_OF_RANGE (IF-6 step 6), so that the
// maximum of an application the user may not request cannot be probed.
func decodeAccessRequestCreate(r *http.Request) (*edgev1.CreateAccessRequestRequest, *problemBody) {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	var body accessRequestCreate
	if err := dec.Decode(&body); err != nil {
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			p := probBadRequest("invalid_body", "The request body is not valid JSON.")
			return nil, &p
		}
		p := validationProblem("The request body does not match the access request schema.")
		return nil, &p
	}
	if dec.More() {
		p := probBadRequest("invalid_body", "The request body is not valid JSON.")
		return nil, &p
	}
	if body.ApplicationID == nil || !isUUID(*body.ApplicationID) {
		p := validationProblem("application_id must be an application ID.")
		return nil, &p
	}
	if len(body.DurationSeconds) == 0 || string(body.DurationSeconds) == "null" {
		p := validationProblem("duration_seconds is required.")
		return nil, &p
	}
	// A JSON integer literal only: no string, fraction or exponent.
	secs, err := strconv.ParseInt(string(body.DurationSeconds), 10, 64)
	if err != nil || secs < 1 || secs > maxRequestSeconds {
		p := validationProblem("duration_seconds must be a whole number of seconds of at most 30 days.")
		return nil, &p
	}
	if body.Justification == nil || !validJustification(*body.Justification) {
		p := validationProblem("justification must have 1 to 1000 characters, at least one visible, and no control characters except line feed.")
		return nil, &p
	}
	return &edgev1.CreateAccessRequestRequest{
		ApplicationId:     *body.ApplicationID,
		RequestedDuration: durationpb.New(time.Duration(secs) * time.Second),
		Justification:     *body.Justification,
		Context:           requestContext(r),
	}, nil
}

// listRequestableApplications serves GET /requestable-applications.
func (e *Edge) listRequestableApplications(w http.ResponseWriter, r *http.Request) {
	token := cookieValue(r, CookiePortal)
	if token == "" {
		writeProblem(w, r, probUnauthenticated)
		return
	}
	resp, err := e.accessRequests.ListRequestableApplications(r.Context(), &edgev1.ListRequestableApplicationsRequest{SessionToken: token, Context: requestContext(r)})
	if err != nil {
		writeProblem(w, r, rpcProblem(err))
		return
	}
	items := []map[string]any{}
	for _, a := range resp.GetApplications() {
		if item := requestableJSON(a); item != nil {
			items = append(items, item)
		} else {
			e.logger.Warn("requestable application left out: unknown protocol or invalid maximum duration",
				"application_id", a.GetApplicationId(), "protocol", a.GetProtocol().String(), "max_duration", a.GetMaxDuration().AsDuration().String())
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// listAccessRequests serves GET /access-requests.
func (e *Edge) listAccessRequests(w http.ResponseWriter, r *http.Request) {
	token := cookieValue(r, CookiePortal)
	if token == "" {
		writeProblem(w, r, probUnauthenticated)
		return
	}
	resp, err := e.accessRequests.ListAccessRequests(r.Context(), &edgev1.ListAccessRequestsRequest{SessionToken: token, Context: requestContext(r)})
	if err != nil {
		writeProblem(w, r, rpcProblem(err))
		return
	}
	items := []map[string]any{}
	for _, a := range resp.GetAccessRequests() {
		items = append(items, accessRequestJSON(a))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// createAccessRequest serves POST /access-requests (FR-POL-09).
func (e *Edge) createAccessRequest(w http.ResponseWriter, r *http.Request) {
	token := cookieValue(r, CookiePortal)
	if token == "" {
		writeProblem(w, r, probUnauthenticated)
		return
	}
	if !validCSRF(r, token) {
		writeProblem(w, r, probCSRF)
		return
	}
	if e.rateLimited(w, r) {
		return
	}
	req, prob := decodeAccessRequestCreate(r)
	if prob != nil {
		writeProblem(w, r, *prob)
		return
	}
	// Request creation is rate limited per user across sessions (ADR-0069
	// decision 4, section 8.3); the session names the user.
	sresp, err := e.auth.GetSession(r.Context(), &edgev1.GetSessionRequest{SessionToken: token, Context: req.GetContext(), Touch: true})
	if err != nil {
		writeProblem(w, r, rpcProblem(err))
		return
	}
	s := sresp.GetSession()
	if ok, retry, lockStart := e.requestLimiter.take("user:"+s.GetUser().GetUserId(), e.clock(), true); !ok {
		if lockStart {
			e.auditLockout(r.Context(), req.GetContext(), "user", map[string]any{"operation": "create_access_request"}, s, &e.requestLimiter)
		}
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeProblem(w, r, problemBody{Type: "rate-limited", Title: "Too many requests", Status: http.StatusTooManyRequests, Code: "rate_limited"})
		return
	}
	req.SessionToken = token
	resp, err := e.accessRequests.CreateAccessRequest(r.Context(), req)
	if err != nil {
		p := rpcProblem(err)
		if status.Code(err) == codes.InvalidArgument {
			// The control plane found a malformed field the schema check
			// let through.
			p = validationProblem("")
			p.cause = err.Error()
		}
		writeProblem(w, r, p)
		return
	}
	if a := resp.GetAccessRequest(); a != nil {
		writeJSON(w, http.StatusCreated, accessRequestJSON(a))
		return
	}
	writeProblem(w, r, refusalProblem(resp.GetRefusal()))
}

// cancelAccessRequest serves POST /access-requests/{id}:cancel.
func (e *Edge) cancelAccessRequest(w http.ResponseWriter, r *http.Request, id string) {
	token := cookieValue(r, CookiePortal)
	if token == "" {
		writeProblem(w, r, probUnauthenticated)
		return
	}
	if !validCSRF(r, token) {
		writeProblem(w, r, probCSRF)
		return
	}
	if e.rateLimited(w, r) {
		return
	}
	if !isUUID(id) {
		writeProblem(w, r, probNotFound)
		return
	}
	resp, err := e.accessRequests.CancelAccessRequest(r.Context(), &edgev1.CancelAccessRequestRequest{SessionToken: token, AccessRequestId: id, Context: requestContext(r)})
	if err != nil {
		var p problemBody
		switch status.Code(err) {
		case codes.NotFound, codes.InvalidArgument:
			// Another user's request answers like an unknown one.
			p = probNotFound
		case codes.FailedPrecondition:
			p = probRequestNotPending
		default:
			p = rpcProblem(err)
		}
		p.cause = err.Error()
		writeProblem(w, r, p)
		return
	}
	writeJSON(w, http.StatusOK, accessRequestJSON(resp.GetAccessRequest()))
}
