package policy

import (
	"context"
	"errors"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
)

// The Admin API areas "Access requests" and "Temporary grants" (IF-1,
// owned by WS3, priority L, FR-ADM-05, ADR-0069).

var (
	_ contracts.AccessRequestsHandlers  = accessRequestsHandlers{}
	_ contracts.TemporaryGrantsHandlers = temporaryGrantsHandlers{}
)

// AccessRequestsHandlers returns the "Access requests" area, or nil when
// the store cannot hold time-limited access (the area then answers 501).
func (s *Service) AccessRequestsHandlers() contracts.AccessRequestsHandlers {
	if s.temp == nil {
		return nil
	}
	return accessRequestsHandlers{s}
}

// TemporaryGrantsHandlers returns the "Temporary grants" area, or nil when
// the store cannot hold time-limited access.
func (s *Service) TemporaryGrantsHandlers() contracts.TemporaryGrantsHandlers {
	if s.temp == nil {
		return nil
	}
	return temporaryGrantsHandlers{s}
}

type accessRequestsHandlers struct{ s *Service }

type temporaryGrantsHandlers struct{ s *Service }

func requestNotFound(id string) adminapi.Problem {
	return prob(404, "not-found", "Not found", "not_found", "Access request "+id+" does not exist.", nil)
}

func grantNotFound(id string) adminapi.Problem {
	return prob(404, "not-found", "Not found", "not_found", "Temporary grant "+id+" does not exist.", nil)
}

func badCursor() adminapi.Problem {
	return prob(400, "bad-request", "Bad request", "invalid_parameter", "Invalid cursor.", nil)
}

// opProblem renders a refusal as problem details.
func opProblem(e *opError) adminapi.Problem {
	switch e.status {
	case 403:
		return prob(403, "forbidden", "Forbidden", e.code, e.detail, nil)
	case 409:
		return prob(409, "conflict", "Conflict", e.code, e.detail, nil)
	case 412:
		return prob(412, "precondition-failed", "Precondition failed", e.code, e.detail, nil)
	}
	return prob(422, "validation-failed", "Validation failed", e.code, e.detail, nil)
}

func decisionActor(typ, id, name string) *adminapi.DecisionActor {
	if typ == "" || !resourceIDPattern.MatchString(id) {
		return nil
	}
	return &adminapi.DecisionActor{Type: adminapi.DecisionActorType(typ), Id: apiID(id), Name: name}
}

func userRef(id, idp, subject, display, email string) adminapi.UserRef {
	u := adminapi.UserRef{Id: apiID(id), IdpId: apiID(idp), Subject: subject}
	if display != "" {
		u.DisplayName = ptr(display)
	}
	if email != "" {
		u.Email = ptr(openapi_types.Email(email))
	}
	return u
}

// requestToAPI converts a request for the caller dc.
func (s *Service) requestToAPI(ctx context.Context, r AccessRequestRecord, dc decider, who Person, now time.Time, names map[string]string) adminapi.AccessRequest {
	st := r.Effective(now)
	out := adminapi.AccessRequest{
		Id: apiID(r.ID), User: userRef(r.UserID, r.UserIDPID, r.UserSubject, r.UserDisplayName, r.UserEmail),
		ApplicationId: apiID(r.ApplicationID), ApplicationName: s.applicationName(ctx, r.ApplicationID, r.ApplicationName, names),
		Status: adminapi.AccessRequestStatus(st), RequestedDurationSeconds: int(r.RequestedDuration / time.Second),
		Justification: r.Justification, CreatedAt: r.CreatedAt.UTC(), DecisionDeadline: r.DecisionDeadline.UTC(),
		DecidedBy:       decisionActor(r.DecidedByType, r.DecidedByID, r.DecidedByName),
		DecisionComment: r.DecisionComment, AllowedActions: dc.requestActions(r, who, now),
		Etag: ptr(requestETag(r.Version)),
	}
	if r.ApprovedDuration > 0 {
		out.ApprovedDurationSeconds = ptr(int(r.ApprovedDuration / time.Second))
	}
	switch {
	case r.DecidedAt != nil:
		out.DecidedAt = ptr(r.DecidedAt.UTC())
	case st == RequestExpired:
		out.DecidedAt = ptr(r.DecisionDeadline.UTC())
	}
	if r.TemporaryGrant != nil {
		out.TemporaryGrantId = ptr(apiID(r.TemporaryGrant.ID))
	}
	return out
}

func (s *Service) grantToAPI(ctx context.Context, g TemporaryGrantRecord, dc decider, now time.Time, names map[string]string) adminapi.TemporaryGrant {
	out := adminapi.TemporaryGrant{
		Id: apiID(g.ID), AccessRequestId: apiID(g.AccessRequestID),
		User:          userRef(g.UserID, g.UserIDPID, g.UserSubject, g.UserDisplayName, g.UserEmail),
		ApplicationId: apiID(g.ApplicationID), ApplicationName: s.applicationName(ctx, g.ApplicationID, g.ApplicationName, names),
		NotBefore: g.NotBefore.UTC(), NotAfter: g.NotAfter.UTC(), Status: grantStatus(g, now),
		RevokedBy: decisionActor(g.RevokedByType, g.RevokedByID, g.RevokedByName), RevokeReason: g.RevokeReason,
		AllowedActions: dc.grantActions(g, now), Etag: ptr(grantETag(g.Version)),
	}
	if a := decisionActor(g.ApprovedByType, g.ApprovedByID, g.ApprovedByName); a != nil {
		out.ApprovedBy = *a
	}
	if g.RevokedAt != nil {
		out.RevokedAt = ptr(g.RevokedAt.UTC())
	}
	return out
}

// requesters reads the users records of the requests' users in one call.
func (s *Service) requesters(ctx context.Context, recs []AccessRequestRecord) (map[string]Person, error) {
	ids := make([]string, 0, len(recs))
	for _, r := range recs {
		ids = append(ids, r.UserID)
	}
	return s.personsOf(ctx, ids)
}

func optFilterID(u *openapi_types.UUID) string {
	if u == nil {
		return ""
	}
	return u.String()
}

// ListAccessRequests serves GET /access-requests.
func (h accessRequestsHandlers) ListAccessRequests(ctx context.Context, req adminapi.ListAccessRequestsRequestObject) (adminapi.ListAccessRequestsResponseObject, error) {
	s := h.s
	after, ok := decodeCursor(req.Params.Cursor)
	if !ok || (after != "" && !resourceIDPattern.MatchString(after)) {
		return adminapi.ListAccessRequests400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(badCursor())}, nil
	}
	limit := pageLimit(req.Params.Limit)
	now := s.now()
	f := requestFilter{before: after, limit: limit + 1, now: now,
		userID: optFilterID(req.Params.UserId), appID: optFilterID(req.Params.ApplicationId)}
	if req.Params.Status != nil {
		f.status = string(*req.Params.Status)
	}
	recs, err := listRequests(ctx, s.temp.querier(), f)
	if err != nil {
		return nil, err
	}
	count, err := pendingCount(ctx, s.temp.querier(), now)
	if err != nil {
		return nil, err
	}
	out := adminapi.ListAccessRequests200JSONResponse{Items: []adminapi.AccessRequest{}, PendingCount: count}
	if len(recs) > limit {
		recs = recs[:limit]
		out.NextCursor = ptr(encodeCursor(recs[limit-1].ID))
	}
	dc, err := s.requestDecider(ctx)
	if err != nil {
		return nil, err
	}
	out.DecisionsBlockedReason = dc.blockedReason()
	persons, err := s.requesters(ctx, recs)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, r := range recs {
		out.Items = append(out.Items, s.requestToAPI(ctx, r, dc, requester(r, persons), now, names))
	}
	return out, nil
}

// GetAccessRequest serves GET /access-requests/{id}.
func (h accessRequestsHandlers) GetAccessRequest(ctx context.Context, req adminapi.GetAccessRequestRequestObject) (adminapi.GetAccessRequestResponseObject, error) {
	s := h.s
	r, err := getRequest(ctx, s.temp.querier(), req.Id.String(), false)
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.GetAccessRequest404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(requestNotFound(req.Id.String()))}, nil
	}
	if err != nil {
		return nil, err
	}
	out, err := s.requestView(ctx, r)
	if err != nil {
		return nil, err
	}
	return adminapi.GetAccessRequest200JSONResponse{Body: out, Headers: adminapi.GetAccessRequest200ResponseHeaders{ETag: out.Etag}}, nil
}

func (s *Service) requestView(ctx context.Context, r AccessRequestRecord) (adminapi.AccessRequest, error) {
	dc, err := s.requestDecider(ctx)
	if err != nil {
		return adminapi.AccessRequest{}, err
	}
	persons, err := s.requesters(ctx, []AccessRequestRecord{r})
	if err != nil {
		return adminapi.AccessRequest{}, err
	}
	return s.requestToAPI(ctx, r, dc, requester(r, persons), s.now(), nil), nil
}

// ApproveAccessRequest serves POST /access-requests/{id}:approve.
func (h accessRequestsHandlers) ApproveAccessRequest(ctx context.Context, req adminapi.ApproveAccessRequestRequestObject) (adminapi.ApproveAccessRequestResponseObject, error) {
	s := h.s
	var duration *int
	var comment *string
	if req.Body != nil {
		duration, comment = req.Body.DurationSeconds, req.Body.Comment
	}
	r, err := s.approve(ctx, req.Id.String(), req.Params.IfMatch, duration, comment)
	var oe *opError
	switch {
	case errors.Is(err, contracts.ErrNotFound):
		return adminapi.ApproveAccessRequest404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(requestNotFound(req.Id.String()))}, nil
	case errors.As(err, &oe):
		p := opProblem(oe)
		switch oe.status {
		case 403:
			return adminapi.ApproveAccessRequest403ApplicationProblemPlusJSONResponse(p), nil
		case 409:
			return adminapi.ApproveAccessRequest409ApplicationProblemPlusJSONResponse(p), nil
		case 412:
			return adminapi.ApproveAccessRequest412ApplicationProblemPlusJSONResponse{PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(p)}, nil
		}
		return adminapi.ApproveAccessRequest422ApplicationProblemPlusJSONResponse(p), nil
	case err != nil:
		return nil, err
	}
	out, err := s.requestView(ctx, r)
	if err != nil {
		return nil, err
	}
	return adminapi.ApproveAccessRequest200JSONResponse{Body: out, Headers: adminapi.ApproveAccessRequest200ResponseHeaders{ETag: out.Etag}}, nil
}

// RejectAccessRequest serves POST /access-requests/{id}:reject.
func (h accessRequestsHandlers) RejectAccessRequest(ctx context.Context, req adminapi.RejectAccessRequestRequestObject) (adminapi.RejectAccessRequestResponseObject, error) {
	s := h.s
	var comment *string
	if req.Body != nil {
		comment = req.Body.Comment
	}
	r, err := s.reject(ctx, req.Id.String(), req.Params.IfMatch, comment)
	var oe *opError
	switch {
	case errors.Is(err, contracts.ErrNotFound):
		return adminapi.RejectAccessRequest404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(requestNotFound(req.Id.String()))}, nil
	case errors.As(err, &oe):
		p := opProblem(oe)
		switch oe.status {
		case 403:
			return adminapi.RejectAccessRequest403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: adminapi.ForbiddenApplicationProblemPlusJSONResponse(p)}, nil
		case 409:
			return adminapi.RejectAccessRequest409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(p)}, nil
		case 412:
			return adminapi.RejectAccessRequest412ApplicationProblemPlusJSONResponse{PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(p)}, nil
		}
		return adminapi.RejectAccessRequest422ApplicationProblemPlusJSONResponse{ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(p)}, nil
	case err != nil:
		return nil, err
	}
	out, err := s.requestView(ctx, r)
	if err != nil {
		return nil, err
	}
	return adminapi.RejectAccessRequest200JSONResponse{Body: out, Headers: adminapi.RejectAccessRequest200ResponseHeaders{ETag: out.Etag}}, nil
}

// ListTemporaryGrants serves GET /temporary-grants.
func (h temporaryGrantsHandlers) ListTemporaryGrants(ctx context.Context, req adminapi.ListTemporaryGrantsRequestObject) (adminapi.ListTemporaryGrantsResponseObject, error) {
	s := h.s
	after, ok := decodeCursor(req.Params.Cursor)
	if !ok || (after != "" && !resourceIDPattern.MatchString(after)) {
		return adminapi.ListTemporaryGrants400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(badCursor())}, nil
	}
	limit := pageLimit(req.Params.Limit)
	now := s.now()
	f := grantFilter{before: after, limit: limit + 1, now: now,
		userID: optFilterID(req.Params.UserId), appID: optFilterID(req.Params.ApplicationId)}
	if req.Params.Status != nil {
		f.status = string(*req.Params.Status)
	}
	recs, err := listGrants(ctx, s.temp.querier(), f)
	if err != nil {
		return nil, err
	}
	out := adminapi.ListTemporaryGrants200JSONResponse{Items: []adminapi.TemporaryGrant{}}
	if len(recs) > limit {
		recs = recs[:limit]
		out.NextCursor = ptr(encodeCursor(recs[limit-1].ID))
	}
	dc, err := s.decider(ctx)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, g := range recs {
		out.Items = append(out.Items, s.grantToAPI(ctx, g, dc, now, names))
	}
	return out, nil
}

// GetTemporaryGrant serves GET /temporary-grants/{id}.
func (h temporaryGrantsHandlers) GetTemporaryGrant(ctx context.Context, req adminapi.GetTemporaryGrantRequestObject) (adminapi.GetTemporaryGrantResponseObject, error) {
	s := h.s
	g, err := getTemporaryGrant(ctx, s.temp.querier(), req.Id.String(), false)
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.GetTemporaryGrant404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(grantNotFound(req.Id.String()))}, nil
	}
	if err != nil {
		return nil, err
	}
	dc, err := s.decider(ctx)
	if err != nil {
		return nil, err
	}
	out := s.grantToAPI(ctx, g, dc, s.now(), nil)
	return adminapi.GetTemporaryGrant200JSONResponse{Body: out, Headers: adminapi.GetTemporaryGrant200ResponseHeaders{ETag: out.Etag}}, nil
}

// RevokeTemporaryGrant serves POST /temporary-grants/{id}:revoke.
func (h temporaryGrantsHandlers) RevokeTemporaryGrant(ctx context.Context, req adminapi.RevokeTemporaryGrantRequestObject) (adminapi.RevokeTemporaryGrantResponseObject, error) {
	s := h.s
	if req.Body == nil {
		return adminapi.RevokeTemporaryGrant400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
			prob(400, "bad-request", "Bad request", "invalid_body", "A request body is required.", nil))}, nil
	}
	g, err := s.revoke(ctx, req.Id.String(), req.Params.IfMatch, req.Body.Reason)
	var oe *opError
	switch {
	case errors.Is(err, contracts.ErrNotFound):
		return adminapi.RevokeTemporaryGrant404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(grantNotFound(req.Id.String()))}, nil
	case errors.As(err, &oe):
		p := opProblem(oe)
		switch oe.status {
		case 403:
			return adminapi.RevokeTemporaryGrant403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: adminapi.ForbiddenApplicationProblemPlusJSONResponse(p)}, nil
		case 409:
			return adminapi.RevokeTemporaryGrant409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(p)}, nil
		case 412:
			return adminapi.RevokeTemporaryGrant412ApplicationProblemPlusJSONResponse{PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(p)}, nil
		}
		return adminapi.RevokeTemporaryGrant422ApplicationProblemPlusJSONResponse{ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(p)}, nil
	case err != nil:
		return nil, err
	}
	dc, err := s.decider(ctx)
	if err != nil {
		return nil, err
	}
	out := s.grantToAPI(ctx, g, dc, s.now(), nil)
	return adminapi.RevokeTemporaryGrant200JSONResponse{Body: out, Headers: adminapi.RevokeTemporaryGrant200ResponseHeaders{ETag: out.Etag}}, nil
}
