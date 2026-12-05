package policy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminaudit"
)

// AccessRequestService is the IF-2 Edge API service through which portal
// users request time-limited access and follow their requests (priority L,
// FR-POL-09, ADR-0069). The data plane relays the IF-6 endpoints to it.
type AccessRequestService struct {
	edgev1.UnimplementedAccessRequestServiceServer
	s *Service
}

var _ edgev1.AccessRequestServiceServer = (*AccessRequestService)(nil)

// AccessRequests returns the Edge API AccessRequestService for
// contracts.EdgeImplementations.AccessRequests, or nil when the store
// cannot hold time-limited access (its RPCs then answer UNIMPLEMENTED).
func (s *Service) AccessRequests() *AccessRequestService {
	if s.temp == nil {
		return nil
	}
	return &AccessRequestService{s: s}
}

// requesterPerson returns whether the session's user may file requests:
// their identity provider supplied a person identifier (ADR-0069 decision
// 5, fail closed at the feature).
func (a *AccessRequestService) requesterPerson(ctx context.Context, sess *edgev1.Session) (bool, error) {
	p, ok, err := a.s.person(ctx, sess.GetUser().GetUserId())
	if err != nil {
		return false, err
	}
	return ok && p.HasPersonKey(), nil
}

func unavailable(what string) error { return status.Error(codes.Unavailable, what+" unavailable") }

// ListRequestableApplications implements AccessRequestService
// (api/spec/policy-evaluation.md section 4.3).
func (a *AccessRequestService) ListRequestableApplications(ctx context.Context, req *edgev1.ListRequestableApplicationsRequest) (*edgev1.ListRequestableApplicationsResponse, error) {
	s := a.s
	sr, err := s.pdp.resolveSession(ctx, req.GetSessionToken(), req.GetContext())
	if err != nil {
		return nil, err
	}
	sess := sr.GetSession()
	out := &edgev1.ListRequestableApplicationsResponse{Applications: []*edgev1.RequestableApplication{}}
	ok, err := a.requesterPerson(ctx, sess)
	if err != nil {
		return nil, unavailable("user store")
	}
	if !ok {
		return out, nil
	}
	now := s.now()
	pending, active, err := openApplications(ctx, s.temp.querier(), sess.GetUser().GetUserId(), now)
	if err != nil {
		return nil, unavailable("access request store")
	}
	opts := contracts.ListOptions{Limit: 200}
	for {
		page, err := s.applications.ListApplications(ctx, opts)
		if err != nil {
			return nil, unavailable("applications")
		}
		for _, app := range page.Items {
			id := optID(app.Id)
			if pending[id] || active[id] || !app.Enabled {
				continue
			}
			d, err := s.pdp.decide(ctx, app, sess, req.GetContext(), now, decideOpts{noCalls: true})
			if err != nil {
				return nil, unavailable("policy store")
			}
			if !d.result.RequestableByPolicy || d.reason == "" {
				continue
			}
			ra := &edgev1.RequestableApplication{
				ApplicationId: id, Name: app.Name, Protocol: protocolOf(app),
				MaxDuration: durationpb.New(time.Duration(d.result.MaxDurationHours) * time.Hour),
			}
			if app.Description != nil {
				ra.Description = *app.Description
			}
			out.Applications = append(out.Applications, ra)
		}
		if page.NextCursor == "" {
			break
		}
		opts.Cursor = page.NextCursor
	}
	slices.SortStableFunc(out.Applications, func(x, y *edgev1.RequestableApplication) int {
		if c := strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name)); c != 0 {
			return c
		}
		return strings.Compare(x.ApplicationId, y.ApplicationId)
	})
	return out, nil
}

// refusal answers CreateAccessRequest with a refusal; nothing is stored or
// audited.
func refusal(r edgev1.AccessRequestRefusal) *edgev1.CreateAccessRequestResponse {
	return &edgev1.CreateAccessRequestResponse{Result: &edgev1.CreateAccessRequestResponse_Refusal{Refusal: r}}
}

// errRefused ends the creating transaction with a refusal.
type errRefused struct{ r edgev1.AccessRequestRefusal }

func (e errRefused) Error() string { return "access request refused: " + e.r.String() }

// CreateAccessRequest implements AccessRequestService. Refusals come in the
// order of ADR-0069 decision 4: not requestable (including unknown
// applications and users without a person identifier), an active grant, a
// pending request, already allowed, and last the duration.
func (a *AccessRequestService) CreateAccessRequest(ctx context.Context, req *edgev1.CreateAccessRequestRequest) (*edgev1.CreateAccessRequestResponse, error) {
	s := a.s
	sr, err := s.pdp.resolveSession(ctx, req.GetSessionToken(), req.GetContext())
	if err != nil {
		return nil, err
	}
	if !resourceIDPattern.MatchString(req.GetApplicationId()) {
		return nil, status.Error(codes.InvalidArgument, "application_id must be a resource ID")
	}
	if !validJustification(req.GetJustification()) {
		return nil, status.Error(codes.InvalidArgument,
			"justification must have 1 to 1000 characters, at least one visible, and no control character other than line feed")
	}
	sess := sr.GetSession()
	if ok, err := a.requesterPerson(ctx, sess); err != nil {
		return nil, unavailable("user store")
	} else if !ok {
		return refusal(edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_NOT_REQUESTABLE), nil
	}
	now := s.now()
	offered, app, d, err := s.offered(ctx, req.GetApplicationId(), sess, req.GetContext(), now)
	if err != nil {
		return nil, unavailable("policy store")
	}
	if !offered {
		return refusal(edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_NOT_REQUESTABLE), nil
	}
	userID := sess.GetUser().GetUserId()
	duration := req.GetRequestedDuration().AsDuration()
	if req.GetRequestedDuration() == nil || !req.GetRequestedDuration().IsValid() {
		duration = 0
	}
	maxDuration := time.Duration(d.result.MaxDurationHours) * time.Hour
	timeout := s.pendingTimeout(ctx)
	ip := clientAddr(req.GetContext())
	rec := decisionRecord{
		at: now, session: sess, reqCtx: req.GetContext(), applicationID: optID(app.Id), appHostname: deref(app.Hostname),
		country: s.enrich.requestClient(req.GetContext()).Country,
	}
	if ip.IsValid() {
		rec.clientIP = ip.String()
	}
	targets := map[string]adminaudit.Target{optID(app.Id): {Type: "application", ID: optID(app.Id), Name: deref(app.Hostname)}}
	if targets[optID(app.Id)].Name == "" {
		targets = nil
	}
	var out AccessRequestRecord
	staleExpired := 0
	err = s.temp.tx(ctx, func(tx pgx.Tx) error {
		if err := lockUserApplication(ctx, tx, userID, optID(app.Id)); err != nil {
			return err
		}
		now := s.now()
		if active, err := activeGrantExists(ctx, tx, userID, optID(app.Id), now); err != nil {
			return err
		} else if active {
			return errRefused{edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_ACCESS_ACTIVE}
		}
		if pending, err := effectivePendingExists(ctx, tx, userID, optID(app.Id), now); err != nil {
			return err
		} else if pending {
			return errRefused{edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_REQUEST_PENDING}
		}
		if d.reason == "" {
			return errRefused{edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_ACCESS_ALLOWED}
		}
		if !validDuration(duration, maxDuration) {
			return errRefused{edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_DURATION_OUT_OF_RANGE}
		}
		// A pending request past its deadline that the job has not
		// recorded yet would hold the one-pending index: record it first.
		rows, err := tx.Query(ctx, `SELECT id::text FROM access_requests WHERE user_id = $1 AND application_id = $2
			AND status = 'pending' AND decision_deadline <= $3`, userID, optID(app.Id), now)
		if err != nil {
			return err
		}
		var stale []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			stale = append(stale, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		staleExpired = 0
		for _, id := range stale {
			done, err := expireRequest(ctx, tx, id, now, targets)
			if err != nil {
				return err
			}
			if done {
				staleExpired++
			}
		}
		r := AccessRequestRecord{
			ID: newID(), UserID: userID, UserIDPID: sess.GetUser().GetIdpId(), UserSubject: sess.GetUser().GetSubject(),
			UserDisplayName: truncate(sess.GetUser().GetDisplayName(), 256), UserEmail: truncate(sess.GetUser().GetEmail(), 320),
			UserGroups: subject(sess).Groups, SessionID: sess.GetSessionId(), ApplicationID: optID(app.Id),
			ApplicationName: app.Name, Status: RequestPending, RequestedDuration: duration,
			Justification: req.GetJustification(), CreatedAt: now, DecisionDeadline: now.Add(timeout), Version: 1,
		}
		if err := insertRequest(ctx, tx, r); err != nil {
			return err
		}
		rec.at = now
		ev := rec.base("request_create")
		ev.Details = map[string]any{
			"access_request_id": r.ID, "requested_duration_s": int(duration / time.Second),
			"justification": r.Justification, "decision_deadline": timestamp(r.DecisionDeadline),
		}
		if err := appendEvent(ctx, tx, ev.ID, ev); err != nil {
			return err
		}
		out = r
		return nil
	})
	var refused errRefused
	if errors.As(err, &refused) {
		return refusal(refused.r), nil
	}
	if err != nil {
		s.log.ErrorContext(ctx, "create access request", "err", err, "application_id", req.GetApplicationId())
		return nil, unavailable("access request store")
	}
	s.metrics.accessRequest(requestExpired, staleExpired)
	s.metrics.accessRequest(requestCreated, 1)
	s.log.InfoContext(ctx, "access request created", "access_request_id", out.ID, "application_id", out.ApplicationID,
		"session_id", out.SessionID)
	return &edgev1.CreateAccessRequestResponse{Result: &edgev1.CreateAccessRequestResponse_AccessRequest{
		AccessRequest: a.s.userRequest(ctx, out, now, nil),
	}}, nil
}

// ListAccessRequests implements AccessRequestService: the user's pending
// requests, requests with an active grant and the other requests of the
// last 30 days, newest first, at most 100.
func (a *AccessRequestService) ListAccessRequests(ctx context.Context, req *edgev1.ListAccessRequestsRequest) (*edgev1.ListAccessRequestsResponse, error) {
	s := a.s
	sr, err := s.pdp.resolveSession(ctx, req.GetSessionToken(), req.GetContext())
	if err != nil {
		return nil, err
	}
	now := s.now()
	since := now.Add(-portalHistory)
	recs, err := listRequests(ctx, s.temp.querier(), requestFilter{
		userID: sr.GetSession().GetUser().GetUserId(), limit: portalListMax, now: now, portalSince: &since,
	})
	if err != nil {
		return nil, unavailable("access request store")
	}
	out := &edgev1.ListAccessRequestsResponse{AccessRequests: []*edgev1.UserAccessRequest{}}
	names := map[string]string{}
	for _, r := range recs {
		out.AccessRequests = append(out.AccessRequests, s.userRequest(ctx, r, now, names))
	}
	return out, nil
}

// CancelAccessRequest implements AccessRequestService.
func (a *AccessRequestService) CancelAccessRequest(ctx context.Context, req *edgev1.CancelAccessRequestRequest) (*edgev1.CancelAccessRequestResponse, error) {
	s := a.s
	sr, err := s.pdp.resolveSession(ctx, req.GetSessionToken(), req.GetContext())
	if err != nil {
		return nil, err
	}
	if !resourceIDPattern.MatchString(req.GetAccessRequestId()) {
		return nil, status.Error(codes.InvalidArgument, "access_request_id must be a resource ID")
	}
	sess := sr.GetSession()
	ip := clientAddr(req.GetContext())
	rec := decisionRecord{session: sess, reqCtx: req.GetContext(), country: s.enrich.requestClient(req.GetContext()).Country}
	if ip.IsValid() {
		rec.clientIP = ip.String()
	}
	// The event target reads the application, so it is taken before the
	// row lock.
	var target adminaudit.Target
	if pre, err := getRequest(ctx, s.temp.querier(), req.GetAccessRequestId(), false); err == nil {
		target = s.appTarget(ctx, pre.ApplicationID, pre.ApplicationName)
	}
	var out AccessRequestRecord
	var now time.Time
	err = s.temp.tx(ctx, func(tx pgx.Tx) error {
		r, err := getRequest(ctx, tx, req.GetAccessRequestId(), true)
		if errors.Is(err, contracts.ErrNotFound) || (err == nil && r.UserID != sess.GetUser().GetUserId()) {
			return status.Error(codes.NotFound, "no such access request")
		}
		if err != nil {
			return err
		}
		now = s.now()
		if r.Effective(now) != RequestPending {
			return status.Error(codes.FailedPrecondition, "the access request is no longer pending")
		}
		r.Status, r.DecidedAt = RequestCancelled, &now
		if err := decideRequest(ctx, tx, r); err != nil {
			return err
		}
		rec.at, rec.applicationID, rec.appHostname = now, r.ApplicationID, target.Name
		ev := rec.base("request_cancel")
		ev.Details = map[string]any{"access_request_id": r.ID}
		if err := appendEvent(ctx, tx, ev.ID, ev); err != nil {
			return err
		}
		r.Version++
		out = r
		return nil
	})
	if _, ok := status.FromError(err); ok && err != nil {
		return nil, err
	}
	if err != nil {
		s.log.ErrorContext(ctx, "cancel access request", "err", err)
		return nil, unavailable("access request store")
	}
	s.metrics.accessRequest(requestCancelled, 1)
	return &edgev1.CancelAccessRequestResponse{AccessRequest: s.userRequest(ctx, out, now, nil)}, nil
}

// applicationName returns the current display name of an application, or
// the snapshot when it no longer exists (IF-1 and IF-2: "at the time of the
// call"). names caches lookups within one call.
func (s *Service) applicationName(ctx context.Context, appID, snapshot string, names map[string]string) string {
	if n, ok := names[appID]; ok {
		return n
	}
	name := snapshot
	if app, err := s.applications.GetApplication(ctx, appID); err == nil {
		name = app.Name
	}
	if names != nil {
		names[appID] = name
	}
	return name
}

var requestStatusProto = map[string]edgev1.AccessRequestStatus{
	RequestPending:   edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_PENDING,
	RequestApproved:  edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_APPROVED,
	RequestRejected:  edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_REJECTED,
	RequestCancelled: edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_CANCELLED,
	RequestExpired:   edgev1.AccessRequestStatus_ACCESS_REQUEST_STATUS_EXPIRED,
}

var grantStatusProto = map[string]edgev1.TemporaryGrantStatus{
	GrantActive:  edgev1.TemporaryGrantStatus_TEMPORARY_GRANT_STATUS_ACTIVE,
	GrantExpired: edgev1.TemporaryGrantStatus_TEMPORARY_GRANT_STATUS_EXPIRED,
	GrantRevoked: edgev1.TemporaryGrantStatus_TEMPORARY_GRANT_STATUS_REVOKED,
}

// userRequest converts a request to the portal view, without approver
// identity.
func (s *Service) userRequest(ctx context.Context, r AccessRequestRecord, now time.Time, names map[string]string) *edgev1.UserAccessRequest {
	st := r.Effective(now)
	u := &edgev1.UserAccessRequest{
		AccessRequestId: r.ID, ApplicationId: r.ApplicationID,
		ApplicationName: s.applicationName(ctx, r.ApplicationID, r.ApplicationName, names),
		Status:          requestStatusProto[st], RequestedDuration: durationpb.New(r.RequestedDuration),
		Justification: r.Justification, CreatedAt: timestamppb.New(r.CreatedAt), DecisionDeadline: timestamppb.New(r.DecisionDeadline),
	}
	switch {
	case r.DecidedAt != nil:
		u.DecidedAt = timestamppb.New(*r.DecidedAt)
	case st == RequestExpired:
		u.DecidedAt = timestamppb.New(r.DecisionDeadline)
	}
	if r.DecisionComment != nil {
		u.DecisionComment = *r.DecisionComment
	}
	if g := r.TemporaryGrant; g != nil && st == RequestApproved {
		tg := &edgev1.TemporaryGrant{
			TemporaryGrantId: g.ID, NotBefore: timestamppb.New(g.NotBefore), NotAfter: timestamppb.New(g.NotAfter),
			Status: grantStatusProto[g.Status(now)],
		}
		if g.RevokedAt != nil {
			tg.RevokedAt = timestamppb.New(*g.RevokedAt)
		}
		u.TemporaryGrant = tg
	}
	return u
}

// grantStatus is used by the admin view.
func grantStatus(g TemporaryGrantRecord, now time.Time) adminapi.TemporaryGrantStatus {
	return adminapi.TemporaryGrantStatus(g.Status(now))
}
