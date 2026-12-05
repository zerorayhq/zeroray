package policy

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminaudit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/policy"
)

// Time-limited access with an approval workflow (priority L, FR-POL-08 to
// FR-POL-10, FR-ADM-05, FR-AUD-05, ADR-0069): the state changes shared by
// the Edge API AccessRequestService, the Admin API areas "Access requests"
// and "Temporary grants" and the expiry jobs. Every change locks the rows
// it changes, checks deadlines with the clock read after the lock, and
// writes its IF-8 event in the same transaction (WS1 audit outbox).

// Limits of requests (ADR-0069 decision 4, IF-1 and IF-6 schemas).
const (
	MinRequestDuration      = 15 * time.Minute
	MaxRequestDuration      = policy.MaxHoursLimit * time.Hour
	maxJustificationLength  = 1000
	maxDecisionCommentChars = 500
	// DefaultPendingTimeout is the default of
	// Settings.policy.access_request_pending_timeout_seconds.
	DefaultPendingTimeout = 24 * time.Hour
	minPendingTimeout     = time.Hour
	maxPendingTimeout     = 7 * 24 * time.Hour
	// portalHistory is how far back the portal lists final requests.
	portalHistory = 30 * 24 * time.Hour
	portalListMax = 100
)

// Intervals of the expiry jobs that WS1 runs leader-safe (ADR-0069
// decisions 4 and 7).
const (
	TemporaryGrantExpiryInterval = 5 * time.Second
	AccessRequestExpiryInterval  = 60 * time.Second
)

// jobActor is the IF-8 actor of the expiry jobs.
const jobActor = "temporary-access-job"

// errTemporaryUnsupported is returned when the store cannot hold
// time-limited access.
var errTemporaryUnsupported = errors.New("policy: time-limited access needs the PostgreSQL store")

// opError is a refusal of an access request or temporary grant operation
// that the caller maps to its API (status and IF-1 problem code).
type opError struct {
	status int
	code   string
	detail string
}

func (e *opError) Error() string { return e.code + ": " + e.detail }

func refuse(status int, code, detail string) *opError {
	return &opError{status: status, code: code, detail: detail}
}

// pendingTimeout returns the setting access_request_pending_timeout_seconds
// (default 24 hours, 1 hour to 7 days).
func (s *Service) pendingTimeout(ctx context.Context) time.Duration {
	if s.settings == nil {
		return DefaultPendingTimeout
	}
	st, err := s.settings.GetSettings(ctx)
	if err != nil || st.Policy.AccessRequestPendingTimeoutSeconds == nil {
		if err != nil {
			s.log.WarnContext(ctx, "read access request pending timeout; using the default", "err", err)
		}
		return DefaultPendingTimeout
	}
	d := time.Duration(*st.Policy.AccessRequestPendingTimeoutSeconds) * time.Second
	return min(max(d, minPendingTimeout), maxPendingTimeout)
}

// validJustification applies the IF-1 and IF-6 justification pattern: 1 to
// 1000 characters, at least one that is not a space, no-break space or
// control character, and no control character other than line feed.
func validJustification(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n, visible := 0, false
	for _, r := range s {
		n++
		switch {
		case r == '\n':
		case r <= 0x1F || (r >= 0x7F && r <= 0x9F):
			return false
		case r == ' ' || r == 0xA0:
		default:
			visible = true
		}
	}
	return n >= 1 && n <= maxJustificationLength && visible
}

// validDuration checks a requested or approved duration: whole minutes,
// at least 15 minutes and at most limit.
func validDuration(d, limit time.Duration) bool {
	return d >= MinRequestDuration && d <= limit && d%time.Minute == 0
}

// requesterSession is the session the eligibility re-check of an approval
// evaluates: the requester's identity and groups as snapshotted at
// creation (ADR-0069 decision 3: steps 1 and 2 depend on identity only).
func requesterSession(r AccessRequestRecord) *edgev1.Session {
	sess := &edgev1.Session{SessionId: r.SessionID, User: &edgev1.User{
		UserId: r.UserID, IdpId: r.UserIDPID, Subject: r.UserSubject, Email: r.UserEmail, DisplayName: r.UserDisplayName,
	}}
	for _, g := range r.UserGroups {
		sess.Groups = append(sess.Groups, &edgev1.Group{ExternalId: g})
	}
	return sess
}

// offered reports section 4.3 steps 1 and 2 for the application and the
// session's user: the application exists and is enabled, and its policy
// offers time-limited access to the user. It also returns the application
// and the full decision in the session's context.
func (s *Service) offered(ctx context.Context, appID string, sess *edgev1.Session, rc *edgev1.RequestContext, now time.Time) (bool, adminapi.Application, decision, error) {
	app, err := s.applications.GetApplication(ctx, appID)
	if errors.Is(err, contracts.ErrNotFound) {
		return false, app, decision{}, nil
	}
	if err != nil {
		return false, app, decision{}, err
	}
	d, err := s.pdp.decide(ctx, app, sess, rc, now, decideOpts{noCalls: true})
	if err != nil {
		return false, app, d, err
	}
	return app.Enabled && d.result.MaxDurationHours > 0, app, d, nil
}

// person returns the users record of a user; ok is false for an unknown
// user (for example the break-glass principal).
func (s *Service) person(ctx context.Context, userID string) (Person, bool, error) {
	m, err := s.personsOf(ctx, []string{userID})
	if err != nil {
		return Person{}, false, err
	}
	p, ok := m[userID]
	return p, ok, nil
}

// requester is the person of a request's user: the current users record,
// or the snapshot of the request when the record no longer exists.
func requester(r AccessRequestRecord, persons map[string]Person) Person {
	if p, ok := persons[r.UserID]; ok {
		return p
	}
	return Person{UserID: r.UserID, IdpID: r.UserIDPID, Email: contracts.NormalizeIdentifier(r.UserEmail)}
}

// personsOf reads the users records of several users; without a reader
// (Config.Persons nil) nobody has a person identifier and the feature fails
// closed (ADR-0069 decision 5).
func (s *Service) personsOf(ctx context.Context, userIDs []string) (map[string]Person, error) {
	if s.persons == nil {
		return map[string]Person{}, nil
	}
	return s.persons.PersonIdentities(ctx, userIDs)
}

// appTarget is the IF-8 target of an event about an application: its
// hostname as for access decisions, or the snapshot name when the
// application no longer exists.
// It reads the application, so callers take it before they lock rows.
func (s *Service) appTarget(ctx context.Context, appID, snapshot string) adminaudit.Target {
	t := adminaudit.Target{Type: "application", ID: appID, Name: truncate(snapshot, 256)}
	if app, err := s.applications.GetApplication(ctx, appID); err == nil && app.Hostname != nil {
		t.Name = *app.Hostname
	}
	return t
}

// adminEvent builds an access event whose actor is the Admin API principal
// (ADR-0069 decision 9: approver decisions carry before and after).
func adminEvent(ctx context.Context, action string, target adminaudit.Target, before, after any, details map[string]any) (adminaudit.Event, error) {
	ev, err := adminaudit.New(ctx, action, target, before, after, details)
	if err != nil {
		return ev, err
	}
	ev.Class = "access"
	return ev, nil
}

// systemEvent builds an access event of the expiry jobs.
func systemEvent(at time.Time, action string, target adminaudit.Target, details map[string]any) adminaudit.Event {
	return adminaudit.Event{
		ID: store.NewID(), Time: at.UTC().Format("2006-01-02T15:04:05.000Z"), Class: "access", Action: action, Outcome: "success",
		Actor: adminaudit.Actor{Type: "system", ID: jobActor}, Target: &target, Component: "controlplane", Details: details,
	}
}

func timestamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// revokedAccessEvents writes one IF-8 access.revoke per session for the
// dependent IF-5 grants a temporary grant's end revoked (reason
// temporary_access_ended). The actor is whoever ended the grant: the
// revoking admin, or the expiry job.
func revokedAccessEvents(ctx context.Context, tx pgx.Tx, at time.Time, actor adminaudit.Actor, source *adminaudit.Source, target adminaudit.Target, temporaryGrantID string, revoked []dependentGrant) error {
	bySession := map[string][]string{}
	var order []string
	for _, d := range revoked {
		if _, ok := bySession[d.sessionID]; !ok {
			order = append(order, d.sessionID)
		}
		bySession[d.sessionID] = append(bySession[d.sessionID], d.jti)
	}
	for _, sid := range order {
		ev := auditEvent{
			ID: newID(), Time: timestamp(at), Class: "access", Action: "revoke", Outcome: "success",
			Source:    auditSourceOf(source),
			Actor:     auditActor{Type: actor.Type, ID: actor.ID, Name: actor.Name, IDP: actor.IdP},
			Target:    &auditTarget{Type: target.Type, ID: target.ID, Name: target.Name},
			SessionID: sid, Component: "controlplane",
			Details: map[string]any{"reason": "temporary_access_ended", "grant_jtis": bySession[sid], "temporary_grant_id": temporaryGrantID},
		}
		if err := appendEvent(ctx, tx, ev.ID, ev); err != nil {
			return err
		}
	}
	return nil
}

func auditSourceOf(s *adminaudit.Source) *auditSource {
	if s == nil {
		return nil
	}
	return &auditSource{IP: s.IP, UserAgent: s.UserAgent}
}

// jobActorOf is the IF-8 actor of the expiry jobs.
var jobActorOf = adminaudit.Actor{Type: "system", ID: jobActor}

// decider is the Admin API principal deciding a request, checked against
// ADR-0069 decision 5.
type decider struct {
	principal contracts.Principal
	person    Person
	hasPerson bool
	// approverRefusal is the problem code of the approver identity
	// provider rule (ADR-0069 decision 5, amendment #147), "" when it
	// allows the caller or was not evaluated (Service.requestDecider sets
	// it).
	approverRefusal string
}

func (s *Service) decider(ctx context.Context) (decider, error) {
	p, _ := contracts.PrincipalFromContext(ctx)
	d := decider{principal: p}
	if p.Type == adminapi.PrincipalTypeAdminUser {
		per, ok, err := s.person(ctx, p.ID)
		if err != nil {
			return d, err
		}
		d.person, d.hasPerson = per, ok
	}
	return d, nil
}

// canWrite reports whether the principal holds a role that decides requests
// and revokes grants (ADR-0069 decision 5).
func (d decider) canWrite() bool {
	return d.principal.HasRole(adminapi.PrincipalRolesPolicyAdministrator) || d.principal.HasRole(adminapi.PrincipalRolesAccessApprover)
}

// check returns the refusal of a decision on a request of who, in the order
// of the contract: only a person approves (API tokens may reject), only
// admin users decide, an admin user decides only through the approver
// identity provider, nobody decides their own request, and an admin user
// needs a person identifier.
func (d decider) check(approve bool, who Person) *opError {
	switch {
	case !d.canWrite():
		return refuse(403, "forbidden", "Your roles do not allow deciding access requests.")
	case d.principal.Type == adminapi.PrincipalTypeApiToken:
		if approve {
			return refuse(403, "approval_requires_user", "Only a person can approve an access request; API tokens may reject it.")
		}
		return nil
	case d.principal.Type != adminapi.PrincipalTypeAdminUser:
		return refuse(403, "forbidden", "This principal cannot decide access requests.")
	case d.approverRefusal != "":
		// Before the self-decision checks: it depends on the caller alone.
		return refuse(403, d.approverRefusal, approverIdPDetail[d.approverRefusal])
	case d.principal.ID == who.UserID:
		return refuse(403, "self_decision_forbidden", "You cannot decide your own access request.")
	case !d.hasPerson || !d.person.HasPersonKey():
		return refuse(403, "person_key_missing",
			"Your identity provider supplied no person identifier at login, so the self-decision rule cannot be checked.")
	case samePerson(d.person, who):
		return refuse(403, "self_decision_forbidden", "You cannot decide your own access request.")
	}
	return nil
}

// blockedReason returns IF-1 AccessRequestList.decisions_blocked_reason:
// the refusal of every decision that depends on the caller alone, the
// first in the order of check, for an admin user with a deciding role; nil
// for everyone else, API tokens included.
func (d decider) blockedReason() *adminapi.AccessRequestListDecisionsBlockedReason {
	if d.principal.Type != adminapi.PrincipalTypeAdminUser || !d.canWrite() {
		return nil
	}
	var r adminapi.AccessRequestListDecisionsBlockedReason
	switch {
	case d.approverRefusal != "":
		r = adminapi.AccessRequestListDecisionsBlockedReason(d.approverRefusal)
	case !d.hasPerson || !d.person.HasPersonKey():
		r = adminapi.AccessRequestListDecisionsBlockedReasonPersonKeyMissing
	default:
		return nil
	}
	return &r
}

// requestActions returns IF-1 AccessRequest.allowed_actions for the caller.
func (d decider) requestActions(r AccessRequestRecord, who Person, now time.Time) []adminapi.AccessRequestAllowedActions {
	out := []adminapi.AccessRequestAllowedActions{}
	if r.Effective(now) != RequestPending {
		return out
	}
	if d.check(true, who) == nil {
		out = append(out, adminapi.Approve)
	}
	if d.check(false, who) == nil {
		out = append(out, adminapi.Reject)
	}
	return out
}

// grantActions returns IF-1 TemporaryGrant.allowed_actions for the caller.
func (d decider) grantActions(g TemporaryGrantRecord, now time.Time) []adminapi.TemporaryGrantAllowedActions {
	if g.Status(now) == GrantActive && d.canWrite() {
		return []adminapi.TemporaryGrantAllowedActions{adminapi.Revoke}
	}
	return []adminapi.TemporaryGrantAllowedActions{}
}

// actorFields returns the decided_by or revoked_by columns of a principal.
func actorFields(p contracts.Principal) (typ, id, name string) {
	typ = actorAdminUser
	if p.Type == adminapi.PrincipalTypeApiToken {
		typ = actorAPIToken
	}
	name = p.Name
	if name == "" {
		name = p.ID
	}
	return typ, p.ID, truncate(name, 256)
}

// approve approves a pending request (ADR-0069 decisions 3 to 6).
func (s *Service) approve(ctx context.Context, id string, ifMatch *string, duration *int, comment *string) (AccessRequestRecord, error) {
	if s.temp == nil {
		return AccessRequestRecord{}, errTemporaryUnsupported
	}
	cur, err := getRequest(ctx, s.temp.querier(), id, false)
	if err != nil {
		return cur, err
	}
	dc, err := s.requestDecider(ctx)
	if err != nil {
		return cur, err
	}
	persons, err := s.personsOf(ctx, []string{cur.UserID})
	if err != nil {
		return cur, err
	}
	if e := dc.check(true, requester(cur, persons)); e != nil {
		return cur, e
	}
	if comment != nil && utf8.RuneCountInString(*comment) > maxDecisionCommentChars {
		return cur, refuse(422, "validation_failed", "The comment may have at most 500 characters.")
	}
	approved := cur.RequestedDuration
	if duration != nil {
		approved = time.Duration(*duration) * time.Second
		if !validDuration(approved, cur.RequestedDuration) {
			return cur, refuse(422, "duration_out_of_range",
				"The approved duration must be whole minutes, at least 15 minutes and at most the requested duration.")
		}
	}
	// Section 4.3 is re-checked for the requester before any lock is held,
	// so the application and policy reads never wait on this transaction's
	// locks: the application still exists and is enabled, its policy still
	// offers time-limited access, and the approved duration is within the
	// current maximum (ADR-0069 decision 3). The requester's groups are
	// those saved with the request; the grant evaluates user and group
	// rules live whenever it is used.
	offered, _, d, err := s.offered(ctx, cur.ApplicationID, requesterSession(cur), nil, s.now())
	if err != nil {
		return cur, err
	}
	maxDuration := time.Duration(d.result.MaxDurationHours) * time.Hour
	target := s.appTarget(ctx, cur.ApplicationID, cur.ApplicationName)
	var out AccessRequestRecord
	err = s.temp.tx(ctx, func(tx pgx.Tx) error {
		// Lock order everywhere: user and application lock, then rows.
		if err := lockUserApplication(ctx, tx, cur.UserID, cur.ApplicationID); err != nil {
			return err
		}
		r, err := getRequest(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if ifMatch != nil && !requestETagMatches(*ifMatch, r.Version) {
			return refuse(412, "etag_mismatch", "The access request changed since it was read; fetch it again and retry.")
		}
		now := s.now()
		if r.Effective(now) != RequestPending {
			return refuse(409, "request_not_pending", "The access request is no longer pending.")
		}
		if active, err := activeGrantExists(ctx, tx, r.UserID, r.ApplicationID, now); err != nil {
			return err
		} else if active {
			return refuse(409, "access_active", "The user already holds an active temporary grant for this application.")
		}
		if !offered {
			return refuse(409, "request_not_requestable",
				"The application was deleted or disabled, or its policy no longer offers time-limited access to the requester.")
		}
		if approved > maxDuration {
			return refuse(422, "duration_out_of_range", fmt.Sprintf(
				"The approved duration exceeds the maximum of %d hours that the policy now allows; approve a shorter duration.",
				d.result.MaxDurationHours))
		}
		before := map[string]any{"status": RequestPending}
		typ, aid, aname := actorFields(dc.principal)
		g := TemporaryGrantRecord{
			ID: newID(), AccessRequestID: r.ID, UserID: r.UserID, ApplicationID: r.ApplicationID,
			NotBefore: now, NotAfter: now.Add(approved), ApprovedByType: typ, ApprovedByID: aid, ApprovedByName: aname,
			Version: 1,
		}
		if err := insertTemporaryGrant(ctx, tx, g); err != nil {
			return err
		}
		r.Status, r.ApprovedDuration, r.DecidedAt = RequestApproved, approved, &now
		r.DecidedByType, r.DecidedByID, r.DecidedByName, r.DecisionComment = typ, aid, aname, nonEmpty(comment)
		if err := decideRequest(ctx, tx, r); err != nil {
			return err
		}
		details := map[string]any{
			"access_request_id": r.ID, "user_id": r.UserID, "temporary_grant_id": g.ID,
			"not_before": timestamp(g.NotBefore), "not_after": timestamp(g.NotAfter),
		}
		if r.DecisionComment != nil {
			details["comment"] = *r.DecisionComment
		}
		ev, err := adminEvent(ctx, "request_approve", target, before,
			map[string]any{"status": RequestApproved, "approved_duration_s": int(approved / time.Second), "temporary_grant_id": g.ID}, details)
		if err != nil {
			return err
		}
		if err := appendEvent(ctx, tx, ev.ID, ev); err != nil {
			return err
		}
		r.Version++
		g.UserIDPID, g.UserSubject, g.UserDisplayName, g.UserEmail, g.ApplicationName =
			r.UserIDPID, r.UserSubject, r.UserDisplayName, r.UserEmail, r.ApplicationName
		r.TemporaryGrant = &g
		out = r
		return nil
	})
	if err == nil {
		s.metrics.accessRequest(requestApproved, 1)
		s.metrics.temporaryGrant(grantIssued)
	}
	return out, err
}

// reject rejects a pending request (ADR-0069 decisions 4 and 5).
func (s *Service) reject(ctx context.Context, id string, ifMatch *string, comment *string) (AccessRequestRecord, error) {
	if s.temp == nil {
		return AccessRequestRecord{}, errTemporaryUnsupported
	}
	cur, err := getRequest(ctx, s.temp.querier(), id, false)
	if err != nil {
		return cur, err
	}
	dc, err := s.requestDecider(ctx)
	if err != nil {
		return cur, err
	}
	persons, err := s.personsOf(ctx, []string{cur.UserID})
	if err != nil {
		return cur, err
	}
	if e := dc.check(false, requester(cur, persons)); e != nil {
		return cur, e
	}
	if comment != nil && utf8.RuneCountInString(*comment) > maxDecisionCommentChars {
		return cur, refuse(422, "validation_failed", "The comment may have at most 500 characters.")
	}
	target := s.appTarget(ctx, cur.ApplicationID, cur.ApplicationName)
	var out AccessRequestRecord
	err = s.temp.tx(ctx, func(tx pgx.Tx) error {
		r, err := getRequest(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if ifMatch != nil && !requestETagMatches(*ifMatch, r.Version) {
			return refuse(412, "etag_mismatch", "The access request changed since it was read; fetch it again and retry.")
		}
		now := s.now()
		if r.Effective(now) != RequestPending {
			return refuse(409, "request_not_pending", "The access request is no longer pending.")
		}
		typ, aid, aname := actorFields(dc.principal)
		r.Status, r.DecidedAt = RequestRejected, &now
		r.DecidedByType, r.DecidedByID, r.DecidedByName, r.DecisionComment = typ, aid, aname, nonEmpty(comment)
		if err := decideRequest(ctx, tx, r); err != nil {
			return err
		}
		details := map[string]any{"access_request_id": r.ID, "user_id": r.UserID}
		if r.DecisionComment != nil {
			details["comment"] = *r.DecisionComment
		}
		ev, err := adminEvent(ctx, "request_reject", target,
			map[string]any{"status": RequestPending}, map[string]any{"status": RequestRejected}, details)
		if err != nil {
			return err
		}
		if err := appendEvent(ctx, tx, ev.ID, ev); err != nil {
			return err
		}
		r.Version++
		out = r
		return nil
	})
	if err == nil {
		s.metrics.accessRequest(requestRejected, 1)
	}
	return out, err
}

// revoke ends an active temporary grant and revokes the IF-5 grants that
// depend on it (ADR-0069 decision 7, FR-POL-10).
func (s *Service) revoke(ctx context.Context, id string, ifMatch *string, reason string) (TemporaryGrantRecord, error) {
	if s.temp == nil {
		return TemporaryGrantRecord{}, errTemporaryUnsupported
	}
	dc, err := s.decider(ctx)
	if err != nil {
		return TemporaryGrantRecord{}, err
	}
	if !dc.canWrite() {
		return TemporaryGrantRecord{}, refuse(403, "forbidden", "Your roles do not allow revoking temporary grants.")
	}
	if n := utf8.RuneCountInString(reason); n < 1 || n > maxDecisionCommentChars {
		return TemporaryGrantRecord{}, refuse(422, "validation_failed", "The reason must have 1 to 500 characters.")
	}
	pre, err := getTemporaryGrant(ctx, s.temp.querier(), id, false)
	if err != nil {
		return pre, err
	}
	target := s.appTarget(ctx, pre.ApplicationID, pre.ApplicationName)
	var out TemporaryGrantRecord
	err = s.temp.tx(ctx, func(tx pgx.Tx) error {
		g, err := getTemporaryGrant(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if ifMatch != nil && !grantETagMatches(*ifMatch, g.Version) {
			return refuse(412, "etag_mismatch", "The temporary grant changed since it was read; fetch it again and retry.")
		}
		now := s.now()
		if g.Status(now) != GrantActive || g.EndedAt != nil {
			return refuse(409, "grant_not_active", "The temporary grant is not active.")
		}
		before := map[string]any{"status": GrantActive, "not_after": timestamp(g.NotAfter)}
		g.RevokedByType, g.RevokedByID, g.RevokedByName = actorFields(dc.principal)
		g.RevokeReason = &reason
		if err := endTemporaryGrant(ctx, tx, g, now, "revoked"); err != nil {
			return err
		}
		revoked, err := revokeDependents(ctx, tx, g.ID, now)
		if err != nil {
			return err
		}
		ev, err := adminEvent(ctx, "grant_revoke", target, before,
			map[string]any{"status": GrantRevoked, "revoked_at": timestamp(now)},
			map[string]any{"access_request_id": g.AccessRequestID, "user_id": g.UserID, "temporary_grant_id": g.ID, "reason": reason})
		if err != nil {
			return err
		}
		if err := appendEvent(ctx, tx, ev.ID, ev); err != nil {
			return err
		}
		if err := revokedAccessEvents(ctx, tx, now, ev.Actor, ev.Source, target, g.ID, revoked); err != nil {
			return err
		}
		g.RevokedAt, g.EndedAt, g.EndedReason = &now, &now, "revoked"
		g.Version++
		out = g
		return nil
	})
	if err == nil {
		s.metrics.temporaryGrant(grantRevoked)
		s.revocations.wake()
	}
	return out, err
}

// ExpireTemporaryGrants ends every grant whose not_after has passed, writes
// IF-8 access.grant_expire and revokes the dependent IF-5 grants
// (ADR-0069 decision 7). WS1 runs it every TemporaryGrantExpiryInterval
// as a singleton job; the FOR UPDATE lock per grant also makes concurrent
// runs safe.
func (s *Service) ExpireTemporaryGrants(ctx context.Context) error {
	if s.temp == nil {
		return nil
	}
	pool := s.temp.querier()
	for {
		rows, err := pool.Query(ctx, `SELECT id::text FROM temporary_grants
			WHERE ended_at IS NULL AND revoked_at IS NULL AND not_after <= $1 ORDER BY not_after LIMIT 100`, s.now())
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		ended := 0
		for _, id := range ids {
			done, err := s.expireGrant(ctx, id)
			if err != nil {
				return err
			}
			if done {
				ended++
			}
		}
		if ended > 0 {
			s.revocations.wake()
		}
		if len(ids) < 100 {
			return nil
		}
	}
}

func (s *Service) expireGrant(ctx context.Context, id string) (bool, error) {
	pre, err := getTemporaryGrant(ctx, s.temp.querier(), id, false)
	if err != nil {
		return false, err
	}
	target := s.appTarget(ctx, pre.ApplicationID, pre.ApplicationName)
	done := false
	err = s.temp.tx(ctx, func(tx pgx.Tx) error {
		g, err := getTemporaryGrant(ctx, tx, id, true)
		if err != nil {
			return err
		}
		now := s.now()
		if g.EndedAt != nil || g.RevokedAt != nil || now.Before(g.NotAfter) {
			return nil // revoked or handled meanwhile
		}
		if err := endTemporaryGrant(ctx, tx, g, now, "expired"); err != nil {
			return err
		}
		revoked, err := revokeDependents(ctx, tx, g.ID, now)
		if err != nil {
			return err
		}
		ev := systemEvent(now, "grant_expire", target, map[string]any{
			"access_request_id": g.AccessRequestID, "user_id": g.UserID, "temporary_grant_id": g.ID, "not_after": timestamp(g.NotAfter),
		})
		if err := appendEvent(ctx, tx, ev.ID, ev); err != nil {
			return err
		}
		if err := revokedAccessEvents(ctx, tx, now, jobActorOf, nil, target, g.ID, revoked); err != nil {
			return err
		}
		done = true
		return nil
	})
	if err == nil && done {
		s.metrics.temporaryGrant(grantExpired)
	}
	return done, err
}

// ExpireAccessRequests records every pending request whose decision
// deadline has passed as expired and writes IF-8 access.request_expire. The
// deadline is authoritative, not the job: reads already report such
// requests as expired (ADR-0069 decision 4). WS1 runs it every
// AccessRequestExpiryInterval as a singleton job.
func (s *Service) ExpireAccessRequests(ctx context.Context) error {
	if s.temp == nil {
		return nil
	}
	for {
		// The targets are read before the transaction locks any row.
		targets, err := s.pendingTargets(ctx, s.now())
		if err != nil {
			return err
		}
		n, expired := 0, 0
		err = s.temp.tx(ctx, func(tx pgx.Tx) error {
			now := s.now()
			rows, err := tx.Query(ctx, `SELECT id::text FROM access_requests WHERE status = 'pending' AND decision_deadline <= $1
				ORDER BY decision_deadline LIMIT 100 FOR UPDATE SKIP LOCKED`, now)
			if err != nil {
				return err
			}
			var ids []string
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return err
				}
				ids = append(ids, id)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			expired = 0
			for _, id := range ids {
				done, err := expireRequest(ctx, tx, id, now, targets)
				if err != nil {
					return err
				}
				if done {
					expired++
				}
			}
			n = len(ids)
			return nil
		})
		if err == nil {
			s.metrics.accessRequest(requestExpired, expired)
		}
		if err != nil || n < 100 {
			return err
		}
	}
}

// pendingTargets returns the IF-8 targets of the applications of pending
// requests past their deadline, keyed by application ID.
func (s *Service) pendingTargets(ctx context.Context, now time.Time) (map[string]adminaudit.Target, error) {
	rows, err := s.temp.querier().Query(ctx, `SELECT DISTINCT ON (application_id) application_id::text, application_name
		FROM access_requests WHERE status = 'pending' AND decision_deadline <= $1 ORDER BY application_id LIMIT 1000`, now)
	if err != nil {
		return nil, err
	}
	type app struct{ id, name string }
	var apps []app
	for rows.Next() {
		var a app
		if err := rows.Scan(&a.id, &a.name); err != nil {
			rows.Close()
			return nil, err
		}
		apps = append(apps, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make(map[string]adminaudit.Target, len(apps))
	for _, a := range apps {
		out[a.id] = s.appTarget(ctx, a.id, a.name)
	}
	return out, nil
}

// expireRequest records one locked pending request past its deadline as
// expired, with decided_at at the deadline, and reports whether it did.
// targets holds the event target per application; a missing one falls
// back to the snapshot name.
func expireRequest(ctx context.Context, tx pgx.Tx, id string, now time.Time, targets map[string]adminaudit.Target) (bool, error) {
	r, err := getRequest(ctx, tx, id, true)
	if err != nil {
		return false, err
	}
	if r.Effective(now) != RequestExpired || r.Status != RequestPending {
		return false, nil
	}
	deadline := r.DecisionDeadline
	r.Status, r.DecidedAt = RequestExpired, &deadline
	if err := decideRequest(ctx, tx, r); err != nil {
		return false, err
	}
	target, ok := targets[r.ApplicationID]
	if !ok {
		target = adminaudit.Target{Type: "application", ID: r.ApplicationID, Name: truncate(r.ApplicationName, 256)}
	}
	ev := systemEvent(now, "request_expire", target, map[string]any{"access_request_id": r.ID, "user_id": r.UserID})
	return true, appendEvent(ctx, tx, ev.ID, ev)
}

func nonEmpty(s *string) *string {
	if s == nil || *s == "" {
		return nil
	}
	return s
}

// requestETag and grantETag are the entity tags of the two resources.
func requestETag(version int64) string { return `"ar` + strconv.FormatInt(version, 10) + `"` }
func grantETag(version int64) string   { return `"tg` + strconv.FormatInt(version, 10) + `"` }

func requestETagMatches(header string, version int64) bool {
	return etagMatches(header, requestETag(version))
}

func grantETagMatches(header string, version int64) bool {
	return etagMatches(header, grantETag(version))
}

func etagMatches(header, current string) bool {
	for _, t := range strings.Split(header, ",") {
		t = strings.TrimSpace(t)
		if t == "*" || t == current || t == "W/"+current {
			return true
		}
	}
	return false
}
