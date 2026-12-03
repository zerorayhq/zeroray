package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"time"

	"github.com/jackc/pgx/v5"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/policy"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// Persistence of time-limited access (priority L, ADR-0069, tables
// access_requests, temporary_grants, temporary_grant_uses and
// access_grants.temporary_grant_id of migration 0032). Only PGStore
// implements it: the feature needs row locks and transactions that span a
// state change, its IF-8 event and the revocation of dependent IF-5 grants
// (ADR-0069 decision 7, FR-AUD-05). With another Store the access request
// areas are not served and temporary_access rules are always false.

// Access request states (IF-1 AccessRequest.status).
const (
	RequestPending   = "pending"
	RequestApproved  = "approved"
	RequestRejected  = "rejected"
	RequestCancelled = "cancelled"
	RequestExpired   = "expired"
)

// Temporary grant states (IF-1 TemporaryGrant.status), derived when read.
const (
	GrantActive  = "active"
	GrantExpired = "expired"
	GrantRevoked = "revoked"
)

// Actor types of decisions (IF-1 DecisionActor.type).
const (
	actorAdminUser = "admin_user"
	actorAPIToken  = "api_token"
)

// AccessRequestRecord is one row of access_requests.
type AccessRequestRecord struct {
	ID              string
	UserID          string
	UserIDPID       string
	UserSubject     string
	UserDisplayName string
	UserEmail       string
	UserGroups      []string // group IDs as the identity provider sends them, at creation
	SessionID       string
	ApplicationID   string
	ApplicationName string // snapshot at creation
	// Status is the stored state; Effective derives expired.
	Status            string
	RequestedDuration time.Duration
	ApprovedDuration  time.Duration // zero unless approved
	Justification     string
	CreatedAt         time.Time
	DecisionDeadline  time.Time
	DecidedAt         *time.Time
	DecidedByType     string
	DecidedByID       string
	DecidedByName     string
	DecisionComment   *string
	Version           int64
	TemporaryGrant    *TemporaryGrantRecord // the grant of an approved request
}

// Effective returns the state a read reports: a pending request whose
// decision deadline has passed is expired (ADR-0069 decision 4).
func (r AccessRequestRecord) Effective(now time.Time) string {
	if r.Status == RequestPending && !now.Before(r.DecisionDeadline) {
		return RequestExpired
	}
	return r.Status
}

// TemporaryGrantRecord is one row of temporary_grants, with the requester
// snapshot of its request for display.
type TemporaryGrantRecord struct {
	ID              string
	AccessRequestID string
	UserID          string
	ApplicationID   string
	NotBefore       time.Time
	NotAfter        time.Time
	ApprovedByType  string
	ApprovedByID    string
	ApprovedByName  string
	RevokedAt       *time.Time
	RevokedByType   string
	RevokedByID     string
	RevokedByName   string
	RevokeReason    *string
	EndedAt         *time.Time
	EndedReason     string
	Version         int64

	UserIDPID       string
	UserSubject     string
	UserDisplayName string
	UserEmail       string
	ApplicationName string
}

// Status derives the grant's state: revoked, expired or active.
func (g TemporaryGrantRecord) Status(now time.Time) string {
	switch {
	case g.RevokedAt != nil:
		return GrantRevoked
	case !now.Before(g.NotAfter):
		return GrantExpired
	}
	return GrantActive
}

// temporaryGrantRef is an unrevoked temporary grant of a user for an
// application as the PDP passes it to the engine, with its request.
type temporaryGrantRef struct {
	grant     policy.TemporaryGrant
	requestID string
}

// grantUse is the IF-8 access.grant_use event the PDP writes at the first
// dependent allow of a session (ADR-0069 decision 9).
type grantUse struct {
	sessionID string
	eventID   string
	event     []byte
}

// TemporaryAccessStore is the persistence of time-limited access,
// implemented by PGStore.
type TemporaryAccessStore interface {
	// temporaryGrants returns the unrevoked grants of a user for an
	// application whose end is after now.
	temporaryGrants(ctx context.Context, userID, appID string, now time.Time) ([]temporaryGrantRef, error)
	// insertDependentGrant records an IF-5 grant that depends on a
	// temporary grant. It locks the temporary grant FOR SHARE, re-reads
	// revoked_at and not_after, and inserts the access_grants row only
	// when the grant is still active at clock(), read after the lock; ok is
	// false otherwise
	// (api/spec/policy-evaluation.md section 4.4). use, when set, is
	// written once per session and grant in the same transaction.
	insertDependentGrant(ctx context.Context, g GrantRecord, temporaryGrantID string, clock func() time.Time, use *grantUse) (ok bool, err error)
	// tx runs fn in a transaction.
	tx(ctx context.Context, fn func(pgx.Tx) error) error
	// querier reads outside a transaction.
	querier() store.Querier
}

var _ TemporaryAccessStore = (*PGStore)(nil)

func (s *PGStore) querier() store.Querier { return s.Pool }

func (s *PGStore) tx(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.Pool, fn)
}

func (s *PGStore) temporaryGrants(ctx context.Context, userID, appID string, now time.Time) ([]temporaryGrantRef, error) {
	if !resourceIDPattern.MatchString(userID) || !resourceIDPattern.MatchString(appID) {
		return nil, nil
	}
	rows, err := s.Pool.Query(ctx, `SELECT id::text, access_request_id::text, not_before, not_after FROM temporary_grants
		WHERE user_id = $1 AND application_id = $2 AND revoked_at IS NULL AND not_after > $3
		ORDER BY not_after DESC, id LIMIT 16`, userID, appID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []temporaryGrantRef
	for rows.Next() {
		var r temporaryGrantRef
		if err := rows.Scan(&r.grant.ID, &r.requestID, &r.grant.NotBefore, &r.grant.NotAfter); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PGStore) insertDependentGrant(ctx context.Context, g GrantRecord, temporaryGrantID string, clock func() time.Time, use *grantUse) (bool, error) {
	ok := false
	err := s.tx(ctx, func(tx pgx.Tx) error {
		var revokedAt *time.Time
		var notBefore, notAfter time.Time
		err := tx.QueryRow(ctx, `SELECT revoked_at, not_before, not_after FROM temporary_grants WHERE id = $1 FOR SHARE`,
			temporaryGrantID).Scan(&revokedAt, &notBefore, &notAfter)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		// The clock is read after the row lock, so a grant that ends while
		// this transaction waits for the lock is seen as ended.
		now := clock()
		if revokedAt != nil || !(policy.TemporaryGrant{NotBefore: notBefore, NotAfter: notAfter}).ActiveAt(now) {
			return nil
		}
		if err := insertGrantRow(ctx, tx, g, &temporaryGrantID); err != nil {
			return err
		}
		if use != nil {
			tag, err := tx.Exec(ctx, `INSERT INTO temporary_grant_uses (temporary_grant_id, session_id, used_at) VALUES ($1, $2, $3)
				ON CONFLICT DO NOTHING`, temporaryGrantID, use.sessionID, now)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				if err := store.AppendAudit(ctx, tx, use.eventID, use.event); err != nil {
					return err
				}
			}
		}
		ok = true
		return nil
	})
	return ok, err
}

// insertGrantRow is the INSERT of PGStore.InsertGrant inside tx.
func insertGrantRow(ctx context.Context, tx pgx.Tx, g GrantRecord, temporaryGrantID *string) error {
	var idp, subject *string
	if g.IDPID != "" {
		idp, subject = &g.IDPID, &g.Subject
	}
	var decidedAt *time.Time
	if !g.DecidedAt.IsZero() {
		decidedAt = &g.DecidedAt
	}
	_, err := tx.Exec(ctx, `INSERT INTO access_grants (jti, session_id, user_id, application_id, ray_group_id, ctx, issued_at, expires_at,
		idp_id, subject, temporary_grant_id) VALUES ($1, $2, $3, $4, $5, $6, COALESCE($10, now()), $7, $8, $9, $11)`,
		g.JTI, g.SessionID, g.UserID, g.ApplicationID, g.RayGroupID, g.Ctx, g.ExpiresAt, idp, subject, decidedAt, temporaryGrantID)
	return err
}

// lockUserApplication serialises request creation and approval for one
// user and application (ADR-0069 data model: at most one active grant and
// one pending request).
func lockUserApplication(ctx context.Context, tx pgx.Tx, userID, appID string) error {
	h := fnv.New64a()
	_, _ = h.Write([]byte("zeroray/ws3/temporary-access/" + userID + "/" + appID))
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(h.Sum64()&0x7fffffffffffffff))
	return err
}

const requestColumns = `r.id::text, r.user_id::text, r.user_idp_id::text, r.user_subject, r.user_display_name, r.user_email, r.user_groups,
	r.session_id::text, r.application_id::text, r.application_name, r.status, r.requested_duration_s, r.approved_duration_s,
	r.justification, r.created_at, r.decision_deadline, r.decided_at, coalesce(r.decided_by_type, ''), coalesce(r.decided_by_id::text, ''),
	coalesce(r.decided_by_name, ''), r.decision_comment, r.version`

const grantColumns = `g.id::text, g.access_request_id::text, g.user_id::text, g.application_id::text, g.not_before, g.not_after,
	g.approved_by_type, g.approved_by_id::text, g.approved_by_name, g.revoked_at, coalesce(g.revoked_by_type, ''),
	coalesce(g.revoked_by_id::text, ''), coalesce(g.revoked_by_name, ''), g.revoke_reason, g.ended_at, coalesce(g.ended_reason, ''), g.version`

func scanRequest(row pgx.Row, withGrant bool) (AccessRequestRecord, error) {
	var r AccessRequestRecord
	var requested int
	var approved *int
	dest := []any{&r.ID, &r.UserID, &r.UserIDPID, &r.UserSubject, &r.UserDisplayName, &r.UserEmail, &r.UserGroups,
		&r.SessionID, &r.ApplicationID, &r.ApplicationName, &r.Status, &requested, &approved,
		&r.Justification, &r.CreatedAt, &r.DecisionDeadline, &r.DecidedAt, &r.DecidedByType, &r.DecidedByID,
		&r.DecidedByName, &r.DecisionComment, &r.Version}
	var g TemporaryGrantRecord
	var gid *string
	if withGrant {
		dest = append(dest, &gid, &g.AccessRequestID, &g.NotBefore, &g.NotAfter, &g.ApprovedByType, &g.ApprovedByID,
			&g.ApprovedByName, &g.RevokedAt, &g.RevokedByType, &g.RevokedByID, &g.RevokedByName, &g.RevokeReason, &g.Version)
	}
	if err := row.Scan(dest...); err != nil {
		return r, err
	}
	r.RequestedDuration = time.Duration(requested) * time.Second
	if approved != nil {
		r.ApprovedDuration = time.Duration(*approved) * time.Second
	}
	if gid != nil {
		g.ID, g.UserID, g.ApplicationID = *gid, r.UserID, r.ApplicationID
		g.UserIDPID, g.UserSubject, g.UserDisplayName, g.UserEmail, g.ApplicationName =
			r.UserIDPID, r.UserSubject, r.UserDisplayName, r.UserEmail, r.ApplicationName
		r.TemporaryGrant = &g
	}
	return r, nil
}

// requestJoinGrant selects a request with the columns of its grant, if any.
const requestJoinGrant = `SELECT ` + requestColumns + `, g.id::text, coalesce(g.access_request_id::text, ''), coalesce(g.not_before, 'epoch'),
	coalesce(g.not_after, 'epoch'), coalesce(g.approved_by_type, ''), coalesce(g.approved_by_id::text, ''), coalesce(g.approved_by_name, ''),
	g.revoked_at, coalesce(g.revoked_by_type, ''), coalesce(g.revoked_by_id::text, ''), coalesce(g.revoked_by_name, ''), g.revoke_reason,
	coalesce(g.version, 0)
	FROM access_requests r LEFT JOIN temporary_grants g ON g.access_request_id = r.id`

func scanGrant(row pgx.Row) (TemporaryGrantRecord, error) {
	var g TemporaryGrantRecord
	err := row.Scan(&g.ID, &g.AccessRequestID, &g.UserID, &g.ApplicationID, &g.NotBefore, &g.NotAfter,
		&g.ApprovedByType, &g.ApprovedByID, &g.ApprovedByName, &g.RevokedAt, &g.RevokedByType,
		&g.RevokedByID, &g.RevokedByName, &g.RevokeReason, &g.EndedAt, &g.EndedReason, &g.Version,
		&g.UserIDPID, &g.UserSubject, &g.UserDisplayName, &g.UserEmail, &g.ApplicationName)
	return g, err
}

const grantJoinRequest = `SELECT ` + grantColumns + `, r.user_idp_id::text, r.user_subject, r.user_display_name, r.user_email, r.application_name
	FROM temporary_grants g JOIN access_requests r ON r.id = g.access_request_id`

// getRequest reads one request with its grant; contracts.ErrNotFound when
// unknown. With lock it locks the request row FOR UPDATE (q must be a
// transaction then).
func getRequest(ctx context.Context, q store.Querier, id string, lock bool) (AccessRequestRecord, error) {
	if !resourceIDPattern.MatchString(id) {
		return AccessRequestRecord{}, contracts.ErrNotFound
	}
	sql := requestJoinGrant + ` WHERE r.id = $1`
	if lock {
		sql += ` FOR UPDATE OF r`
	}
	r, err := scanRequest(q.QueryRow(ctx, sql, id), true)
	return r, notFoundIf(err)
}

// getTemporaryGrant reads one grant; with lock FOR UPDATE.
func getTemporaryGrant(ctx context.Context, q store.Querier, id string, lock bool) (TemporaryGrantRecord, error) {
	if !resourceIDPattern.MatchString(id) {
		return TemporaryGrantRecord{}, contracts.ErrNotFound
	}
	sql := grantJoinRequest + ` WHERE g.id = $1`
	if lock {
		sql += ` FOR UPDATE OF g`
	}
	g, err := scanGrant(q.QueryRow(ctx, sql, id))
	return g, notFoundIf(err)
}

// requestFilter selects requests for the admin list and the portal list.
type requestFilter struct {
	status, userID, appID string
	before                string // id cursor: only ids below
	limit                 int
	now                   time.Time
	// portal: the user's pending requests, requests with an active grant
	// and the other requests created after since.
	portalSince *time.Time
}

const effectiveRequestStatus = `(CASE WHEN r.status = 'pending' AND r.decision_deadline <= $1 THEN 'expired' ELSE r.status END)`

func listRequests(ctx context.Context, q store.Querier, f requestFilter) ([]AccessRequestRecord, error) {
	sql := requestJoinGrant + ` WHERE ($2 = '' OR ` + effectiveRequestStatus + ` = $2)
		AND ($3 = '' OR r.user_id::text = $3) AND ($4 = '' OR r.application_id::text = $4) AND ($5 = '' OR r.id::text < $5)`
	args := []any{f.now, f.status, f.userID, f.appID, f.before}
	if f.portalSince != nil {
		args = append(args, *f.portalSince)
		sql += ` AND (` + effectiveRequestStatus + ` = 'pending' OR r.created_at > $6
			OR (g.id IS NOT NULL AND g.revoked_at IS NULL AND g.not_after > $1))`
	}
	args = append(args, f.limit)
	sql += fmt.Sprintf(` ORDER BY r.id DESC LIMIT $%d`, len(args))
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessRequestRecord
	for rows.Next() {
		r, err := scanRequest(rows, true)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func pendingCount(ctx context.Context, q store.Querier, now time.Time) (int, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT count(*) FROM access_requests WHERE status = 'pending' AND decision_deadline > $1`, now).Scan(&n)
	return n, err
}

type grantFilter struct {
	status, userID, appID, before string
	limit                         int
	now                           time.Time
}

func listGrants(ctx context.Context, q store.Querier, f grantFilter) ([]TemporaryGrantRecord, error) {
	rows, err := q.Query(ctx, grantJoinRequest+` WHERE ($2 = '' OR (CASE WHEN g.revoked_at IS NOT NULL THEN 'revoked'
			WHEN g.not_after <= $1 THEN 'expired' ELSE 'active' END) = $2)
		AND ($3 = '' OR g.user_id::text = $3) AND ($4 = '' OR g.application_id::text = $4) AND ($5 = '' OR g.id::text < $5)
		ORDER BY g.id DESC LIMIT $6`, f.now, f.status, f.userID, f.appID, f.before, f.limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TemporaryGrantRecord
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// openApplications returns the application IDs for which the user has an
// effective pending request, and those with an active grant (section 4.3
// step 4).
func openApplications(ctx context.Context, q store.Querier, userID string, now time.Time) (pending, active map[string]bool, err error) {
	pending, active = map[string]bool{}, map[string]bool{}
	rows, err := q.Query(ctx, `SELECT application_id::text, 'p' FROM access_requests
			WHERE user_id = $1 AND status = 'pending' AND decision_deadline > $2
		UNION ALL SELECT application_id::text, 'g' FROM temporary_grants
			WHERE user_id = $1 AND revoked_at IS NULL AND not_before <= $2 AND not_after > $2`, userID, now)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var app, kind string
		if err := rows.Scan(&app, &kind); err != nil {
			return nil, nil, err
		}
		if kind == "p" {
			pending[app] = true
		} else {
			active[app] = true
		}
	}
	return pending, active, rows.Err()
}

// activeGrantExists reports whether the user holds an active grant for the
// application at now.
func activeGrantExists(ctx context.Context, tx pgx.Tx, userID, appID string, now time.Time) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM temporary_grants WHERE user_id = $1 AND application_id = $2
		AND revoked_at IS NULL AND not_before <= $3 AND not_after > $3)`, userID, appID, now).Scan(&ok)
	return ok, err
}

// effectivePendingExists reports whether the user has a pending request
// for the application whose deadline has not passed.
func effectivePendingExists(ctx context.Context, tx pgx.Tx, userID, appID string, now time.Time) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM access_requests WHERE user_id = $1 AND application_id = $2
		AND status = 'pending' AND decision_deadline > $3)`, userID, appID, now).Scan(&ok)
	return ok, err
}

func insertRequest(ctx context.Context, tx pgx.Tx, r AccessRequestRecord) error {
	groups := r.UserGroups
	if groups == nil {
		groups = []string{}
	}
	_, err := tx.Exec(ctx, `INSERT INTO access_requests (id, user_id, user_idp_id, user_subject, user_display_name, user_email, user_groups,
		session_id, application_id, application_name, status, requested_duration_s, justification, created_at, decision_deadline)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'pending', $11, $12, $13, $14)`,
		r.ID, r.UserID, r.UserIDPID, r.UserSubject, r.UserDisplayName, r.UserEmail, groups, r.SessionID, r.ApplicationID,
		r.ApplicationName, int(r.RequestedDuration/time.Second), r.Justification, r.CreatedAt, r.DecisionDeadline)
	return err
}

// decideRequest moves a locked pending request to a final state.
func decideRequest(ctx context.Context, tx pgx.Tx, r AccessRequestRecord) error {
	var approved *int
	if r.ApprovedDuration > 0 {
		approved = ptr(int(r.ApprovedDuration / time.Second))
	}
	var byType, byID, byName *string
	if r.DecidedByType != "" {
		byType, byID, byName = &r.DecidedByType, &r.DecidedByID, &r.DecidedByName
	}
	tag, err := tx.Exec(ctx, `UPDATE access_requests SET status = $2, approved_duration_s = $3, decided_at = $4, decided_by_type = $5,
		decided_by_id = $6, decided_by_name = $7, decision_comment = $8, version = version + 1 WHERE id = $1 AND status = 'pending'`,
		r.ID, r.Status, approved, r.DecidedAt, byType, byID, byName, r.DecisionComment)
	if err == nil && tag.RowsAffected() != 1 {
		err = errors.New("policy: access request is no longer pending")
	}
	return err
}

func insertTemporaryGrant(ctx context.Context, tx pgx.Tx, g TemporaryGrantRecord) error {
	_, err := tx.Exec(ctx, `INSERT INTO temporary_grants (id, access_request_id, user_id, application_id, not_before, not_after,
		approved_by_type, approved_by_id, approved_by_name) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		g.ID, g.AccessRequestID, g.UserID, g.ApplicationID, g.NotBefore, g.NotAfter, g.ApprovedByType, g.ApprovedByID, g.ApprovedByName)
	return err
}

// dependentGrant is an unexpired IF-5 grant recorded with a temporary grant.
type dependentGrant struct {
	jti, sessionID string
	expiresAt      time.Time
}

// revokeDependents revokes by grant_jti every IF-5 grant recorded with the
// temporary grant whose revocation retention has not ended (expiry plus the
// longest degraded grace and the skew), with reason
// REVOCATION_REASON_TEMPORARY_ACCESS_ENDED (ADR-0069 decision 7). The
// caller holds the temporary grant row FOR UPDATE, so no dependent grant
// can commit after this collection.
func revokeDependents(ctx context.Context, tx pgx.Tx, temporaryGrantID string, now time.Time) ([]dependentGrant, error) {
	rows, err := tx.Query(ctx, `SELECT jti::text, session_id::text, expires_at FROM access_grants
		WHERE temporary_grant_id = $1 AND expires_at > $2 ORDER BY session_id, jti`,
		temporaryGrantID, now.Add(-grant.GrantRetention))
	if err != nil {
		return nil, err
	}
	var out []dependentGrant
	for rows.Next() {
		var d dependentGrant
		if err := rows.Scan(&d.jti, &d.sessionID, &d.expiresAt); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	at := now.UTC().Truncate(time.Second)
	for _, d := range out {
		if _, err := tx.Exec(ctx, insertRevocationSQL, TargetGrant, d.jti, nil,
			int32(edgev1.RevocationReason_REVOCATION_REASON_TEMPORARY_ACCESS_ENDED), at, d.expiresAt.Add(grant.GrantRetention)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// endTemporaryGrant marks a locked grant as ended. For a revocation it also
// records the revoker and reason.
func endTemporaryGrant(ctx context.Context, tx pgx.Tx, g TemporaryGrantRecord, now time.Time, reason string) error {
	var err error
	if reason == "revoked" {
		_, err = tx.Exec(ctx, `UPDATE temporary_grants SET revoked_at = $2, revoked_by_type = $3, revoked_by_id = $4, revoked_by_name = $5,
			revoke_reason = $6, ended_at = $2, ended_reason = 'revoked', version = version + 1 WHERE id = $1`,
			g.ID, now, g.RevokedByType, g.RevokedByID, g.RevokedByName, g.RevokeReason)
	} else {
		_, err = tx.Exec(ctx, `UPDATE temporary_grants SET ended_at = $2, ended_reason = 'expired', version = version + 1 WHERE id = $1`, g.ID, now)
	}
	return err
}

// appendEvent writes an IF-8 event to the WS1 audit outbox in tx, so it
// commits or rolls back with the change it describes (FR-AUD-05).
func appendEvent(ctx context.Context, tx pgx.Tx, id string, ev any) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return store.AppendAudit(ctx, tx, id, b)
}
