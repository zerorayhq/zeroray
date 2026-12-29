package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
)

// Session kinds: portal sessions come from the Edge API, admin sessions from
// the Admin API login (section 5.2).
const (
	sessionKindPortal = "portal"
	sessionKindAdmin  = "admin"
)

// Session end reasons (IF-1 Session.ended_reason).
const (
	endLogout        = "logout"
	endIdleTimeout   = "idle_timeout"
	endLifetime      = "lifetime"
	endTerminated    = "terminated"
	endRefreshFailed = "refresh_failed"
	endRevoked       = "revoked"
)

// errSessionInvalid is returned for an unknown, ended or expired session.
var errSessionInvalid = errors.New("identity: session is unknown, ended or expired")

// sessionRow is a sessions row joined with its user.
type sessionRow struct {
	ID            string
	Kind          string
	UserID        string
	IdpID         string
	AMR           []string
	ACR           string
	ClientIP      string
	UserAgent     string
	ContextSHA    []byte
	CreatedAt     time.Time
	LastSeenAt    time.Time
	IdleExpiresAt time.Time
	ExpiresAt     time.Time
	RefreshSealed []byte
	LogoutHint    string // Entra ID login_hint for logout_hint (ADR-0062)
	NextRefreshAt *time.Time
	LastRefreshAt time.Time
	EndedAt       *time.Time
	EndedReason   *string

	Subject     string
	Username    string
	DisplayName string
	Email       string
}

const sessionColumns = `s.id, s.kind, s.user_id, s.idp_id, s.amr, s.acr, s.client_ip, s.user_agent, s.context_sha256,
	s.created_at, s.last_seen_at, s.idle_expires_at, s.expires_at, s.refresh_token_sealed, s.next_refresh_at,
	s.last_refresh_at, s.ended_at, s.ended_reason, s.logout_hint, u.subject, u.username, u.display_name, u.email`

func scanSession(r pgx.Row) (*sessionRow, error) {
	var x sessionRow
	err := r.Scan(&x.ID, &x.Kind, &x.UserID, &x.IdpID, &x.AMR, &x.ACR, &x.ClientIP, &x.UserAgent, &x.ContextSHA,
		&x.CreatedAt, &x.LastSeenAt, &x.IdleExpiresAt, &x.ExpiresAt, &x.RefreshSealed, &x.NextRefreshAt,
		&x.LastRefreshAt, &x.EndedAt, &x.EndedReason, &x.LogoutHint, &x.Subject, &x.Username, &x.DisplayName, &x.Email)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, contracts.ErrNotFound
	}
	return &x, err
}

// contextHash binds a session to the client address and user agent
// (section 7.5: a change triggers re-authorization).
func contextHash(rc *edgev1.RequestContext) []byte {
	h := sha256.Sum256([]byte(rc.GetClientIp() + "\x00" + rc.GetUserAgent()))
	return h[:]
}

// cachedSettingsReader is offered by WS1's settings reader: settings from
// a copy at most a few seconds old (ADR-0089 decision 1). Only the session
// limits, read on every touch, use it; break-glass login and every other
// setting read GetSettings, which applies a change at once.
type cachedSettingsReader interface {
	GetCachedSettings(ctx context.Context) (adminapi.Settings, error)
}

// sessionLimits returns the idle timeout and absolute lifetime from the
// system settings, or the defaults of section 5.2. Never call it inside
// inTx: the settings reader needs a second pool connection (#409).
func (s *Service) sessionLimits(ctx context.Context) (idle, absolute time.Duration) {
	idle, absolute = DefaultIdleTimeout, DefaultAbsoluteLifetime
	read := s.settings.GetSettings
	if c, ok := s.settings.(cachedSettingsReader); ok {
		read = c.GetCachedSettings
	}
	st, err := read(ctx)
	if err != nil {
		s.log.Warn("identity: settings unavailable, using default session limits", slog.Any("error", err))
		return idle, absolute
	}
	if v := st.Session.IdleTimeoutSeconds; v != nil && *v > 0 {
		idle = time.Duration(*v) * time.Second
	}
	if v := st.Session.AbsoluteLifetimeSeconds; v != nil && *v > 0 {
		absolute = time.Duration(*v) * time.Second
	}
	return idle, absolute
}

// portalOrigin is the portal origin used for the redirect URI and as the
// default return URL.
func (s *Service) portalOrigin(ctx context.Context) (*url.URL, error) {
	if s.cfg.PortalURL != "" {
		u, err := url.Parse(strings.TrimSuffix(s.cfg.PortalURL, "/"))
		return u, err
	}
	st, err := s.settings.GetSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("identity: read settings: %w", err)
	}
	if st.BaseDomain == nil || *st.BaseDomain == "" {
		return nil, errors.New("identity: base domain is not set and identity.portal_url is empty")
	}
	return &url.URL{Scheme: "https", Host: "portal." + strings.ToLower(*st.BaseDomain)}, nil
}

// portalCallbackPath is the redirect URI path registered at identity
// providers (IF-6, ADR-0005 decision 5).
const portalCallbackPath = "/api/portal/v1/auth/callback"

// loadPortalSessionByToken resolves a portal session token. Admin sessions
// never resolve here, so an admin session token sent to the Edge API is
// rejected (section 8).
func (s *Service) loadPortalSessionByToken(ctx context.Context, q querier, token string, forUpdate bool) (*sessionRow, error) {
	sql := `SELECT ` + sessionColumns + ` FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_sha256 = $1 AND s.kind = '` + sessionKindPortal + `'`
	if forUpdate {
		sql += ` FOR UPDATE OF s`
	}
	return scanSession(q.QueryRow(ctx, sql, hashSecret(token)))
}

// loadPortalSessionWithGroups is loadPortalSessionByToken (without a row
// lock) and sessionGroups in one statement, so that resolving a session
// for a decision takes one database round trip (NFR-PERF-03, #409).
func (s *Service) loadPortalSessionWithGroups(ctx context.Context, token string) (*sessionRow, []*edgev1.Group, error) {
	var ids, externalIDs, names []string
	var x sessionRow
	err := s.db.QueryRow(ctx, `SELECT `+sessionColumns+`,
		COALESCE(gr.ids, '{}'), COALESCE(gr.external_ids, '{}'), COALESCE(gr.names, '{}')
		FROM sessions s JOIN users u ON u.id = s.user_id
		LEFT JOIN LATERAL (SELECT array_agg(g.id::text ORDER BY g.display_name, g.id) AS ids,
			array_agg(g.external_id ORDER BY g.display_name, g.id) AS external_ids,
			array_agg(g.display_name ORDER BY g.display_name, g.id) AS names
			FROM user_groups ug JOIN groups g ON g.id = ug.group_id WHERE ug.user_id = s.user_id) gr ON true
		WHERE s.token_sha256 = $1 AND s.kind = '`+sessionKindPortal+`'`, hashSecret(token)).Scan(
		&x.ID, &x.Kind, &x.UserID, &x.IdpID, &x.AMR, &x.ACR, &x.ClientIP, &x.UserAgent, &x.ContextSHA,
		&x.CreatedAt, &x.LastSeenAt, &x.IdleExpiresAt, &x.ExpiresAt, &x.RefreshSealed, &x.NextRefreshAt,
		&x.LastRefreshAt, &x.EndedAt, &x.EndedReason, &x.LogoutHint, &x.Subject, &x.Username, &x.DisplayName, &x.Email,
		&ids, &externalIDs, &names)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, contracts.ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if len(externalIDs) != len(ids) || len(names) != len(ids) {
		return nil, nil, errors.New("identity: inconsistent session groups")
	}
	groups := make([]*edgev1.Group, len(ids))
	for i := range ids {
		groups[i] = &edgev1.Group{GroupId: ids[i], ExternalId: externalIDs[i], DisplayName: names[i]}
	}
	return &x, groups, nil
}

func (s *Service) loadSession(ctx context.Context, q querier, id string) (*sessionRow, error) {
	return scanSession(q.QueryRow(ctx,
		`SELECT `+sessionColumns+` FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = $1`, id))
}

// sessionGroups returns the user's current groups.
func (s *Service) sessionGroups(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, userID string) ([]*edgev1.Group, error) {
	rows, err := q.Query(ctx, `SELECT g.id, g.external_id, g.display_name FROM user_groups ug
		JOIN groups g ON g.id = ug.group_id WHERE ug.user_id = $1 ORDER BY g.display_name, g.id`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*edgev1.Group, error) {
		var g edgev1.Group
		return &g, r.Scan(&g.GroupId, &g.ExternalId, &g.DisplayName)
	})
}

// toEdgeSession converts a session for the data plane. It carries no IdP
// token or secret (section 6.2).
func toEdgeSession(x *sessionRow, groups []*edgev1.Group) *edgev1.Session {
	return &edgev1.Session{
		User: &edgev1.User{
			UserId:      x.UserID,
			IdpId:       x.IdpID,
			Subject:     x.Subject,
			DisplayName: x.DisplayName,
			Email:       x.Email,
		},
		Groups:        groups,
		Amr:           x.AMR,
		Acr:           x.ACR,
		CreatedAt:     timestamppb.New(x.CreatedAt),
		ExpiresAt:     timestamppb.New(x.ExpiresAt),
		IdleExpiresAt: timestamppb.New(x.IdleExpiresAt),
		SessionId:     x.ID,
	}
}

// expiredReason reports why an active session is past a limit at now, or "".
func expiredReason(x *sessionRow, now time.Time) string {
	switch {
	case !now.Before(x.ExpiresAt):
		return endLifetime
	case !now.Before(x.IdleExpiresAt):
		return endIdleTimeout
	}
	return ""
}

// touchGranularity limits idle-timeout writes: a session used again within
// this interval keeps its stored last use. It is far below the 30-second
// tolerance of the WS2 acceptance criteria.
const touchGranularity = 5 * time.Second

// getSession resolves a session token for the data plane. A request that
// changes nothing (no expiry, same context, touch not due) only reads; the
// session row is locked and written only when something changes.
func (s *Service) getSession(ctx context.Context, token string, rc *edgev1.RequestContext, touch bool) (*edgev1.Session, bool, error) {
	x, groups, err := s.loadPortalSessionWithGroups(ctx, token)
	if errors.Is(err, contracts.ErrNotFound) {
		return nil, false, errSessionInvalid
	}
	if err != nil {
		return nil, false, err
	}
	if x.EndedAt != nil {
		return nil, false, errSessionInvalid
	}
	// The limits are read before the transaction: the settings reader
	// takes its own pool connection, so reading them inside inTx holds one
	// connection while waiting for another, and enough concurrent touches
	// exhaust the pool for good (#409).
	var idle time.Duration
	if touch {
		idle, _ = s.sessionLimits(ctx)
	}
	y, changed, dirty := s.sessionUpdate(x, rc, touch, idle)
	if !dirty {
		return toEdgeSession(x, groups), false, nil
	}
	if now := s.now(); !changed && expiredReason(x, now) == "" && s.deferTouch(x, y, now) {
		// A plain touch is written by Run (touch.go, ADR-0089 decision 2).
		return toEdgeSession(y, groups), false, nil
	}
	var (
		out            *edgev1.Session
		contextChanged bool
		expired        bool
	)
	err = s.inTx(ctx, func(tx *txn) error {
		x, err := s.loadPortalSessionByToken(ctx, tx, token, true)
		if errors.Is(err, contracts.ErrNotFound) {
			return errSessionInvalid
		}
		if err != nil {
			return err
		}
		if x.EndedAt != nil {
			return errSessionInvalid
		}
		now := s.now()
		if reason := expiredReason(x, now); reason != "" {
			expired = true
			return s.endSessionTx(ctx, tx, x, reason, endInfo{src: sourceFromContext(rc)})
		}
		var dirty bool
		x, contextChanged, dirty = s.sessionUpdate(x, rc, touch, idle)
		if dirty {
			if _, err := tx.Exec(ctx, `UPDATE sessions SET last_seen_at = $2, idle_expires_at = $3, context_sha256 = $4,
				client_ip = $5, user_agent = $6 WHERE id = $1`,
				x.ID, x.LastSeenAt, x.IdleExpiresAt, x.ContextSHA, x.ClientIP, x.UserAgent); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE users SET last_seen_at = $2 WHERE id = $1 AND last_seen_at < $2`, x.UserID, now); err != nil {
				return err
			}
		}
		groups, err := s.sessionGroups(ctx, tx, x.UserID)
		if err != nil {
			return err
		}
		out = toEdgeSession(x, groups)
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if expired {
		return nil, false, errSessionInvalid
	}
	return out, contextChanged, nil
}

// sessionUpdate applies a request to a copy of x: a changed request context
// and, when touch is set and due, a new last use and idle expiry from the
// idle timeout idle. dirty reports whether the row must be written (or
// ended, when it is expired). It reads nothing, so it is safe inside a
// transaction.
func (s *Service) sessionUpdate(x *sessionRow, rc *edgev1.RequestContext, touch bool, idle time.Duration) (*sessionRow, bool, bool) {
	now := s.now()
	if expiredReason(x, now) != "" {
		return x, false, true
	}
	y := *x
	dirty, contextChanged := false, false
	if newCtx := contextHash(rc); rc != nil && !equalHash(newCtx, y.ContextSHA) {
		contextChanged, dirty = true, true
		y.ContextSHA = newCtx
		y.ClientIP, y.UserAgent = rc.GetClientIp(), rc.GetUserAgent()
	}
	if touch {
		idleExp := now.Add(idle)
		if idleExp.After(y.ExpiresAt) {
			idleExp = y.ExpiresAt
		}
		if contextChanged || now.Sub(y.LastSeenAt) >= touchGranularity || idleExp.Before(y.IdleExpiresAt) {
			y.LastSeenAt, y.IdleExpiresAt = now, idleExp
			dirty = true
		}
	}
	return &y, contextChanged, dirty
}

// endInfo describes who ended a session.
type endInfo struct {
	src requestSource
	// by is the administrator or token that terminated the session; nil
	// for the user or the system.
	by *auditActor
	// note is a free-text reason given by an administrator.
	note string
}

// endSessionTx ends an active session in tx: it records the end, queues the
// audit event and queues the revocation of the session's grants (FR-AUD-01,
// FR-IDN-06).
func (s *Service) endSessionTx(ctx context.Context, tx *txn, x *sessionRow, reason string, info endInfo) error {
	now := s.now()
	tag, err := tx.Exec(ctx, `UPDATE sessions SET ended_at = $2, ended_reason = $3, refresh_token_sealed = NULL,
		next_refresh_at = NULL WHERE id = $1 AND ended_at IS NULL`, x.ID, now, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return nil // ended concurrently; that path wrote the event
	}
	x.EndedAt, x.EndedReason = &now, &reason
	action, revokeReason := classifyEnd(reason)
	ev := s.newEvent(classAuth, action, outcomeSuccess, sessionActor(x), info.src)
	ev.Target = &auditTarget{Type: "session", ID: x.ID}
	ev.SessionID = x.ID
	ev.Details["reason"] = reason
	ev.Details["duration_ms"] = max(now.Sub(x.CreatedAt).Milliseconds(), 0)
	if info.by != nil {
		ev.Details["terminated_by"] = map[string]any{"type": info.by.Type, "id": info.by.ID, "name": info.by.Name}
	}
	if info.note != "" {
		ev.Details["note"] = truncate(info.note, 500)
	}
	if reason == endRefreshFailed {
		ev.Outcome = outcomeFailure
	}
	if err := tx.event(ctx, ev); err != nil {
		return err
	}
	return tx.revokeSession(ctx, x.ID, revokeReason)
}

// classifyEnd maps a session end reason to the IF-8 auth action and the
// revocation reason.
func classifyEnd(reason string) (action, revoke string) {
	switch reason {
	case endLogout:
		return "logout", revokeLogout
	case endIdleTimeout, endLifetime:
		return "expire", revokeSessionExpired
	case endRefreshFailed:
		return "refresh", revokeSessionExpired
	default: // terminated, revoked
		return "terminate", revokeSessionTerminated
	}
}

// endSessionByID ends one session if it is active and returns it.
func (s *Service) endSessionByID(ctx context.Context, id, reason string, info endInfo) (*sessionRow, error) {
	var out *sessionRow
	err := s.inTx(ctx, func(tx *txn) error {
		x, err := scanSession(tx.QueryRow(ctx, `SELECT `+sessionColumns+` FROM sessions s JOIN users u ON u.id = s.user_id
			WHERE s.id = $1 FOR UPDATE OF s`, id))
		if err != nil {
			return err
		}
		out = x
		if x.EndedAt != nil {
			return nil
		}
		return s.endSessionTx(ctx, tx, x, reason, info)
	})
	return out, err
}

// sweepBatch bounds one sweep transaction.
const sweepBatch = 500

// SweepExpired ends every active session past its idle timeout or absolute
// lifetime and reports how many it ended. Run calls it every
// SweepInterval, so a session ends at most that long after its limit
// (FR-IDN-06). Concurrent sweeps on several replicas skip each other's rows.
func (s *Service) SweepExpired(ctx context.Context) (int, error) {
	// This replica's deferred touches are written first, so the sweep
	// never ends a session whose extension it still holds. A failed write
	// does not stop the sweep: a session whose extension is still queued
	// then only ends early, which fails safe (ADR-0089 decision 2).
	if err := s.flushTouches(ctx); err != nil && ctx.Err() == nil {
		s.log.Warn("identity: session touch write before the sweep failed", slog.Any("error", err))
	}
	total := 0
	for {
		n := 0
		err := s.inTx(ctx, func(tx *txn) error {
			now := s.now()
			rows, err := tx.Query(ctx, `SELECT `+sessionColumns+` FROM sessions s JOIN users u ON u.id = s.user_id
				WHERE s.ended_at IS NULL AND LEAST(s.idle_expires_at, s.expires_at) <= $1
				ORDER BY LEAST(s.idle_expires_at, s.expires_at) LIMIT $2 FOR UPDATE OF s SKIP LOCKED`, now, sweepBatch)
			if err != nil {
				return err
			}
			list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*sessionRow, error) { return scanSession(r) })
			if err != nil {
				return err
			}
			for _, x := range list {
				if err := s.endSessionTx(ctx, tx, x, expiredReason(x, now), endInfo{}); err != nil {
					return err
				}
			}
			n = len(list)
			return nil
		})
		if err != nil {
			return total, err
		}
		total += n
		if n < sweepBatch {
			m, err := s.sweepBreakGlass(ctx)
			return total + m, err
		}
	}
}

// cleanupLogins deletes login transactions that expired more than a minute
// ago.
func (s *Service) cleanupLogins(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM login_transactions WHERE expires_at < $1`, s.now().Add(-time.Minute))
	return err
}

// terminateUserSessions ends every active session of a user.
func (s *Service) terminateUserSessions(ctx context.Context, userID, reason string) error {
	return s.inTx(ctx, func(tx *txn) error {
		rows, err := tx.Query(ctx, `SELECT `+sessionColumns+` FROM sessions s JOIN users u ON u.id = s.user_id
			WHERE s.user_id = $1 AND s.ended_at IS NULL ORDER BY s.id FOR UPDATE OF s`, userID)
		if err != nil {
			return err
		}
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*sessionRow, error) { return scanSession(r) })
		if err != nil {
			return err
		}
		for _, x := range list {
			if err := s.endSessionTx(ctx, tx, x, endRevoked, endInfo{
				by: &auditActor{Type: actorSystem, ID: "controlplane"}, note: reason,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}
