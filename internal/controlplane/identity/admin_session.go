package identity

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// errCSRF rejects a state-changing call made with the session cookie but
// without the session's CSRF token (section 8.3).
var errCSRF = problem.New(problem.KindPermissionDenied, "missing or invalid CSRF token")

// adminRoles returns the administration roles that the admin role mappings
// grant to a user through their current groups (FR-ADM-02), in the order of
// section 5.9. A user in several mapped groups holds the union.
func adminRoles(ctx context.Context, q querier, userID, idpID string) ([]adminapi.PrincipalRoles, error) {
	var have []string
	if err := q.QueryRow(ctx, `SELECT coalesce(array_agg(DISTINCT m.role), '{}') FROM admin_role_mappings m
		JOIN groups g ON g.idp_id = m.idp_id AND g.external_id = m.group_id
		JOIN user_groups ug ON ug.group_id = g.id
		WHERE ug.user_id = $1 AND m.idp_id = $2`, userID, idpID).Scan(&have); err != nil {
		return nil, err
	}
	var out []adminapi.PrincipalRoles
	for _, r := range allRoles {
		for _, h := range have {
			if h == r {
				out = append(out, adminapi.PrincipalRoles(r))
			}
		}
	}
	return out, nil
}

// AuthenticateSession checks the admin session cookie (ADR-0044): an admin
// OIDC session or a break-glass account session. A state-changing call
// must carry the session's CSRF token in X-Zeroray-CSRF. Without
// AdminRequestMiddleware no session authenticates.
func (a *Authenticator) AuthenticateSession(ctx context.Context, cookie string, src contracts.RequestSource) (contracts.Principal, error) {
	s := a.s
	ar, ok := adminRequestFrom(ctx)
	if !ok || cookie == "" {
		return contracts.Principal{}, errUnauthenticated
	}
	if !safeMethod(ar.method) && !validCSRF(cookie, ar.csrf) {
		return contracts.Principal{}, errCSRF
	}
	rs := requestSource(src)
	if rs.ClientIP == "" {
		rs = ar.src
	}
	x, err := scanSession(s.db.QueryRow(ctx, `SELECT `+sessionColumns+` FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_sha256 = $1 AND s.kind = '`+sessionKindAdmin+`'`, hashSecret(cookie)))
	switch {
	case errors.Is(err, contracts.ErrNotFound):
		return s.authenticateBreakGlassSession(ctx, cookie, rs)
	case err != nil:
		return contracts.Principal{}, err
	case x.EndedAt != nil:
		return contracts.Principal{}, errUnauthenticated
	}
	now := s.now()
	if reason := expiredReason(x, now); reason != "" {
		if _, err := s.endSessionByID(ctx, x.ID, reason, endInfo{src: rs}); err != nil {
			return contracts.Principal{}, err
		}
		return contracts.Principal{}, errUnauthenticated
	}
	if err := s.touchAdminSession(ctx, "sessions", x.ID, x.LastSeenAt, x.IdleExpiresAt, x.ExpiresAt); err != nil {
		return contracts.Principal{}, err
	}
	// Roles follow the current groups and mappings on every request, so a
	// removed mapping or group takes effect at once (FR-ADM-02).
	roles, err := adminRoles(ctx, s.db, x.UserID, x.IdpID)
	if err != nil {
		return contracts.Principal{}, err
	}
	if len(roles) == 0 {
		return contracts.Principal{}, errUnauthenticated
	}
	name := x.Email
	if name == "" {
		name = x.DisplayName
	}
	return contracts.Principal{
		Type: adminapi.PrincipalTypeAdminUser, ID: x.UserID, Name: name, IdpID: x.IdpID, SessionID: x.ID, Roles: roles,
	}, nil
}

// touchAdminSession moves the idle expiry of an admin or break-glass
// session forward, at most every touchGranularity.
func (s *Service) touchAdminSession(ctx context.Context, table, id string, lastSeen, idleExp, expires time.Time) error {
	now := s.now()
	idle, _ := s.sessionLimits(ctx)
	next := now.Add(idle)
	if next.After(expires) {
		next = expires
	}
	if now.Sub(lastSeen) < touchGranularity && !next.Before(idleExp) {
		return nil
	}
	// table is one of two constants.
	_, err := s.db.Exec(ctx, `UPDATE `+table+` SET last_seen_at = $2, idle_expires_at = $3 WHERE id = $1 AND ended_at IS NULL`,
		id, now, next)
	return err
}

// breakGlassConfigured reports whether a break-glass account exists.
func (s *Service) breakGlassConfigured() bool { return s.breakGlassPassword != nil }

// breakGlassEnabled reports whether the break-glass account can log in:
// it is configured and the setting break_glass.enabled is true (section
// 5.2: disabled by default after setup).
func (s *Service) breakGlassEnabled(ctx context.Context) bool {
	if !s.breakGlassConfigured() {
		return false
	}
	st, err := s.settings.GetSettings(ctx)
	if err != nil {
		s.log.Warn("identity: settings unavailable, break-glass login off", slog.Any("error", err))
		return false
	}
	return st.BreakGlass.Enabled != nil && *st.BreakGlass.Enabled
}

// Break-glass lockout (section 8.3): after breakGlassMaxFailures
// consecutive failures the account is locked for breakGlassLockout.
const (
	breakGlassMaxFailures = 5
	breakGlassLockout     = 15 * time.Minute
)

func (s *Service) breakGlassActor() auditActor {
	return auditActor{Type: actorAdmin, ID: s.breakGlassID, Name: breakGlassName}
}

// breakGlassLogin checks the break-glass credentials and creates a
// break-glass session. Every failure, lockout and success is audited.
func (s *Service) breakGlassLogin(ctx context.Context, username, password, code string, src requestSource) (string, time.Time, error) {
	failKey := "break-glass/" + src.ClientIP
	if s.limiter.limited(failKey) {
		// Not audited: the attempt that crossed the limit was (below).
		return "", time.Time{}, problem.New(problem.KindTooManyRequests, "too many failed login attempts")
	}
	// countFailure counts a failed attempt towards the per-IP limit and
	// reports whether it crossed the limit, which is audited as a lockout
	// of that address (section 8.3) once per window.
	countFailure := func(tx *txn) error {
		if s.limiter.allow(failKey) {
			return nil
		}
		ev := s.newEvent(classAuth, "lockout", outcomeFailure, s.breakGlassActor(), src)
		ev.Details["method"], ev.Details["scope"] = "break_glass_account", "client_ip"
		return tx.event(ctx, ev)
	}
	if !s.breakGlassEnabled(ctx) {
		err := s.inTx(ctx, func(tx *txn) error {
			ev := s.newEvent(classAuth, "login", outcomeFailure, s.breakGlassActor(), src)
			ev.Details["method"], ev.Details["reason"] = "break_glass_account", "disabled"
			if err := tx.event(ctx, ev); err != nil {
				return err
			}
			return countFailure(tx)
		})
		if err != nil {
			return "", time.Time{}, err
		}
		return "", time.Time{}, problem.New(problem.KindPermissionDenied, "break-glass login is disabled")
	}
	var (
		token   string
		expires time.Time
		outcome error
	)
	// Read before the transaction, which must not wait for a second pool
	// connection (#409).
	idle, absolute := s.sessionLimits(ctx)
	err := s.inTx(ctx, func(tx *txn) error {
		// The row lock serializes attempts across replicas, so parallel
		// guesses cannot outrun the lockout.
		var failed int
		var locked *time.Time
		var lastStep int64
		if err := tx.QueryRow(ctx, `SELECT failed_attempts, locked_until, last_totp_step FROM break_glass_state
			WHERE id = 1 FOR UPDATE`).Scan(&failed, &locked, &lastStep); err != nil {
			return err
		}
		now := s.now()
		if locked != nil && now.Before(*locked) {
			ev := s.newEvent(classAuth, "login", outcomeFailure, s.breakGlassActor(), src)
			ev.Details["method"], ev.Details["reason"] = "break_glass_account", "locked"
			outcome = problem.New(problem.KindTooManyRequests, "the break-glass account is locked; retry later")
			return tx.event(ctx, ev)
		}
		userOK := subtle.ConstantTimeCompare([]byte(username), []byte(s.breakGlassUser)) == 1
		// The password is checked even for a wrong user name, so timing
		// does not reveal the user name.
		passOK := s.breakGlassPassword.verify(password)
		step, codeOK := matchTOTP(s.breakGlassTOTP, code, now, lastStep)
		if !userOK || !passOK || !codeOK {
			if err := countFailure(tx); err != nil {
				return err
			}
			failed++
			ev := s.newEvent(classAuth, "login", outcomeFailure, s.breakGlassActor(), src)
			ev.Details["method"], ev.Details["reason"] = "break_glass_account", "invalid_credentials"
			if err := tx.event(ctx, ev); err != nil {
				return err
			}
			var until *time.Time
			if failed >= breakGlassMaxFailures {
				t := now.Add(breakGlassLockout)
				until, failed = &t, 0
				lev := s.newEvent(classAuth, "lockout", outcomeFailure, s.breakGlassActor(), src)
				lev.Details["method"] = "break_glass_account"
				lev.Details["locked_until"] = t.UTC().Format(time.RFC3339)
				if err := tx.event(ctx, lev); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `UPDATE break_glass_state SET failed_attempts = $1, locked_until = $2 WHERE id = 1`,
				failed, until); err != nil {
				return err
			}
			outcome = errUnauthenticated
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE break_glass_state SET failed_attempts = 0, locked_until = NULL,
			last_totp_step = $1 WHERE id = 1`, step); err != nil {
			return err
		}
		id := newID()
		token = newSecret()
		expires = now.Add(absolute)
		idleExp := now.Add(idle)
		if idleExp.After(expires) {
			idleExp = expires
		}
		if _, err := tx.Exec(ctx, `INSERT INTO break_glass_sessions (id, token_sha256, client_ip, user_agent, created_at,
			last_seen_at, idle_expires_at, expires_at) VALUES ($1, $2, $3, $4, $5, $5, $6, $7)`,
			id, hashSecret(token), src.ClientIP, src.UserAgent, now, idleExp, expires); err != nil {
			return err
		}
		ev := s.newEvent(classAuth, "login", outcomeSuccess, s.breakGlassActor(), src)
		ev.Target = &auditTarget{Type: "session", ID: id}
		ev.SessionID = id
		ev.Details["method"] = "break_glass_account"
		ev.Details["session_kind"] = sessionKindAdmin
		return tx.event(ctx, ev)
	})
	if err != nil {
		return "", time.Time{}, err
	}
	if outcome != nil {
		return "", time.Time{}, outcome
	}
	return token, expires, nil
}

// bgSession is a break_glass_sessions row.
type bgSession struct {
	ID            string
	CreatedAt     time.Time
	LastSeenAt    time.Time
	IdleExpiresAt time.Time
	ExpiresAt     time.Time
	EndedAt       *time.Time
}

const bgColumns = `id, created_at, last_seen_at, idle_expires_at, expires_at, ended_at`

func scanBG(r pgx.Row) (*bgSession, error) {
	var b bgSession
	err := r.Scan(&b.ID, &b.CreatedAt, &b.LastSeenAt, &b.IdleExpiresAt, &b.ExpiresAt, &b.EndedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, contracts.ErrNotFound
	}
	return &b, err
}

func (b *bgSession) expiredReason(now time.Time) string {
	switch {
	case !now.Before(b.ExpiresAt):
		return endLifetime
	case !now.Before(b.IdleExpiresAt):
		return endIdleTimeout
	}
	return ""
}

// endBreakGlassDisabled ends break-glass sessions when the account is
// switched off.
const endBreakGlassDisabled = "disabled"

func (s *Service) authenticateBreakGlassSession(ctx context.Context, cookie string, src requestSource) (contracts.Principal, error) {
	b, err := scanBG(s.db.QueryRow(ctx, `SELECT `+bgColumns+` FROM break_glass_sessions WHERE token_sha256 = $1`, hashSecret(cookie)))
	if errors.Is(err, contracts.ErrNotFound) {
		return contracts.Principal{}, errUnauthenticated
	}
	if err != nil {
		return contracts.Principal{}, err
	}
	if b.EndedAt != nil {
		return contracts.Principal{}, errUnauthenticated
	}
	reason := b.expiredReason(s.now())
	if reason == "" && !s.breakGlassEnabled(ctx) {
		reason = endBreakGlassDisabled
	}
	if reason != "" {
		if err := s.endBreakGlassSession(ctx, b.ID, reason, endInfo{src: src}); err != nil {
			return contracts.Principal{}, err
		}
		return contracts.Principal{}, errUnauthenticated
	}
	if err := s.touchAdminSession(ctx, "break_glass_sessions", b.ID, b.LastSeenAt, b.IdleExpiresAt, b.ExpiresAt); err != nil {
		return contracts.Principal{}, err
	}
	return contracts.Principal{
		Type: adminapi.PrincipalTypeBreakGlass, ID: s.breakGlassID, Name: breakGlassName, SessionID: b.ID,
		Roles: []adminapi.PrincipalRoles{adminapi.PrincipalRolesSystemAdministrator},
	}, nil
}

// endBreakGlassSession ends one break-glass session and audits it.
func (s *Service) endBreakGlassSession(ctx context.Context, id, reason string, info endInfo) error {
	return s.inTx(ctx, func(tx *txn) error {
		return s.endBreakGlassTx(ctx, tx, id, reason, info)
	})
}

func (s *Service) endBreakGlassTx(ctx context.Context, tx *txn, id, reason string, info endInfo) error {
	now := s.now()
	var created time.Time
	err := tx.QueryRow(ctx, `UPDATE break_glass_sessions SET ended_at = $2, ended_reason = $3
		WHERE id = $1 AND ended_at IS NULL RETURNING created_at`, id, now, reason).Scan(&created)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // unknown or ended already
	}
	if err != nil {
		return err
	}
	action := "terminate"
	switch reason {
	case endLogout:
		action = "logout"
	case endIdleTimeout, endLifetime:
		action = "expire"
	}
	ev := s.newEvent(classAuth, action, outcomeSuccess, s.breakGlassActor(), info.src)
	ev.Target = &auditTarget{Type: "session", ID: id}
	ev.SessionID = id
	ev.Details["reason"] = reason
	ev.Details["duration_ms"] = max(now.Sub(created).Milliseconds(), 0)
	return tx.event(ctx, ev)
}

// sweepBreakGlass ends expired break-glass sessions, and all of them when
// the account is switched off.
func (s *Service) sweepBreakGlass(ctx context.Context) (int, error) {
	enabled := s.breakGlassEnabled(ctx)
	n := 0
	err := s.inTx(ctx, func(tx *txn) error {
		now := s.now()
		rows, err := tx.Query(ctx, `SELECT `+bgColumns+` FROM break_glass_sessions WHERE ended_at IS NULL
			AND ($2 OR LEAST(idle_expires_at, expires_at) <= $1) FOR UPDATE SKIP LOCKED`, now, !enabled)
		if err != nil {
			return err
		}
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*bgSession, error) { return scanBG(r) })
		if err != nil {
			return err
		}
		for _, b := range list {
			reason := b.expiredReason(now)
			if reason == "" {
				reason = endBreakGlassDisabled
			}
			if err := s.endBreakGlassTx(ctx, tx, b.ID, reason, endInfo{}); err != nil {
				return err
			}
		}
		n = len(list)
		return nil
	})
	return n, err
}
