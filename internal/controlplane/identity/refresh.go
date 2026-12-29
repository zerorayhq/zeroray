package identity

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"github.com/zerorayhq/zeroray/internal/contracts"
)

var resourceIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// validResourceID reports whether s is a ResourceId (UUIDv7, ADR-0005).
func validResourceID(s string) bool { return resourceIDPattern.MatchString(s) }

// refreshBatch bounds how many sessions one replica refreshes per round.
const refreshBatch = 50

// refreshRetry is the delay before retrying a refresh that failed because
// the identity provider was unreachable.
const refreshRetry = time.Minute

// refreshDue claims the sessions whose claims are due for a refresh and
// refreshes them concurrently (section 5.2: every 15 minutes).
func (s *Service) refreshDue(ctx context.Context) {
	ids, err := s.claimRefresh(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("identity: claim sessions for refresh", slog.Any("error", err))
		}
		return
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, id := range ids {
		wg.Add(1)
		sem <- struct{}{}
		s.refreshing.Add(1)
		go func() {
			defer func() { <-sem; wg.Done(); s.refreshing.Done() }()
			if err := s.RefreshSession(ctx, id); err != nil && ctx.Err() == nil {
				s.log.Error("identity: refresh session", slog.String("session_id", id), slog.Any("error", err))
			}
		}()
	}
	wg.Wait()
}

// claimRefresh moves the next refresh time of due sessions forward and
// returns their IDs, so that no other replica refreshes them concurrently.
func (s *Service) claimRefresh(ctx context.Context) ([]string, error) {
	now := s.now()
	rows, err := s.db.Query(ctx, `UPDATE sessions SET next_refresh_at = $2
		WHERE id IN (SELECT id FROM sessions WHERE ended_at IS NULL AND next_refresh_at <= $1
			ORDER BY next_refresh_at LIMIT $3 FOR UPDATE SKIP LOCKED)
		RETURNING id`, now, now.Add(s.cfg.RefreshInterval), refreshBatch)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// errTransient marks a refresh failure that may succeed later (network).
var errTransient = errors.New("identity provider unreachable")

// RefreshSession refreshes one session's claims with its refresh token:
// groups follow the identity provider (FR-IDN-03), and a refresh that the
// identity provider rejects ends the session and revokes its grants
// (section 5.2). Run calls it for due sessions; it is exported for tests and
// operational tooling.
func (s *Service) RefreshSession(ctx context.Context, sessionID string) error {
	x, err := s.loadSession(ctx, s.db, sessionID)
	if err != nil {
		return err
	}
	if x.EndedAt != nil || len(x.RefreshSealed) == 0 {
		return nil
	}
	claims, fromIDToken, newRefresh, err := s.refreshClaims(ctx, x)
	if err != nil {
		if errors.Is(err, errTransient) && s.now().Sub(x.LastRefreshAt) < 2*s.cfg.RefreshInterval {
			s.log.Warn("identity: refresh postponed", slog.String("session_id", x.ID), slog.Any("error", err))
			if newRefresh != "" {
				// The token endpoint answered and rotated the refresh token
				// before a later step (group overage) failed: keep the new
				// token, or the next attempt would present a spent one.
				return s.postponeWithToken(ctx, x, newRefresh)
			}
			_, uerr := s.db.Exec(ctx, `UPDATE sessions SET next_refresh_at = $2 WHERE id = $1 AND ended_at IS NULL`,
				x.ID, s.now().Add(refreshRetry))
			return uerr
		}
		s.log.Warn("identity: refresh failed; ending session", slog.String("session_id", x.ID), slog.Any("error", err))
		_, eerr := s.endSessionByID(ctx, x.ID, endRefreshFailed, endInfo{})
		return eerr
	}
	// Sealed before the transaction: the envelope may call a key provider
	// (PKCS#11), and the session row lock is held until commit, so the
	// seal must not extend it (#409).
	var newSealed []byte
	if newRefresh != "" {
		var err error
		if newSealed, err = s.sealSecret(ctx, "sessions", x.ID, "refresh_token", newRefresh); err != nil {
			return err
		}
	}
	return s.inTx(ctx, func(tx *txn) error {
		cur, err := scanSession(tx.QueryRow(ctx, `SELECT `+sessionColumns+` FROM sessions s JOIN users u ON u.id = s.user_id
			WHERE s.id = $1 FOR UPDATE OF s`, x.ID))
		if err != nil {
			return err
		}
		if cur.EndedAt != nil {
			return nil
		}
		// A missing groups claim means no groups: Keycloak's group mapper
		// omits the claim for a user without groups.
		changed, err := s.syncGroups(ctx, tx, x.IdpID, x.UserID, claims.Groups)
		if err != nil {
			return err
		}
		// person_key is rewritten at every claim refresh (ADR-0069 decision
		// 5): a refreshed ID token is authoritative, also when it lacks the
		// identifier (NULL, fail closed). A userinfo answer, which for Entra
		// ID never carries tid and oid, only fills or replaces the key.
		if _, err := tx.Exec(ctx, `UPDATE users SET username = CASE WHEN $2 = '' THEN username ELSE $2 END,
			display_name = CASE WHEN $3 = '' THEN display_name ELSE $3 END,
			email = CASE WHEN $4 = '' THEN email ELSE $4 END,
			person_key = CASE WHEN $6 THEN NULLIF($5, '') ELSE coalesce(NULLIF($5, ''), person_key) END
			WHERE id = $1`,
			x.UserID, claims.Username, claims.DisplayName, claims.Email, claims.PersonKey, fromIDToken); err != nil {
			return err
		}
		sealed := cur.RefreshSealed
		if newRefresh != "" {
			sealed = newSealed
		}
		// A refreshed Entra ID token may carry a new login_hint; a userinfo
		// answer or a token without it keeps the previous one.
		hint := cur.LogoutHint
		if cur.Kind == sessionKindPortal && claims.LoginHint != "" {
			hint = claims.LoginHint
		}
		if _, err := tx.Exec(ctx, `UPDATE sessions SET refresh_token_sealed = $2, last_refresh_at = $3, logout_hint = $4
			WHERE id = $1`, x.ID, sealed, s.now(), hint); err != nil {
			return err
		}
		groups, err := s.sessionGroups(ctx, tx, x.UserID)
		if err != nil {
			return err
		}
		ev := s.newEvent(classAuth, "refresh", outcomeSuccess, sessionActor(cur), requestSource{})
		ev.Target = &auditTarget{Type: "session", ID: x.ID}
		ev.SessionID = x.ID
		ev.Details["groups_count"] = len(groups)
		ev.Details["groups_changed"] = changed
		if err := tx.event(ctx, ev); err != nil {
			return err
		}
		if changed {
			// Grants of all the user's sessions were issued for the old
			// groups (section 5.3).
			return tx.revokeUser(ctx, x.UserID, revokeUserChanged)
		}
		return nil
	})
}

// refreshClaims runs the refresh token grant and returns the fresh claims,
// whether they come from an ID token (not a userinfo answer) and the
// rotated refresh token, if the provider issued one.
func (s *Service) refreshClaims(ctx context.Context, x *sessionRow) (claims idClaims, fromIDToken bool, newRefresh string, err error) {
	claims, newRefresh, err = s.refreshClaimsRaw(ctx, x, &fromIDToken)
	return claims, fromIDToken, newRefresh, err
}

// refreshClaimsRaw is refreshClaims; it sets *fromIDToken when the claims
// come from a refreshed ID token.
func (s *Service) refreshClaimsRaw(ctx context.Context, x *sessionRow, fromIDToken *bool) (idClaims, string, error) {
	p, err := s.loadIdP(ctx, s.db, x.IdpID)
	if errors.Is(err, contracts.ErrNotFound) {
		return idClaims{}, "", errors.New("identity provider deleted")
	}
	if err != nil {
		return idClaims{}, "", errors.Join(errTransient, err)
	}
	if !p.Enabled {
		return idClaims{}, "", errors.New("identity provider disabled")
	}
	if x.Kind == sessionKindAdmin && (p.AdminClientID == nil || len(p.AdminClientSecretSealed) == 0) {
		// The admin client was removed (issue #190): no refresh can
		// succeed again, so the session ends instead of being postponed.
		return idClaims{}, "", errors.New("identity provider has no admin client")
	}
	cl, err := s.providers.get(ctx, p)
	if err != nil {
		return idClaims{}, "", errors.Join(errTransient, err)
	}
	// Unsealing goes through the key provider (PKCS#11); its outage is not
	// a rejection by the identity provider.
	cfg, err := s.oauthConfig(ctx, p, cl, x.Kind == sessionKindAdmin, "")
	if err != nil {
		return idClaims{}, "", errors.Join(errTransient, err)
	}
	rt, err := s.env.Open(ctx, x.RefreshSealed, secretAAD("sessions", x.ID, "refresh_token"))
	if err != nil {
		return idClaims{}, "", errors.Join(errTransient, err)
	}
	octx := oidc.ClientContext(ctx, s.http)
	tok, err := cfg.TokenSource(octx, &oauth2.Token{RefreshToken: string(rt), Expiry: time.Unix(1, 0)}).Token()
	if err != nil {
		if refreshRejected(err) {
			return idClaims{}, "", err
		}
		return idClaims{}, "", errors.Join(errTransient, err)
	}
	var raw map[string]json.RawMessage
	rawID, _ := tok.Extra("id_token").(string)
	if rawID != "" {
		idt, err := cl.verifier(cfg.ClientID, s.now).Verify(octx, rawID)
		if err != nil {
			// Usually a key set that cannot be fetched or has rotated; the
			// session still ends after two refresh intervals.
			return idClaims{}, "", errors.Join(errTransient, err)
		}
		if err := idt.Claims(&raw); err != nil {
			return idClaims{}, "", err
		}
	} else {
		ui, err := cl.provider.UserInfo(octx, oauth2.StaticTokenSource(tok))
		if err != nil {
			return idClaims{}, "", errors.Join(errTransient, err)
		}
		if err := ui.Claims(&raw); err != nil {
			return idClaims{}, "", err
		}
	}
	c := parseClaims(raw, p.Claims)
	*fromIDToken = rawID != ""
	// Only a verified ID token is authoritative for person_key (ADR-0069
	// decision 5, amendment). For Entra ID a userinfo answer never touches
	// the key: Microsoft Graph userinfo carries neither tid nor oid, and any
	// such claims there are not the verified identifiers. An empty key
	// makes RefreshSession keep the stored one.
	if *fromIDToken || p.Type != providerEntra {
		c.PersonKey = personKeyFrom(p, raw)
	}
	if c.Subject != x.Subject {
		return idClaims{}, "", errors.New("subject changed on refresh")
	}
	// A userinfo answer may lack tid; an ID token always carries it, so a
	// missing tid in an ID token fails the check.
	if err := checkTenant(p, c); err != nil && (rawID != "" || c.TenantID != "") {
		return idClaims{}, "", err
	}
	newRefresh := ""
	if tok.RefreshToken != "" && tok.RefreshToken != string(rt) {
		newRefresh = tok.RefreshToken
	}
	if err := s.resolveOverage(ctx, p, &c, tok.AccessToken); err != nil {
		// Graph outages postpone the refresh like an unreachable provider.
		// The provider may already have rotated the refresh token, so the
		// new one is returned for the caller to keep.
		return idClaims{}, newRefresh, errors.Join(errTransient, err)
	}
	return c, newRefresh, nil
}

// postponeWithToken stores a rotated refresh token and schedules the next
// attempt, if the session still holds the token the refresh started with.
func (s *Service) postponeWithToken(ctx context.Context, x *sessionRow, newRefresh string) error {
	sealed, err := s.sealSecret(ctx, "sessions", x.ID, "refresh_token", newRefresh)
	if err != nil {
		return err
	}
	tag, err := s.db.Exec(ctx, `UPDATE sessions SET refresh_token_sealed = $2, next_refresh_at = $3
		WHERE id = $1 AND ended_at IS NULL AND refresh_token_sealed = $4`,
		x.ID, sealed, s.now().Add(refreshRetry), x.RefreshSealed)
	if err == nil && tag.RowsAffected() == 0 {
		// The session ended or another refresh stored a token meanwhile.
		s.log.Debug("identity: rotated refresh token not stored; the session changed", slog.String("session_id", x.ID))
	}
	return err
}

// refreshRejected reports whether the token endpoint rejected the refresh
// (RFC 6749 section 5.2: 400 or 401, for example invalid_grant). Other
// answers, such as 429 or 5xx with or without an error body, are transient.
func refreshRejected(err error) bool {
	var re *oauth2.RetrieveError
	if !errors.As(err, &re) || re.Response == nil {
		return false
	}
	switch re.Response.StatusCode {
	case 400, 401, 403:
		return true
	}
	return false
}
