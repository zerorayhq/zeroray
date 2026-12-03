package identity

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// Administration roles of section 5.9, verbatim (ADR-0005 decision 3).
// Access Approver is the fourth role of time-limited access requests
// (priority L, FR-ADM-05, ADR-0069 decision 5); it is assigned like the
// others, by IdP group mapping or role-scoped API token.
const (
	RoleSystemAdministrator = "System Administrator"
	RolePolicyAdministrator = "Policy Administrator"
	RoleAuditor             = "Auditor"
	RoleAccessApprover      = "Access Approver"
)

// allRoles lists the roles in the order of section 5.9.
var allRoles = []string{RoleSystemAdministrator, RolePolicyAdministrator, RoleAuditor, RoleAccessApprover}

func validRole(r string) bool {
	for _, x := range allRoles {
		if r == x {
			return true
		}
	}
	return false
}

// Principal types (IF-1 Principal.type).
const (
	PrincipalAdminUser  = string(adminapi.PrincipalTypeAdminUser)
	PrincipalBreakGlass = string(adminapi.PrincipalTypeBreakGlass)
	PrincipalAPIToken   = string(adminapi.PrincipalTypeApiToken)
)

// breakGlassName is the display name of the break-glass principal.
const breakGlassName = "break-glass"

// principalActor is the principal as an IF-8 actor.
func principalActor(p contracts.Principal) auditActor {
	if string(p.Type) == PrincipalAPIToken {
		return auditActor{Type: actorToken, ID: p.ID, Name: p.Name}
	}
	return auditActor{Type: actorAdmin, ID: p.ID, Name: p.Name, IdP: p.IdpID}
}

// principalName is how the principal appears in created_by fields.
func principalName(p contracts.Principal) string {
	if p.Name != "" {
		return p.Name
	}
	if p.ID != "" {
		return p.ID
	}
	return "unknown"
}

// principalFrom returns the caller that WS1's middleware stored with
// contracts.WithPrincipal.
func principalFrom(ctx context.Context) (contracts.Principal, bool) {
	return contracts.PrincipalFromContext(ctx)
}

// adminSource is the client context that WS1's middleware stored with
// contracts.WithRequestSource.
func adminSource(ctx context.Context) requestSource {
	src, _ := contracts.RequestSourceFromContext(ctx)
	return requestSource(src)
}

// Authenticator authenticates Admin API callers. WS1's middleware calls it
// for every request, enforces the role matrix and stores the result with
// contracts.WithPrincipal.
type Authenticator struct{ s *Service }

// errUnauthenticated is the only error a caller sees for a bad credential.
var errUnauthenticated = problem.New(problem.KindUnauthenticated, "invalid or expired credentials")

// lastUsedGranularity limits last_used_at writes for API tokens.
const lastUsedGranularity = time.Minute

// AuthenticateBearer checks an `Authorization: Bearer` value: an API token
// (role-scoped, expiring, stored hashed; section 6.1) or, when configured,
// the break-glass bootstrap token. Every break-glass use and every failed
// attempt is audited.
func (a *Authenticator) AuthenticateBearer(ctx context.Context, token string, src contracts.RequestSource) (contracts.Principal, error) {
	s := a.s
	rs := requestSource(src)
	// Only failed attempts count towards the limit (section 8.3), so
	// automation with a valid token is never throttled here.
	failKey := "bearer-failure/" + src.ClientIP
	if s.limiter.limited(failKey) {
		return contracts.Principal{}, problem.New(problem.KindTooManyRequests, "too many failed authentication attempts")
	}
	if s.breakGlassHash != nil && equalHash(hashSecret(token), s.breakGlassHash) {
		p := contracts.Principal{
			Type:  adminapi.PrincipalTypeBreakGlass,
			ID:    s.breakGlassID,
			Name:  breakGlassName,
			Roles: []adminapi.PrincipalRoles{adminapi.PrincipalRolesSystemAdministrator},
		}
		ev := s.newEvent(classAuth, "login", outcomeSuccess, principalActor(p), rs)
		ev.Details["method"] = "break_glass_token"
		if err := s.inTx(ctx, func(tx *txn) error { return tx.event(ctx, ev) }); err != nil {
			// A break-glass use that cannot be audited is refused.
			return contracts.Principal{}, err
		}
		return p, nil
	}
	if strings.HasPrefix(token, apiTokenPrefix) {
		var (
			p        contracts.Principal
			role     string
			expires  time.Time
			lastUsed *time.Time
		)
		err := s.db.QueryRow(ctx, `SELECT id, name, role, expires_at, last_used_at FROM api_tokens WHERE token_sha256 = $1`,
			hashSecret(token)).Scan(&p.ID, &p.Name, &role, &expires, &lastUsed)
		now := s.now()
		if err == nil && now.Before(expires) {
			p.Type, p.Roles = adminapi.PrincipalTypeApiToken, []adminapi.PrincipalRoles{adminapi.PrincipalRoles(role)}
			if lastUsed == nil || now.Sub(*lastUsed) >= lastUsedGranularity {
				if _, err := s.db.Exec(ctx, `UPDATE api_tokens SET last_used_at = $2 WHERE id = $1`, p.ID, now); err != nil {
					return contracts.Principal{}, err
				}
			}
			return p, nil
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return contracts.Principal{}, err
		}
	}
	s.limiter.allow(failKey)
	ev := s.newEvent(classAuth, "login", outcomeFailure, auditActor{Type: actorAdmin, ID: "unknown"}, rs)
	ev.Details["reason"] = "invalid_bearer_token"
	if err := s.inTx(ctx, func(tx *txn) error { return tx.event(ctx, ev) }); err != nil {
		return contracts.Principal{}, err
	}
	return contracts.Principal{}, errUnauthenticated
}
