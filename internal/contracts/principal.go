package contracts

import (
	"context"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// Principal is the authenticated caller of an Admin API request (section
// 5.9, IF-1 Principal). WS2 authenticates the request, WS1's RBAC middleware
// stores the principal with WithPrincipal, and the handlers of every
// workstream read it with PrincipalFromContext for created_by and
// updated_by values and for the IF-8 audit actor (issue #51).
type Principal struct {
	// Type is admin_user, break_glass or api_token.
	Type adminapi.PrincipalType
	// ID is the user ID, or the API token ID for type api_token.
	ID string
	// Name is the value written to created_by and the audit actor name:
	// the email address if known, else the display name, else ID.
	Name string
	// IdpID is the identity provider of an admin_user, empty otherwise.
	IdpID string
	// SessionID is the admin session, empty for API tokens.
	SessionID string
	// Roles are the effective administration roles.
	Roles []adminapi.PrincipalRoles
}

// HasRole reports whether the principal holds role.
func (p Principal) HasRole(role adminapi.PrincipalRoles) bool {
	for _, r := range p.Roles {
		if r == role {
			return true
		}
	}
	return false
}

type principalKey struct{}

// WithPrincipal returns a copy of ctx that carries p.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// PrincipalFromContext returns the principal stored by WithPrincipal. It
// reports false for public operations and for contexts outside an Admin API
// request.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}
