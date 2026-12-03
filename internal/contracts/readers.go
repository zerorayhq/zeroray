package contracts

import (
	"context"
	"errors"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// ErrNotFound is returned by readers for an unknown ID.
var ErrNotFound = errors.New("contracts: not found")

// Page is one page of a cursor-paginated list (section 6.1). An empty
// NextCursor marks the last page.
type Page[T any] struct {
	Items      []T
	NextCursor string
}

// ListOptions selects a page.
type ListOptions struct {
	Cursor string
	Limit  int
}

// The readers below give read access to tables another workstream owns
// (section 7.1). The owner implements them over its tables; readers return
// the Admin API representation, which already omits secret values.

// ApplicationReader reads applications (WS1, table applications).
type ApplicationReader interface {
	GetApplication(ctx context.Context, id string) (adminapi.Application, error)
	ListApplications(ctx context.Context, opts ListOptions) (Page[adminapi.Application], error)
}

// IdentityReader reads identity providers (WS2, table identity_providers).
// The Admin API has no user or group resources; the person identity of a
// users record is read through UserReader (person.go, issue #137). Other
// reads of users and groups will be added with the resources that need
// them (contract change).
type IdentityReader interface {
	GetIdentityProvider(ctx context.Context, id string) (adminapi.IdentityProvider, error)
	ListIdentityProviders(ctx context.Context, opts ListOptions) (Page[adminapi.IdentityProvider], error)
}

// SessionReader reads user sessions (WS2, table sessions).
//
// SessionByTokenHash finds the session whose token has the given SHA-256,
// which WS2 stores as the hashed session ID (section 7.1). WS3 uses it to
// bind a decision to the session of the presented token without keeping a
// copy of the token or its hash (issue #51). It returns ErrNotFound for an
// unknown hash and returns ended sessions too, with ended_at set, so the
// caller can tell an ended session from an unknown one.
//
// SessionTokenHash is the reverse: the SHA-256 of the session token of a
// session ID, so WS3 can revoke the grants of a session by its token hash
// without a table of its own. It returns ErrNotFound for an unknown ID.
type SessionReader interface {
	GetSession(ctx context.Context, id string) (adminapi.Session, error)
	SessionByTokenHash(ctx context.Context, tokenSHA256 [32]byte) (adminapi.Session, error)
	SessionTokenHash(ctx context.Context, sessionID string) ([32]byte, error)
}

// PolicyReader reads policies and their current version (WS3, tables
// policies, policy_versions).
type PolicyReader interface {
	GetPolicy(ctx context.Context, id string) (adminapi.Policy, error)
}

// RayReader reads ray groups and rays (WS1, tables
// ray_groups, rays).
type RayReader interface {
	GetRayGroup(ctx context.Context, id string) (adminapi.RayGroup, error)
	ListRayGroups(ctx context.Context, opts ListOptions) (Page[adminapi.RayGroup], error)
	GetRay(ctx context.Context, id string) (adminapi.Ray, error)
}

// CertificateReader reads server certificates (WS11, table certificates).
type CertificateReader interface {
	GetCertificate(ctx context.Context, id string) (adminapi.Certificate, error)
	ListCertificates(ctx context.Context, opts ListOptions) (Page[adminapi.Certificate], error)
}

// SettingsReader reads system settings (WS1, table settings).
type SettingsReader interface {
	GetSettings(ctx context.Context) (adminapi.Settings, error)
}
