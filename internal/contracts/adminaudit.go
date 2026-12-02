package contracts

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Admin audit actions (IF-8 class `admin`, api/schema/audit-event.json).
const (
	AdminAuditCreate = "create"
	AdminAuditUpdate = "update"
	AdminAuditDelete = "delete"
	AdminAuditInvoke = "invoke"
)

// ErrNoAdminPrincipal is returned by AppendAdminAudit when ctx carries no
// authenticated principal (PrincipalFromContext). IF-8 allows only the
// actor types `admin` and `api_token` for class `admin`, so an event without
// a principal could never be stored; callers outside an authenticated Admin
// API request audit through another class instead.
var ErrNoAdminPrincipal = errors.New("contracts: admin audit event without an authenticated principal")

// AdminAuditTarget is the IF-8 target of an admin event.
type AdminAuditTarget struct {
	// Type is an IF-8 target type, for example `dataplane`.
	Type string
	// ID is the resource ID.
	ID string
	// Name is the display name, if any.
	Name string
}

// AdminAuditEvent is an Admin API change to be audited (FR-AUD-02). The
// appender fills the rest of the IF-8 event: event ID, time, class `admin`,
// outcome `success`, component `controlplane`, and actor, source and
// request ID from ctx (the authenticated principal of
// PrincipalFromContext, the client address and user agent of the Admin
// API request, the request ID). The actor is always that principal:
// `admin` for an admin_user or break_glass principal, `api_token` for an
// API token. Without a principal AppendAdminAudit returns
// ErrNoAdminPrincipal.
type AdminAuditEvent struct {
	// Action is one of the AdminAudit* constants.
	Action string
	// Target is the changed resource.
	Target AdminAuditTarget
	// Before and After are the API representations of the resource before
	// and after the change, or nil. They hold no secret values (IF-8); the
	// appender drops `etag`, `created_at` and `updated_at` and refuses
	// non-integer numbers.
	Before, After any
	// Details adds event details, for example `operation` and `reason` of
	// an `invoke`, or the names of replaced secrets.
	Details map[string]any
}

// AdminAuditAppender appends an admin audit event inside the caller's
// transaction (FR-AUD-02, ADR-0016, ADR-0020 option "outbox"): the event
// commits or rolls back together with the change it describes. WS1
// implements it over its audit outbox, from which committed events reach
// the audit store (WS9). Workstreams other than WS1 that change state
// through the Admin API (for example WS11's data plane revoke and delete,
// ADR-0049) use it instead of WS1's internal packages.
//
// tx is the caller's open transaction. It is a pgx.Tx, not a pool or a
// connection, so the event cannot be committed on its own while the change
// rolls back. AppendAdminAudit returns the event ID, ErrNoAdminPrincipal
// when ctx has no principal, and an error for an unknown action or an empty
// target type or ID; on any error the caller rolls the transaction back.
// fakes.AdminAudit is an in-memory implementation for consumers' tests.
type AdminAuditAppender interface {
	AppendAdminAudit(ctx context.Context, tx pgx.Tx, ev AdminAuditEvent) (eventID string, err error)
}

// ValidAdminAuditAction reports whether action is one of the AdminAudit*
// constants.
func ValidAdminAuditAction(action string) bool {
	switch action {
	case AdminAuditCreate, AdminAuditUpdate, AdminAuditDelete, AdminAuditInvoke:
		return true
	}
	return false
}
