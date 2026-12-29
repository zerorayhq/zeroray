package identity

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/mergepatch"
)

// roleMappingHandlers serves the "Admin role mappings" area (FR-ADM-02):
// an IdP group grants one of the three administration roles to members who
// log in through the provider's admin client.
type roleMappingHandlers struct{ s *Service }

var _ contracts.AdminRoleMappingsHandlers = (*roleMappingHandlers)(nil)

type roleMappingRow struct {
	ID               string
	IdpID            string
	GroupID          string
	GroupDisplayName string
	Role             string
	CreatedAt        time.Time
	UpdatedAt        time.Time
	Version          int64
}

const roleMappingColumns = `id, idp_id, group_id, group_display_name, role, created_at, updated_at, version`

func scanRoleMapping(r pgx.Row) (*roleMappingRow, error) {
	var m roleMappingRow
	err := r.Scan(&m.ID, &m.IdpID, &m.GroupID, &m.GroupDisplayName, &m.Role, &m.CreatedAt, &m.UpdatedAt, &m.Version)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, contracts.ErrNotFound
	}
	return &m, err
}

func toAPIRoleMapping(m *roleMappingRow) adminapi.AdminRoleMapping {
	return adminapi.AdminRoleMapping{
		Id:               ptr(uuid.MustParse(m.ID)),
		IdpId:            uuid.MustParse(m.IdpID),
		GroupId:          m.GroupID,
		GroupDisplayName: ptr(m.GroupDisplayName),
		Role:             adminapi.AdminRoleMappingRole(m.Role),
		CreatedAt:        ptr(m.CreatedAt.UTC()),
		UpdatedAt:        ptr(m.UpdatedAt.UTC()),
		Etag:             ptr(etag(m.Version)),
	}
}

const (
	maxGroupIDLen          = 256
	maxGroupDisplayNameLen = 200
)

// validateRoleMapping checks a complete mapping and fills an empty display
// name from the shadow group, when the group is known.
func (h *roleMappingHandlers) validateRoleMapping(ctx context.Context, q querier, m *roleMappingRow) (*validationError, error) {
	v := &validationError{}
	m.GroupID = strings.TrimSpace(m.GroupID)
	if n := utf8.RuneCountInString(m.GroupID); n < 1 || n > maxGroupIDLen {
		v.add("/group_id", "must have 1 to 256 characters")
	}
	if utf8.RuneCountInString(m.GroupDisplayName) > maxGroupDisplayNameLen {
		v.add("/group_display_name", "must have at most 200 characters")
	}
	if !validRole(m.Role) {
		v.add("/role", "must be a role of section 5.9")
	}
	if _, err := h.s.loadIdP(ctx, q, m.IdpID); errors.Is(err, contracts.ErrNotFound) {
		v.add("/idp_id", "no such identity provider")
	} else if err != nil {
		return nil, err
	}
	if v.empty() && m.GroupDisplayName == "" {
		var name string
		err := q.QueryRow(ctx, `SELECT display_name FROM groups WHERE idp_id = $1 AND external_id = $2`, m.IdpID, m.GroupID).Scan(&name)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		m.GroupDisplayName = name
	}
	return v, nil
}

func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// keepsSystemAdministrator reports whether some way to log in as System
// Administrator remains when the mapping excluded is gone: another System
// Administrator mapping or an enabled break-glass account (IF-1 delete
// rule).
//
// The caller must hold lockSysAdminMappings, taken before it read the
// mapping, so that two concurrent changes of the last two System
// Administrator mappings cannot both pass this check.
//
// breakGlass is breakGlassEnabled, read by the caller before tx (#409).
func (s *Service) keepsSystemAdministrator(ctx context.Context, tx *txn, excluded string, breakGlass bool) (bool, error) {
	if breakGlass {
		return true, nil
	}
	var others bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM admin_role_mappings WHERE role = $1 AND id <> $2)`,
		RoleSystemAdministrator, excluded).Scan(&others)
	return others, err
}

// sysAdminLockKey is the transaction advisory lock that serializes updates
// and deletes of admin role mappings (IF-1 last System Administrator rule).
const sysAdminLockKey = "zeroray/identity/admin_role_mappings"

// lockSysAdminMappings takes the advisory lock for the rest of tx. Under
// READ COMMITTED every later statement of tx sees what a previous holder
// committed.
func lockSysAdminMappings(ctx context.Context, tx *txn) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, sysAdminLockKey)
	return err
}

const lastSysAdminDetail = "this would leave no way to log in as System Administrator (no other mapping and break-glass disabled)"

func (h *roleMappingHandlers) ListAdminRoleMappings(ctx context.Context, r adminapi.ListAdminRoleMappingsRequestObject) (adminapi.ListAdminRoleMappingsResponseObject, error) {
	cur, ok := decodeCursor(r.Params.Cursor)
	if !ok {
		return adminapi.ListAdminRoleMappings400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(problemBadRequest(ctx, "invalid cursor")),
		}, nil
	}
	limit := pageLimit(r.Params.Limit)
	sql := `SELECT ` + roleMappingColumns + ` FROM admin_role_mappings WHERE true`
	var args []any
	arg := func(v any) string { args = append(args, v); return "$" + strconv.Itoa(len(args)) }
	if r.Params.IdpId != nil {
		sql += ` AND idp_id = ` + arg(r.Params.IdpId.String())
	}
	if r.Params.Role != nil {
		sql += ` AND role = ` + arg(string(*r.Params.Role))
	}
	if cur != nil {
		sql += ` AND (created_at, id) > (` + arg(cur.T) + `, ` + arg(cur.ID) + `)`
	}
	sql += ` ORDER BY created_at, id LIMIT ` + arg(limit+1)
	rows, err := h.s.db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*roleMappingRow, error) { return scanRoleMapping(r) })
	if err != nil {
		return nil, err
	}
	out := adminapi.ListAdminRoleMappings200JSONResponse{Items: make([]adminapi.AdminRoleMapping, 0, len(list))}
	if len(list) > limit {
		list = list[:limit]
		out.NextCursor = encodeCursor(list[limit-1].CreatedAt, list[limit-1].ID)
	}
	for _, m := range list {
		out.Items = append(out.Items, toAPIRoleMapping(m))
	}
	return out, nil
}

func (h *roleMappingHandlers) CreateAdminRoleMapping(ctx context.Context, r adminapi.CreateAdminRoleMappingRequestObject) (adminapi.CreateAdminRoleMappingResponseObject, error) {
	b := r.Body
	if b == nil {
		return adminapi.CreateAdminRoleMapping400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(problemBadRequest(ctx, "missing body")),
		}, nil
	}
	now := h.s.storedNow()
	m := &roleMappingRow{ID: newID(), IdpID: b.IdpId.String(), GroupID: b.GroupId, Role: string(b.Role), CreatedAt: now, UpdatedAt: now, Version: 1}
	if b.GroupDisplayName != nil {
		m.GroupDisplayName = strings.TrimSpace(*b.GroupDisplayName)
	}
	var resp adminapi.CreateAdminRoleMappingResponseObject
	err := h.s.inTx(ctx, func(tx *txn) error {
		v, err := h.validateRoleMapping(ctx, tx, m)
		if err != nil {
			return err
		}
		if !v.empty() {
			resp = adminapi.CreateAdminRoleMapping422ApplicationProblemPlusJSONResponse{
				ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(v.problem(ctx)),
			}
			return nil
		}
		tag, err := tx.Exec(ctx, `INSERT INTO admin_role_mappings (id, idp_id, group_id, group_display_name, role, created_at,
			updated_at, version) VALUES ($1, $2, $3, $4, $5, $6, $6, 1) ON CONFLICT (idp_id, group_id, role) DO NOTHING`,
			m.ID, m.IdpID, m.GroupID, m.GroupDisplayName, m.Role, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			resp = adminapi.CreateAdminRoleMapping409ApplicationProblemPlusJSONResponse{
				ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(problemConflict(ctx, "this group already maps to this role")),
			}
			return nil
		}
		ev := h.s.adminEvent(ctx, "create", "admin_role_mapping", m.ID, m.GroupID)
		ev.Details["after"] = toAuditMap(toAPIRoleMapping(m))
		return tx.event(ctx, ev)
	})
	if err != nil {
		return nil, err
	}
	if resp != nil {
		return resp, nil
	}
	return adminapi.CreateAdminRoleMapping201JSONResponse{
		Body: toAPIRoleMapping(m),
		Headers: adminapi.CreateAdminRoleMapping201ResponseHeaders{
			ETag: ptr(etag(m.Version)), Location: ptr("/api/admin/v1/admin-role-mappings/" + m.ID),
		},
	}, nil
}

func (h *roleMappingHandlers) GetAdminRoleMapping(ctx context.Context, r adminapi.GetAdminRoleMappingRequestObject) (adminapi.GetAdminRoleMappingResponseObject, error) {
	m, err := scanRoleMapping(h.s.db.QueryRow(ctx, `SELECT `+roleMappingColumns+` FROM admin_role_mappings WHERE id = $1`, r.Id.String()))
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.GetAdminRoleMapping404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(problemNotFound(ctx)),
		}, nil
	}
	if err != nil {
		return nil, err
	}
	return adminapi.GetAdminRoleMapping200JSONResponse{
		Body: toAPIRoleMapping(m), Headers: adminapi.GetAdminRoleMapping200ResponseHeaders{ETag: ptr(etag(m.Version))},
	}, nil
}

func (h *roleMappingHandlers) UpdateAdminRoleMapping(ctx context.Context, r adminapi.UpdateAdminRoleMappingRequestObject) (adminapi.UpdateAdminRoleMappingResponseObject, error) {
	if strings.TrimSpace(r.Params.IfMatch) == "" {
		return adminapi.UpdateAdminRoleMapping428ApplicationProblemPlusJSONResponse{
			PreconditionRequiredApplicationProblemPlusJSONResponse: adminapi.PreconditionRequiredApplicationProblemPlusJSONResponse(problemPreconditionRequired(ctx)),
		}, nil
	}
	b := r.Body
	if b == nil {
		return adminapi.UpdateAdminRoleMapping400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(problemBadRequest(ctx, "missing body")),
		}, nil
	}
	var (
		resp   adminapi.UpdateAdminRoleMappingResponseObject
		result *roleMappingRow
	)
	// Read before the transaction, which must not wait for a second pool
	// connection (#409).
	breakGlass := h.s.breakGlassEnabled(ctx)
	err := h.s.inTx(ctx, func(tx *txn) error {
		if err := lockSysAdminMappings(ctx, tx); err != nil {
			return err
		}
		cur, err := scanRoleMapping(tx.QueryRow(ctx, `SELECT `+roleMappingColumns+` FROM admin_role_mappings WHERE id = $1 FOR UPDATE`, r.Id.String()))
		if errors.Is(err, contracts.ErrNotFound) {
			resp = adminapi.UpdateAdminRoleMapping404ApplicationProblemPlusJSONResponse{
				NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(problemNotFound(ctx)),
			}
			return nil
		}
		if err != nil {
			return err
		}
		if !matchETag(r.Params.IfMatch, cur.Version) {
			resp = adminapi.UpdateAdminRoleMapping412ApplicationProblemPlusJSONResponse{
				PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(problemPreconditionFailed(ctx)),
			}
			return nil
		}
		m := *cur
		if b.IdpId != nil {
			m.IdpID = b.IdpId.String()
		}
		if b.GroupId != nil {
			m.GroupID = *b.GroupId
		}
		if b.GroupDisplayName.IsSpecified() {
			// null clears the name like an empty string; it is filled
			// again from the group (RFC 7396, issue #190).
			m.GroupDisplayName = ""
			if n := mergepatch.Get(b.GroupDisplayName); n != nil {
				m.GroupDisplayName = strings.TrimSpace(*n)
			}
		} else if b.IdpId != nil || b.GroupId != nil {
			m.GroupDisplayName = "" // refilled from the new group
		}
		if b.Role != nil {
			m.Role = string(*b.Role)
		}
		v, err := h.validateRoleMapping(ctx, tx, &m)
		if err != nil {
			return err
		}
		if !v.empty() {
			resp = adminapi.UpdateAdminRoleMapping422ApplicationProblemPlusJSONResponse{
				ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(v.problem(ctx)),
			}
			return nil
		}
		if cur.Role == RoleSystemAdministrator && (m.Role != cur.Role || m.IdpID != cur.IdpID || m.GroupID != cur.GroupID) {
			ok, err := h.s.keepsSystemAdministrator(ctx, tx, cur.ID, breakGlass)
			if err != nil {
				return err
			}
			if !ok {
				resp = adminapi.UpdateAdminRoleMapping409ApplicationProblemPlusJSONResponse{
					ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(problemConflict(ctx, lastSysAdminDetail)),
				}
				return nil
			}
		}
		m.UpdatedAt, m.Version = h.s.storedNow(), cur.Version+1
		_, err = tx.Exec(ctx, `UPDATE admin_role_mappings SET idp_id = $2, group_id = $3, group_display_name = $4, role = $5,
			updated_at = $6, version = $7 WHERE id = $1`, m.ID, m.IdpID, m.GroupID, m.GroupDisplayName, m.Role, m.UpdatedAt, m.Version)
		if isUniqueViolation(err) {
			resp = adminapi.UpdateAdminRoleMapping409ApplicationProblemPlusJSONResponse{
				ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(problemConflict(ctx, "this group already maps to this role")),
			}
			return errRollback
		}
		if err != nil {
			return err
		}
		ev := h.s.adminEvent(ctx, "update", "admin_role_mapping", m.ID, m.GroupID)
		ev.Details["before"], ev.Details["after"] = toAuditMap(toAPIRoleMapping(cur)), toAuditMap(toAPIRoleMapping(&m))
		ev.Details["etag_before"], ev.Details["etag_after"] = etag(cur.Version), etag(m.Version)
		result = &m
		return tx.event(ctx, ev)
	})
	if err != nil && !errors.Is(err, errRollback) {
		return nil, err
	}
	if resp != nil {
		return resp, nil
	}
	return adminapi.UpdateAdminRoleMapping200JSONResponse{
		Body: toAPIRoleMapping(result), Headers: adminapi.UpdateAdminRoleMapping200ResponseHeaders{ETag: ptr(etag(result.Version))},
	}, nil
}

// errRollback aborts a transaction whose failed statement already decided
// the response.
var errRollback = errors.New("identity: rolled back")

func (h *roleMappingHandlers) DeleteAdminRoleMapping(ctx context.Context, r adminapi.DeleteAdminRoleMappingRequestObject) (adminapi.DeleteAdminRoleMappingResponseObject, error) {
	if strings.TrimSpace(r.Params.IfMatch) == "" {
		return adminapi.DeleteAdminRoleMapping428ApplicationProblemPlusJSONResponse{
			PreconditionRequiredApplicationProblemPlusJSONResponse: adminapi.PreconditionRequiredApplicationProblemPlusJSONResponse(problemPreconditionRequired(ctx)),
		}, nil
	}
	var resp adminapi.DeleteAdminRoleMappingResponseObject
	// Read before the transaction, which must not wait for a second pool
	// connection (#409).
	breakGlass := h.s.breakGlassEnabled(ctx)
	err := h.s.inTx(ctx, func(tx *txn) error {
		if err := lockSysAdminMappings(ctx, tx); err != nil {
			return err
		}
		cur, err := scanRoleMapping(tx.QueryRow(ctx, `SELECT `+roleMappingColumns+` FROM admin_role_mappings WHERE id = $1 FOR UPDATE`, r.Id.String()))
		if errors.Is(err, contracts.ErrNotFound) {
			resp = adminapi.DeleteAdminRoleMapping404ApplicationProblemPlusJSONResponse{
				NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(problemNotFound(ctx)),
			}
			return nil
		}
		if err != nil {
			return err
		}
		if !matchETag(r.Params.IfMatch, cur.Version) {
			resp = adminapi.DeleteAdminRoleMapping412ApplicationProblemPlusJSONResponse{
				PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(problemPreconditionFailed(ctx)),
			}
			return nil
		}
		if cur.Role == RoleSystemAdministrator {
			ok, err := h.s.keepsSystemAdministrator(ctx, tx, cur.ID, breakGlass)
			if err != nil {
				return err
			}
			if !ok {
				resp = adminapi.DeleteAdminRoleMapping409ApplicationProblemPlusJSONResponse{
					ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(problemConflict(ctx, lastSysAdminDetail)),
				}
				return nil
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM admin_role_mappings WHERE id = $1`, cur.ID); err != nil {
			return err
		}
		ev := h.s.adminEvent(ctx, "delete", "admin_role_mapping", cur.ID, cur.GroupID)
		ev.Details["before"] = toAuditMap(toAPIRoleMapping(cur))
		return tx.event(ctx, ev)
	})
	if err != nil {
		return nil, err
	}
	if resp != nil {
		return resp, nil
	}
	return adminapi.DeleteAdminRoleMapping204Response{}, nil
}
