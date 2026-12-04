package identity

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
)

// maxTokenLifetime is the longest API token expiry (IF-1: at most 365 days).
const maxTokenLifetime = 365 * 24 * time.Hour

// tokenHandlers serves the "API tokens" area of the Admin API: role-scoped,
// expiring tokens for automation, stored as SHA-256 hashes (section 8.2).
type tokenHandlers struct{ s *Service }

var _ contracts.APITokensHandlers = (*tokenHandlers)(nil)

type tokenRow struct {
	ID         string
	Name       string
	Role       string
	ExpiresAt  time.Time
	CreatedAt  time.Time
	CreatedBy  string
	LastUsedAt *time.Time
}

// tokenColumns lists the API token columns; it holds no credential.
const tokenColumns = `id, name, role, expires_at, created_at, created_by, last_used_at` //nolint:gosec // column list

func scanToken(r pgx.Row) (*tokenRow, error) {
	var t tokenRow
	err := r.Scan(&t.ID, &t.Name, &t.Role, &t.ExpiresAt, &t.CreatedAt, &t.CreatedBy, &t.LastUsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, contracts.ErrNotFound
	}
	return &t, err
}

func toAPIToken(t *tokenRow) adminapi.ApiToken {
	out := adminapi.ApiToken{
		Id:        ptr(uuid.MustParse(t.ID)),
		Name:      t.Name,
		Role:      adminapi.ApiTokenRole(t.Role),
		ExpiresAt: t.ExpiresAt.UTC(),
		CreatedAt: ptr(t.CreatedAt.UTC()),
		CreatedBy: ptr(t.CreatedBy),
	}
	if t.LastUsedAt != nil {
		out.LastUsedAt = ptr(t.LastUsedAt.UTC())
	}
	return out
}

func (h *tokenHandlers) ListApiTokens(ctx context.Context, r adminapi.ListApiTokensRequestObject) (adminapi.ListApiTokensResponseObject, error) {
	cur, ok := decodeCursor(r.Params.Cursor)
	if !ok {
		return adminapi.ListApiTokens400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(problemBadRequest(ctx, "invalid cursor")),
		}, nil
	}
	limit := pageLimit(r.Params.Limit)
	sql := `SELECT ` + tokenColumns + ` FROM api_tokens WHERE true`
	var args []any
	arg := func(v any) string { args = append(args, v); return "$" + strconv.Itoa(len(args)) }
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
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*tokenRow, error) { return scanToken(r) })
	if err != nil {
		return nil, err
	}
	out := adminapi.ListApiTokens200JSONResponse{Items: make([]adminapi.ApiToken, 0, len(list))}
	if len(list) > limit {
		list = list[:limit]
		out.NextCursor = encodeCursor(list[limit-1].CreatedAt, list[limit-1].ID)
	}
	for _, t := range list {
		out.Items = append(out.Items, toAPIToken(t))
	}
	return out, nil
}

func (h *tokenHandlers) CreateApiToken(ctx context.Context, r adminapi.CreateApiTokenRequestObject) (adminapi.CreateApiTokenResponseObject, error) {
	b := r.Body
	if b == nil {
		return adminapi.CreateApiToken400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(problemBadRequest(ctx, "missing body")),
		}, nil
	}
	now := h.s.storedNow()
	v := &validationError{}
	name := strings.TrimSpace(b.Name)
	if n := len([]rune(name)); n < 1 || n > 100 {
		v.add("/name", "must have 1 to 100 characters")
	}
	if !validRole(string(b.Role)) {
		v.add("/role", "must be a role of section 5.9")
	}
	if !b.ExpiresAt.After(now) {
		v.add("/expires_at", "must be in the future")
	} else if b.ExpiresAt.Sub(now) > maxTokenLifetime {
		v.add("/expires_at", "must be at most 365 days ahead")
	}
	if !v.empty() {
		return adminapi.CreateApiToken422ApplicationProblemPlusJSONResponse{
			ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(v.problem(ctx)),
		}, nil
	}
	p, _ := principalFrom(ctx)
	token := apiTokenPrefix + newSecret()
	t := &tokenRow{ID: newID(), Name: name, Role: string(b.Role), ExpiresAt: b.ExpiresAt.UTC().Truncate(time.Microsecond), CreatedAt: now, CreatedBy: principalName(p)}
	err := h.s.inTx(ctx, func(tx *txn) error {
		if _, err := tx.Exec(ctx, `INSERT INTO api_tokens (id, name, role, token_sha256, expires_at, created_at, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`, t.ID, t.Name, t.Role, hashSecret(token), t.ExpiresAt, t.CreatedAt, t.CreatedBy); err != nil {
			return err
		}
		ev := h.s.adminEvent(ctx, "create", "api_token", t.ID, t.Name)
		after := toAuditMap(toAPIToken(t))
		after["token"] = redacted
		ev.Details["after"] = after
		return tx.event(ctx, ev)
	})
	if err != nil {
		return nil, err
	}
	api := toAPIToken(t)
	return adminapi.CreateApiToken201JSONResponse{
		Body: adminapi.ApiTokenIssued{
			Id: api.Id, Name: api.Name, Role: adminapi.ApiTokenIssuedRole(api.Role), ExpiresAt: api.ExpiresAt,
			CreatedAt: api.CreatedAt, CreatedBy: api.CreatedBy, LastUsedAt: nil, Token: token,
		},
		Headers: adminapi.CreateApiToken201ResponseHeaders{Location: ptr("/api/admin/v1/api-tokens/" + t.ID)},
	}, nil
}

func (h *tokenHandlers) GetApiToken(ctx context.Context, r adminapi.GetApiTokenRequestObject) (adminapi.GetApiTokenResponseObject, error) {
	t, err := scanToken(h.s.db.QueryRow(ctx, `SELECT `+tokenColumns+` FROM api_tokens WHERE id = $1`, r.Id.String()))
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.GetApiToken404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(problemNotFound(ctx)),
		}, nil
	}
	if err != nil {
		return nil, err
	}
	return adminapi.GetApiToken200JSONResponse(toAPIToken(t)), nil
}

func (h *tokenHandlers) DeleteApiToken(ctx context.Context, r adminapi.DeleteApiTokenRequestObject) (adminapi.DeleteApiTokenResponseObject, error) {
	found := false
	err := h.s.inTx(ctx, func(tx *txn) error {
		t, err := scanToken(tx.QueryRow(ctx, `DELETE FROM api_tokens WHERE id = $1 RETURNING `+tokenColumns, r.Id.String()))
		if errors.Is(err, contracts.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		ev := h.s.adminEvent(ctx, "delete", "api_token", t.ID, t.Name)
		ev.Details["before"] = toAuditMap(toAPIToken(t))
		return tx.event(ctx, ev)
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return adminapi.DeleteApiToken404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(problemNotFound(ctx)),
		}, nil
	}
	return adminapi.DeleteApiToken204Response{}, nil
}
