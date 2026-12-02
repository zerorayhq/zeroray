package identity

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	openapi_types "github.com/oapi-codegen/runtime/types"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
)

// sessionHandlers serves the "Sessions" area of the Admin API (FR-IDN-07).
type sessionHandlers struct{ s *Service }

var _ contracts.SessionsHandlers = (*sessionHandlers)(nil)

// toAPISession converts a session for the Admin API. The session token is
// never part of it. Live grants per application are owned by WS3, so
// applications is empty until a reader for them exists.
func toAPISession(x *sessionRow) adminapi.Session {
	out := adminapi.Session{
		Id:            uuid.MustParse(x.ID),
		IdpId:         uuid.MustParse(x.IdpID),
		Amr:           ptr(append([]string{}, x.AMR...)),
		CreatedAt:     x.CreatedAt.UTC(),
		LastSeenAt:    x.LastSeenAt.UTC(),
		IdleExpiresAt: ptr(x.IdleExpiresAt.UTC()),
		ExpiresAt:     x.ExpiresAt.UTC(),
		Applications:  &[]adminapi.ResourceId{},
		User: adminapi.UserRef{
			Id:      uuid.MustParse(x.UserID),
			IdpId:   uuid.MustParse(x.IdpID),
			Subject: x.Subject,
		},
	}
	if x.ClientIP != "" {
		out.ClientIp = ptr(x.ClientIP)
	}
	if x.UserAgent != "" {
		out.UserAgent = ptr(x.UserAgent)
	}
	if x.DisplayName != "" {
		out.User.DisplayName = ptr(x.DisplayName)
	}
	if x.Email != "" {
		out.User.Email = ptr(openapi_types.Email(x.Email))
	}
	if x.EndedAt != nil {
		out.EndedAt = ptr(x.EndedAt.UTC())
		out.EndedReason = ptr(adminapi.SessionEndedReason(*x.EndedReason))
	}
	return out
}

func (h *sessionHandlers) ListSessions(ctx context.Context, r adminapi.ListSessionsRequestObject) (adminapi.ListSessionsResponseObject, error) {
	cur, ok := decodeCursor(r.Params.Cursor)
	if !ok {
		return adminapi.ListSessions400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(problemBadRequest(ctx, "invalid cursor")),
		}, nil
	}
	limit := pageLimit(r.Params.Limit)
	sql := `SELECT ` + sessionColumns + ` FROM sessions s JOIN users u ON u.id = s.user_id WHERE true`
	var args []any
	arg := func(v any) string { args = append(args, v); return "$" + strconv.Itoa(len(args)) }
	if r.Params.Active != nil {
		if *r.Params.Active {
			sql += ` AND s.ended_at IS NULL`
		} else {
			sql += ` AND s.ended_at IS NOT NULL`
		}
	}
	if r.Params.UserId != nil {
		sql += ` AND s.user_id = ` + arg(r.Params.UserId.String())
	}
	if r.Params.IdpId != nil {
		sql += ` AND s.idp_id = ` + arg(r.Params.IdpId.String())
	}
	if cur != nil {
		sql += ` AND (s.created_at, s.id) < (` + arg(cur.T) + `, ` + arg(cur.ID) + `)`
	}
	sql += ` ORDER BY s.created_at DESC, s.id DESC LIMIT ` + arg(limit+1)
	rows, err := h.s.db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*sessionRow, error) { return scanSession(r) })
	if err != nil {
		return nil, err
	}
	out := adminapi.ListSessions200JSONResponse{Items: make([]adminapi.Session, 0, len(list))}
	if len(list) > limit {
		list = list[:limit]
		out.NextCursor = encodeCursor(list[limit-1].CreatedAt, list[limit-1].ID)
	}
	for _, x := range list {
		out.Items = append(out.Items, toAPISession(x))
	}
	return out, nil
}

func (h *sessionHandlers) GetSession(ctx context.Context, r adminapi.GetSessionRequestObject) (adminapi.GetSessionResponseObject, error) {
	x, err := h.s.loadSession(ctx, h.s.db, r.Id.String())
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.GetSession404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(problemNotFound(ctx)),
		}, nil
	}
	if err != nil {
		return nil, err
	}
	return adminapi.GetSession200JSONResponse(toAPISession(x)), nil
}

func (h *sessionHandlers) TerminateSession(ctx context.Context, r adminapi.TerminateSessionRequestObject) (adminapi.TerminateSessionResponseObject, error) {
	note := ""
	if r.Body != nil && r.Body.Reason != nil {
		note = *r.Body.Reason
	}
	p, _ := principalFrom(ctx)
	by := principalActor(p)
	id := r.Id.String()
	var out *sessionRow
	err := h.s.inTx(ctx, func(tx *txn) error {
		x, err := scanSession(tx.QueryRow(ctx, `SELECT `+sessionColumns+` FROM sessions s JOIN users u ON u.id = s.user_id
			WHERE s.id = $1 FOR UPDATE OF s`, id))
		if err != nil {
			return err
		}
		out = x
		ev := h.s.adminEvent(ctx, "invoke", "session", id, "")
		ev.Details["operation"] = "terminate"
		if note != "" {
			ev.Details["reason"] = truncate(note, 500)
		}
		if err := tx.event(ctx, ev); err != nil {
			return err
		}
		if x.EndedAt != nil {
			return nil // idempotent
		}
		return h.s.endSessionTx(ctx, tx, x, endTerminated, endInfo{src: adminSource(ctx), by: &by, note: note})
	})
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.TerminateSession404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(problemNotFound(ctx)),
		}, nil
	}
	if err != nil {
		return nil, err
	}
	return adminapi.TerminateSession200JSONResponse(toAPISession(out)), nil
}

// sessionReader implements contracts.SessionReader.
type sessionReader struct{ s *Service }

func (r *sessionReader) GetSession(ctx context.Context, id string) (adminapi.Session, error) {
	if !validResourceID(id) {
		return adminapi.Session{}, contracts.ErrNotFound
	}
	x, err := r.s.loadSession(ctx, r.s.db, id)
	if err != nil {
		return adminapi.Session{}, err
	}
	return toAPISession(x), nil
}

// SessionByTokenHash finds a portal session by the SHA-256 of its token,
// ended sessions included (issue #51).
func (r *sessionReader) SessionByTokenHash(ctx context.Context, tokenSHA256 [32]byte) (adminapi.Session, error) {
	x, err := scanSession(r.s.db.QueryRow(ctx, `SELECT `+sessionColumns+` FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_sha256 = $1 AND s.kind = '`+sessionKindPortal+`'`, tokenSHA256[:]))
	if err != nil {
		return adminapi.Session{}, err
	}
	return toAPISession(x), nil
}

// SessionTokenHash returns the SHA-256 of a session's token (issue #51).
func (r *sessionReader) SessionTokenHash(ctx context.Context, sessionID string) ([32]byte, error) {
	var out [32]byte
	if !validResourceID(sessionID) {
		return out, contracts.ErrNotFound
	}
	var h []byte
	err := r.s.db.QueryRow(ctx, `SELECT token_sha256 FROM sessions WHERE id = $1`, sessionID).Scan(&h)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, contracts.ErrNotFound
	}
	if err != nil {
		return out, err
	}
	if len(h) != len(out) {
		return out, fmt.Errorf("identity: session %s has a malformed token hash", sessionID)
	}
	copy(out[:], h)
	return out, nil
}

// sessionTerminator implements contracts.SessionTerminator.
type sessionTerminator struct{ s *Service }

func (t *sessionTerminator) TerminateUserSessions(ctx context.Context, userID, reason string) error {
	if !validResourceID(userID) {
		return contracts.ErrNotFound
	}
	return t.s.terminateUserSessions(ctx, userID, reason)
}
