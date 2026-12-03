package audit

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

const (
	defaultLimit = 50
	maxLimit     = 200
)

// ListAuditEvents serves GET /audit-events (IF-1): a page of events, newest
// first in chain order, filtered as the contract defines (FR-AUD-01).
// Events are returned exactly as stored and hashed, so a client can
// recompute every hash from the response.
func (s *Store) ListAuditEvents(ctx context.Context, req adminapi.ListAuditEventsRequestObject) (adminapi.ListAuditEventsResponseObject, error) {
	q, args, limit, bad := listQuery(req.Params)
	if bad != nil {
		return bad, nil
	}
	// QueryExecModeExec plans every page with its actual filter values.
	// With pgx's default statement cache PostgreSQL switches a repeated
	// statement to a generic plan after five executions; for this query the
	// generic plan walks the primary key backwards and filters, which reads
	// the whole table on the last page of a time window instead of the
	// (class, action, time, seq) index range (ADR-0067 decision 7).
	rows, err := s.pool.Query(ctx, q, append([]any{pgx.QueryExecModeExec}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("audit: list: %w", err)
	}
	defer rows.Close()
	var events []string
	var lastSeq int64
	more := false
	for rows.Next() {
		if len(events) == limit {
			more = true
			break
		}
		var seq int64
		var ev string
		if err := rows.Scan(&seq, &ev); err != nil {
			return nil, fmt.Errorf("audit: list: %w", err)
		}
		events = append(events, ev)
		lastSeq = seq
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: list: %w", err)
	}
	var b bytes.Buffer
	b.WriteString(`{"items":[`)
	b.WriteString(strings.Join(events, ","))
	b.WriteString(`],"next_cursor":`)
	if more {
		b.WriteString(strconv.Quote(encodeCursor(lastSeq)))
	} else {
		b.WriteString("null")
	}
	b.WriteString("}")
	return rawJSON(b.Bytes()), nil
}

// listQuery builds the SQL of one GET /audit-events page from the request
// parameters, or returns a 400 response for an invalid parameter.
func listQuery(p adminapi.ListAuditEventsParams) (q string, args []any, limit int, bad adminapi.ListAuditEventsResponseObject) {
	limit = defaultLimit
	if p.Limit != nil {
		if *p.Limit < 1 || *p.Limit > maxLimit {
			return "", nil, 0, listBadRequest("/limit", fmt.Sprintf("must be between 1 and %d", maxLimit))
		}
		limit = *p.Limit
	}
	var where []string
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if p.Cursor != nil {
		before, ok := decodeCursor(*p.Cursor)
		if !ok {
			return "", nil, 0, listBadRequest("/cursor", "not a cursor returned by this endpoint")
		}
		add("seq < $%d", before)
	}
	if p.Class != nil {
		switch c := string(*p.Class); c {
		case ClassAccess, ClassAuth, ClassAdmin, ClassSystem:
			add("class = $%d", c)
		default:
			return "", nil, 0, listBadRequest("/class", "must be access, auth, admin or system")
		}
	}
	if p.Action != nil {
		add("action = $%d", *p.Action)
	}
	if p.Outcome != nil {
		add("outcome = $%d", *p.Outcome)
	}
	if p.ActorId != nil {
		if n := utf8.RuneCountInString(*p.ActorId); n < 1 || n > 256 {
			return "", nil, 0, listBadRequest("/actor_id", "must be 1 to 256 characters")
		}
		add("actor_id = $%d", *p.ActorId)
	}
	if p.TargetId != nil {
		if n := utf8.RuneCountInString(*p.TargetId); n < 1 || n > 256 {
			return "", nil, 0, listBadRequest("/target_id", "must be 1 to 256 characters")
		}
		add("target_id = $%d", *p.TargetId)
	}
	if p.SessionId != nil {
		add("session_id = $%d", p.SessionId.String())
	}
	if p.From != nil {
		add("time >= $%d", *p.From)
	}
	if p.To != nil {
		add("time < $%d", *p.To)
	}
	q = "SELECT seq, event FROM audit_events"
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	// One row more than the page tells whether a next page exists.
	q += fmt.Sprintf(" ORDER BY seq DESC LIMIT %d", limit+1)
	return q, args, limit, nil
}

// GetAuditEvent serves GET /audit-events/{id} (IF-1).
func (s *Store) GetAuditEvent(ctx context.Context, req adminapi.GetAuditEventRequestObject) (adminapi.GetAuditEventResponseObject, error) {
	var ev string
	err := s.pool.QueryRow(ctx, "SELECT event FROM audit_events WHERE id = $1", req.Id.String()).Scan(&ev)
	if errors.Is(err, pgx.ErrNoRows) {
		return adminapi.GetAuditEvent404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(
				problemBody(problem.KindNotFound, "No audit event with this ID.", nil)),
		}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("audit: get: %w", err)
	}
	return rawJSON(ev), nil
}

// rawJSON is a 200 response whose body is stored canonical JSON, written
// without re-encoding: decoding into adminapi.AuditEvent and encoding again
// would rewrite time (Go drops trailing zero milliseconds) and break the
// hash a client recomputes.
type rawJSON []byte

func (r rawJSON) write(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(r)
	return err
}

// VisitListAuditEventsResponse implements adminapi.ListAuditEventsResponseObject.
func (r rawJSON) VisitListAuditEventsResponse(w http.ResponseWriter) error { return r.write(w) }

// VisitGetAuditEventResponse implements adminapi.GetAuditEventResponseObject.
func (r rawJSON) VisitGetAuditEventResponse(w http.ResponseWriter) error { return r.write(w) }

func listBadRequest(pointer, detail string) adminapi.ListAuditEventsResponseObject {
	return adminapi.ListAuditEvents400ApplicationProblemPlusJSONResponse{
		BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
			problemBody(problem.KindInvalidArgument, "Invalid query parameter.", []fieldError{{pointer, detail}})),
	}
}

type fieldError struct{ pointer, detail string }

// problemBody builds RFC 9457 problem details in the shape of the platform
// error model (ADR-0006 item 7).
func problemBody(k problem.Kind, detail string, fields []fieldError) adminapi.Problem {
	code := string(k)
	p := adminapi.Problem{
		Type:   "urn:zeroray:problem:" + k.TypeName(),
		Title:  k.Title(),
		Status: k.HTTPStatus(),
		Detail: &detail,
		Code:   &code,
	}
	if len(fields) > 0 {
		errs := make([]struct {
			Detail  string `json:"detail"`
			Pointer string `json:"pointer"`
		}, len(fields))
		for i, f := range fields {
			errs[i].Detail, errs[i].Pointer = f.detail, f.pointer
		}
		p.Errors = &errs
	}
	return p
}

// Cursors are opaque to clients: base64url of {"before":<seq>}.
type cursor struct {
	Before int64 `json:"before"`
}

func encodeCursor(seq int64) string {
	b, _ := json.Marshal(cursor{Before: seq}) // cannot fail
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (int64, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return 0, false
	}
	var c cursor
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil || c.Before < 1 {
		return 0, false
	}
	return c.Before, true
}

// VerifyAuditChain serves GET /audit-events:verify (IF-1): Verify between
// the optional time bounds (ADR-0033).
func (s *Store) VerifyAuditChain(ctx context.Context, req adminapi.VerifyAuditChainRequestObject) (adminapi.VerifyAuditChainResponseObject, error) {
	if f, t := req.Params.From, req.Params.To; f != nil && t != nil && !f.Before(*t) {
		return adminapi.VerifyAuditChain400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
				problemBody(problem.KindInvalidArgument, "Invalid query parameter.", []fieldError{{"/from", "must be before to"}})),
		}, nil
	}
	res, err := s.Verify(ctx, req.Params.From, req.Params.To)
	if err != nil {
		return nil, err
	}
	return adminapi.VerifyAuditChain200JSONResponse(res), nil
}
