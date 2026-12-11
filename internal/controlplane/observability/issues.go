package observability

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// Issue categories raised by DetectJob (ADR-0030). The Admin API names
// some of them as examples.
const (
	CategoryRayOffline         = "ray_offline"
	CategoryComponentDown      = "component_down"
	CategoryCertificateExpiry  = "certificate_expiry"
	CategoryWebhookOutage      = "webhook_outage"
	CategorySIEMLag            = "siem_lag"
	CategoryRevisionDrift      = "revision_drift"
	CategoryRecordingIntegrity = "recording_integrity"
	CategoryAuditAnchor        = "audit_anchor"
)

// issue is a condition the detector wants open.
type issue struct {
	dedup, category, severity, title, detail string
	subjectType                              string
	subjectID                                *uuid.UUID
	subjectName                              string
	// refreshOnly keeps severity, title and detail of an open issue and only
	// refreshes last_seen_at.
	refreshOnly bool
}

// syncIssues opens or refreshes every wanted issue and resolves the open
// issues of the evaluated categories that are no longer wanted. Categories
// whose source failed are not evaluated, so their issues stay as they are.
// extra statements run in the same transaction, so detector state that
// accounts for raised issues commits together with them.
func (s *Service) syncIssues(ctx context.Context, now time.Time, evaluated []string, want []issue, extra ...func(pgx.Tx) error) error {
	keys := make([]string, 0, len(want))
	for _, w := range want {
		keys = append(keys, w.dedup)
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		for _, w := range want {
			id, err := uuid.NewV7()
			if err != nil {
				return err
			}
			var st, sn *string
			if w.subjectType != "" && w.subjectID != nil {
				st, sn = &w.subjectType, &w.subjectName
			}
			var sid *uuid.UUID
			if st != nil {
				sid = w.subjectID
			}
			if _, err := tx.Exec(ctx, `
INSERT INTO issues (id, dedup_key, category, severity, title, detail, subject_type, subject_id, subject_name, opened_at, last_seen_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)
ON CONFLICT (dedup_key) WHERE resolved_at IS NULL DO UPDATE SET
    severity = CASE WHEN $11 THEN issues.severity ELSE EXCLUDED.severity END,
    title = CASE WHEN $11 THEN issues.title ELSE EXCLUDED.title END,
    detail = CASE WHEN $11 THEN issues.detail ELSE EXCLUDED.detail END,
    last_seen_at = EXCLUDED.last_seen_at`,
				id, w.dedup, w.category, w.severity, w.title, w.detail, st, sid, sn, now, w.refreshOnly); err != nil {
				return fmt.Errorf("observability: open issue: %w", err)
			}
		}
		if len(evaluated) > 0 {
			if _, err := tx.Exec(ctx, `
UPDATE issues SET resolved_at = $1
WHERE resolved_at IS NULL AND category = ANY($2) AND NOT (dedup_key = ANY($3))`, now, evaluated, keys); err != nil {
				return fmt.Errorf("observability: resolve issues: %w", err)
			}
		}
		for _, f := range extra {
			if err := f(tx); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM issues WHERE resolved_at < $1`, now.Add(-s.th.ResolvedRetention)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM observability_samples WHERE updated_at < $1`, now.Add(-time.Hour))
		return err
	})
}

const issueColumns = `id, category, severity, title, detail, subject_type, subject_id, subject_name, opened_at, last_seen_at, resolved_at`

func scanIssue(r pgx.CollectableRow) (adminapi.Issue, error) {
	var (
		is          adminapi.Issue
		id          uuid.UUID
		sev, detail string
		st, sn      *string
		sid         *uuid.UUID
		last        time.Time
		resolved    *time.Time
	)
	if err := r.Scan(&id, &is.Category, &sev, &is.Title, &detail, &st, &sid, &sn, &is.OpenedAt, &last, &resolved); err != nil {
		return is, err
	}
	is.Id = id
	is.Severity = adminapi.IssueSeverity(sev)
	if detail != "" {
		is.Detail = &detail
	}
	is.OpenedAt = is.OpenedAt.UTC()
	last = last.UTC()
	is.LastSeenAt = &last
	if resolved != nil {
		r := resolved.UTC()
		is.ResolvedAt = &r
	}
	if st != nil && sid != nil {
		is.Subject = &struct {
			Id   adminapi.ResourceId       `json:"id"`
			Name *string                   `json:"name,omitempty"`
			Type adminapi.IssueSubjectType `json:"type"`
		}{Id: *sid, Name: sn, Type: adminapi.IssueSubjectType(*st)}
	}
	return is, nil
}

const (
	defaultLimit = 50
	maxLimit     = 200
)

// ListIssues serves GET /issues (IF-1, FR-ADM-04): open issues first, then
// by severity, newest first.
func (s *Service) ListIssues(ctx context.Context, req adminapi.ListIssuesRequestObject) (adminapi.ListIssuesResponseObject, error) {
	p := req.Params
	limit := defaultLimit
	if p.Limit != nil {
		if *p.Limit < 1 || *p.Limit > maxLimit {
			return listBadRequest("/limit", fmt.Sprintf("must be between 1 and %d", maxLimit)), nil
		}
		limit = *p.Limit
	}
	offset := 0
	if p.Cursor != nil {
		o, ok := decodeCursor(*p.Cursor)
		if !ok {
			return listBadRequest("/cursor", "not a cursor returned by this endpoint"), nil
		}
		offset = o
	}
	where := "TRUE"
	var args []any
	if p.State != nil {
		switch *p.State {
		case adminapi.ListIssuesParamsStateOpen:
			where += " AND resolved_at IS NULL"
		case adminapi.ListIssuesParamsStateResolved:
			where += " AND resolved_at IS NOT NULL"
		default:
			return listBadRequest("/state", "must be open or resolved"), nil
		}
	}
	if p.Severity != nil {
		if !adminapi.IssueSeverity(*p.Severity).Valid() {
			return listBadRequest("/severity", "must be critical, warning or info"), nil
		}
		args = append(args, string(*p.Severity))
		where += fmt.Sprintf(" AND severity = $%d", len(args))
	}
	args = append(args, limit+1, offset)
	rows, err := s.o.Pool.Query(ctx, `SELECT `+issueColumns+` FROM issues WHERE `+where+`
ORDER BY (resolved_at IS NULL) DESC,
         CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END,
         opened_at DESC, id DESC
LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, scanIssue)
	if err != nil {
		return nil, err
	}
	out := adminapi.IssueList{Items: items}
	if len(items) > limit {
		out.Items = items[:limit]
		c := encodeCursor(offset + limit)
		out.NextCursor = &c
	}
	if out.Items == nil {
		out.Items = []adminapi.Issue{}
	}
	return adminapi.ListIssues200JSONResponse(out), nil
}

// GetIssue serves GET /issues/{id} (IF-1).
func (s *Service) GetIssue(ctx context.Context, req adminapi.GetIssueRequestObject) (adminapi.GetIssueResponseObject, error) {
	rows, err := s.o.Pool.Query(ctx, `SELECT `+issueColumns+` FROM issues WHERE id = $1`, req.Id)
	if err != nil {
		return nil, err
	}
	is, err := pgx.CollectExactlyOneRow(rows, scanIssue)
	if errors.Is(err, pgx.ErrNoRows) {
		return notFound(), nil
	}
	if err != nil {
		return nil, err
	}
	return adminapi.GetIssue200JSONResponse(is), nil
}

func notFound() adminapi.GetIssue404ApplicationProblemPlusJSONResponse {
	return adminapi.GetIssue404ApplicationProblemPlusJSONResponse{
		NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(
			problemBody(problem.KindNotFound, "No issue with this ID.", "", "")),
	}
}

func listBadRequest(pointer, detail string) adminapi.ListIssues400ApplicationProblemPlusJSONResponse {
	return adminapi.ListIssues400ApplicationProblemPlusJSONResponse{
		BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
			problemBody(problem.KindInvalidArgument, "Invalid query parameter.", pointer, detail)),
	}
}

func problemBody(k problem.Kind, detail, pointer, fieldDetail string) adminapi.Problem {
	code := string(k)
	p := adminapi.Problem{
		Type:   "urn:zeroray:problem:" + k.TypeName(),
		Title:  k.Title(),
		Status: k.HTTPStatus(),
		Detail: &detail,
		Code:   &code,
	}
	if pointer != "" {
		errs := []struct {
			Detail  string `json:"detail"`
			Pointer string `json:"pointer"`
		}{{fieldDetail, pointer}}
		p.Errors = &errs
	}
	return p
}

// Cursors are opaque to clients: base64url of {"offset":<n>}.
type cursor struct {
	Offset int `json:"offset"`
}

func encodeCursor(offset int) string {
	b, _ := json.Marshal(cursor{Offset: offset}) // cannot fail
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (int, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return 0, false
	}
	var c cursor
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil || c.Offset < 1 {
		return 0, false
	}
	return c.Offset, true
}
