package siem

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/platform/mergepatch"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

var _ contracts.SIEMDestinationsHandlers = (*Service)(nil)

const (
	defaultLimit  = 50
	maxLimit      = 200
	portTLS       = 6514 // RFC 5425
	maxNameLen    = 100  // IF-1 SiemDestination.name maxLength
	portUDP       = 514  // RFC 5426
	maxCABundle   = 65536
	destColumns   = `d.id::text, d.name, d.host, d.port, d.transport, d.format, d.classes, d.tls_server_name, d.tls_ca_bundle_pem, d.enabled, d.version, d.created_at, d.updated_at, c.last_seq, c.last_event_id::text, c.last_sent_at, c.last_error`
	destFromWhere = ` FROM siem_destinations d LEFT JOIN siem_cursors c ON c.destination_id = d.id`
)

var (
	hostRe      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	requestIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

// destination is one row of siem_destinations with its cursor.
type destination struct {
	ID, Name, Host     string
	Port               int
	Transport, Format  string
	Classes            []string
	ServerName, CA     *string
	Enabled            bool
	Version            int64
	CreatedAt, Updated time.Time
	LastSeq            *int64
	LastEventID        *string
	LastSentAt         *time.Time
	LastError          *string
}

func (d *destination) dest() []any {
	return []any{&d.ID, &d.Name, &d.Host, &d.Port, &d.Transport, &d.Format, &d.Classes, &d.ServerName, &d.CA,
		&d.Enabled, &d.Version, &d.CreatedAt, &d.Updated, &d.LastSeq, &d.LastEventID, &d.LastSentAt, &d.LastError}
}

func etagOf(version int64) string { return `"r` + strconv.FormatInt(version, 10) + `"` }

// toAPI is the IF-1 representation; head is the newest chain position for
// the lag.
func (d *destination) toAPI(head int64) adminapi.SiemDestination {
	id := uuid.MustParse(d.ID)
	created, updated := d.CreatedAt.UTC(), d.Updated.UTC()
	out := adminapi.SiemDestination{
		Id: &id, Name: d.Name, Host: d.Host, Port: d.Port, Enabled: d.Enabled,
		Transport: adminapi.SiemDestinationTransport(d.Transport), Format: adminapi.SiemDestinationFormat(d.Format),
		Etag: ptr(etagOf(d.Version)), CreatedAt: &created, UpdatedAt: &updated,
	}
	if len(d.Classes) > 0 {
		cl := make([]adminapi.SiemDestinationClasses, len(d.Classes))
		for i, c := range d.Classes {
			cl[i] = adminapi.SiemDestinationClasses(c)
		}
		out.Classes = &cl
	}
	if d.ServerName != nil || d.CA != nil {
		out.Tls = &struct {
			CaBundlePem *string `json:"ca_bundle_pem,omitempty"`
			ServerName  *string `json:"server_name,omitempty"`
		}{CaBundlePem: d.CA, ServerName: d.ServerName}
	}
	if d.LastSeq != nil {
		out.Delivery = &struct {
			LagEvents   *int                 `json:"lag_events,omitempty"`
			LastError   *string              `json:"last_error"`
			LastEventId *adminapi.ResourceId `json:"last_event_id"`
			LastSentAt  *time.Time           `json:"last_sent_at"`
		}{LastError: d.LastError, LastSentAt: d.LastSentAt}
		lag := int(max(head-*d.LastSeq, 0))
		out.Delivery.LagEvents = &lag
		if d.LastEventID != nil {
			eid := uuid.MustParse(*d.LastEventID)
			out.Delivery.LastEventId = &eid
		}
	}
	return out
}

func ptr[T any](v T) *T { return &v }

func emptyToNil(v *string) *string {
	if v == nil || *v == "" {
		return nil
	}
	return v
}

func prob(status int, typ, title, code, detail string, fields map[string]string) adminapi.Problem {
	p := adminapi.Problem{Status: status, Type: problem.TypeBase + typ, Title: title, Code: &code, Detail: &detail}
	if len(fields) > 0 {
		errs := make([]struct {
			Detail  string `json:"detail"`
			Pointer string `json:"pointer"`
		}, 0, len(fields))
		for ptr, d := range fields {
			errs = append(errs, struct {
				Detail  string `json:"detail"`
				Pointer string `json:"pointer"`
			}{d, ptr})
		}
		p.Errors = &errs
	}
	return p
}

func notFound() adminapi.Problem {
	return prob(404, "not-found", "Not found", "not_found", "No such SIEM destination.", nil)
}

func etagMismatch() adminapi.Problem {
	return prob(412, "precondition-failed", "Precondition failed", "etag_mismatch", "The destination was changed; read it again.", nil)
}

func invalid(fields map[string]string) adminapi.Problem {
	return prob(422, "validation-failed", "Validation failed", "validation_failed", "The destination is invalid.", fields)
}

func nameTaken() adminapi.Problem {
	return prob(409, "conflict", "Conflict", "conflict", "A SIEM destination with this name exists.", nil)
}

func ifMatch(header string, version int64) bool {
	cur := etagOf(version)
	for _, v := range strings.Split(header, ",") {
		if v = strings.TrimSpace(v); v == "*" || v == cur {
			return true
		}
	}
	return false
}

// validate checks a complete destination and returns field errors keyed by
// JSON Pointer.
func validate(d *destination) map[string]string {
	errs := map[string]string{}
	if n := strings.TrimSpace(d.Name); n == "" || utf8.RuneCountInString(d.Name) > maxNameLen {
		errs["/name"] = "must be 1 to 100 characters"
	}
	if !hostRe.MatchString(d.Host) && net.ParseIP(d.Host) == nil {
		errs["/host"] = "must be a host name or an IP address"
	}
	if d.Port < 1 || d.Port > 65535 {
		errs["/port"] = "must be 1 to 65535"
	}
	if d.Transport != "tcp_tls" && d.Transport != "udp" {
		errs["/transport"] = "must be tcp_tls or udp"
	}
	if d.Format != "cef" && d.Format != "kv" {
		errs["/format"] = "must be cef or kv"
	}
	seen := map[string]bool{}
	for _, c := range d.Classes {
		switch c {
		case audit.ClassAccess, audit.ClassAuth, audit.ClassAdmin, audit.ClassSystem:
		default:
			errs["/classes"] = "unknown event class"
		}
		if seen[c] {
			errs["/classes"] = "duplicate event class"
		}
		seen[c] = true
	}
	if d.Transport == "udp" && (d.ServerName != nil || d.CA != nil) {
		errs["/tls"] = "only for transport tcp_tls"
	}
	if d.ServerName != nil && !hostRe.MatchString(*d.ServerName) {
		errs["/tls/server_name"] = "must be a host name"
	}
	if d.CA != nil {
		if len(*d.CA) > maxCABundle || !x509.NewCertPool().AppendCertsFromPEM([]byte(*d.CA)) {
			errs["/tls/ca_bundle_pem"] = "must hold at least one PEM certificate"
		}
	}
	return errs
}

func (s *Service) head(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (int64, error) {
	var h *int64
	if err := q.QueryRow(ctx, `SELECT max(seq) FROM audit_events`).Scan(&h); err != nil {
		return 0, err
	}
	if h == nil {
		return 0, nil
	}
	return *h, nil
}

type listCursor struct {
	Created time.Time `json:"t"`
	ID      string    `json:"id"`
}

// ListSiemDestinations serves GET /siem-destinations.
func (s *Service) ListSiemDestinations(ctx context.Context, req adminapi.ListSiemDestinationsRequestObject) (adminapi.ListSiemDestinationsResponseObject, error) {
	limit := defaultLimit
	if req.Params.Limit != nil {
		limit = min(max(*req.Params.Limit, 1), maxLimit)
	}
	args := []any{limit + 1}
	q := `SELECT ` + destColumns + destFromWhere
	if req.Params.Cursor != nil && *req.Params.Cursor != "" {
		raw, err := base64.RawURLEncoding.DecodeString(*req.Params.Cursor)
		var c listCursor
		if err != nil || json.Unmarshal(raw, &c) != nil || c.ID == "" {
			return adminapi.ListSiemDestinations400ApplicationProblemPlusJSONResponse{
				BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
					prob(400, "invalid-argument", "Invalid argument", "invalid_argument", "Invalid cursor.", nil)),
			}, nil
		}
		q += ` WHERE (d.created_at, d.id) > ($2, $3)`
		args = append(args, c.Created, c.ID)
	}
	q += ` ORDER BY d.created_at, d.id LIMIT $1`
	head, err := s.head(ctx, s.d.Pool)
	if err != nil {
		return nil, fmt.Errorf("siem: list: %w", err)
	}
	rows, err := s.d.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("siem: list: %w", err)
	}
	defer rows.Close()
	out := adminapi.ListSiemDestinations200JSONResponse{Items: []adminapi.SiemDestination{}}
	var last *destination
	for n := 1; rows.Next(); n++ {
		var d destination
		if err := rows.Scan(d.dest()...); err != nil {
			return nil, fmt.Errorf("siem: list: %w", err)
		}
		if n > limit {
			c, _ := json.Marshal(listCursor{Created: last.CreatedAt, ID: last.ID})
			out.NextCursor = ptr(base64.RawURLEncoding.EncodeToString(c))
			break
		}
		out.Items = append(out.Items, d.toAPI(head))
		last = &d
	}
	return out, rows.Err()
}

func (s *Service) load(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id string, lock bool) (*destination, error) {
	sql := `SELECT ` + destColumns + destFromWhere + ` WHERE d.id = $1`
	if lock {
		sql += ` FOR UPDATE OF d`
	}
	var d destination
	err := q.QueryRow(ctx, sql, id).Scan(d.dest()...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("siem: load: %w", err)
	}
	return &d, nil
}

// GetSiemDestination serves GET /siem-destinations/{id}.
func (s *Service) GetSiemDestination(ctx context.Context, req adminapi.GetSiemDestinationRequestObject) (adminapi.GetSiemDestinationResponseObject, error) {
	d, err := s.load(ctx, s.d.Pool, req.Id.String(), false)
	if err != nil {
		return nil, err
	}
	if d == nil {
		return adminapi.GetSiemDestination404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(notFound()),
		}, nil
	}
	head, err := s.head(ctx, s.d.Pool)
	if err != nil {
		return nil, err
	}
	api := d.toAPI(head)
	return adminapi.GetSiemDestination200JSONResponse{Body: api, Headers: adminapi.GetSiemDestination200ResponseHeaders{ETag: api.Etag}}, nil
}

// CreateSiemDestination serves POST /siem-destinations. The cursor starts
// at the current chain head: the destination receives events appended from
// now on (ADR-0037). The creation is audited (FR-AUD-02).
func (s *Service) CreateSiemDestination(ctx context.Context, req adminapi.CreateSiemDestinationRequestObject) (adminapi.CreateSiemDestinationResponseObject, error) {
	b := req.Body
	if b == nil {
		return adminapi.CreateSiemDestination422ApplicationProblemPlusJSONResponse{
			ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(invalid(map[string]string{"": "body required"})),
		}, nil
	}
	d := &destination{ID: audit.NewEventID(), Name: b.Name, Host: b.Host, Format: string(b.Format), Transport: "tcp_tls", Enabled: true, Version: 1}
	if b.Transport != nil {
		d.Transport = string(*b.Transport)
	}
	d.Port = portTLS
	if d.Transport == "udp" {
		d.Port = portUDP
	}
	if b.Port != nil {
		d.Port = *b.Port
	}
	if b.Enabled != nil {
		d.Enabled = *b.Enabled
	}
	if b.Classes != nil {
		for _, c := range *b.Classes {
			d.Classes = append(d.Classes, string(c))
		}
	}
	if b.Tls != nil {
		d.ServerName, d.CA = emptyToNil(b.Tls.ServerName), emptyToNil(b.Tls.CaBundlePem)
	}
	if errs := validate(d); len(errs) > 0 {
		return adminapi.CreateSiemDestination422ApplicationProblemPlusJSONResponse{
			ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(invalid(errs)),
		}, nil
	}
	tx, err := s.d.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	now := s.now()
	if d.Classes == nil {
		d.Classes = []string{}
	}
	_, err = tx.Exec(ctx, `INSERT INTO siem_destinations (id, name, host, port, transport, format, classes, tls_server_name,
		tls_ca_bundle_pem, enabled, version, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 1, $11, $11)`,
		d.ID, d.Name, d.Host, d.Port, d.Transport, d.Format, d.Classes, d.ServerName, d.CA, d.Enabled, now)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return adminapi.CreateSiemDestination409ApplicationProblemPlusJSONResponse{
			ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(nameTaken()),
		}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("siem: create: %w", err)
	}
	head, err := s.head(ctx, tx)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO siem_cursors (destination_id, last_seq, updated_at) VALUES ($1, $2, $3)`, d.ID, head, now); err != nil {
		return nil, fmt.Errorf("siem: create cursor: %w", err)
	}
	stored, err := s.load(ctx, tx, d.ID, false)
	if err != nil {
		return nil, err
	}
	api := stored.toAPI(head)
	if err := s.auditChange(ctx, tx, "create", d.ID, d.Name, nil, &api); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	s.kick()
	return adminapi.CreateSiemDestination201JSONResponse{Body: api, Headers: adminapi.CreateSiemDestination201ResponseHeaders{
		ETag: api.Etag, Location: ptr("/api/admin/v1/siem-destinations/" + d.ID),
	}}, nil
}

// UpdateSiemDestination serves PATCH /siem-destinations/{id} (JSON merge
// patch with If-Match). The update is audited with before and after.
func (s *Service) UpdateSiemDestination(ctx context.Context, req adminapi.UpdateSiemDestinationRequestObject) (adminapi.UpdateSiemDestinationResponseObject, error) {
	tx, err := s.d.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	cur, err := s.load(ctx, tx, req.Id.String(), true)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return adminapi.UpdateSiemDestination404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(notFound()),
		}, nil
	}
	if !ifMatch(req.Params.IfMatch, cur.Version) {
		return adminapi.UpdateSiemDestination412ApplicationProblemPlusJSONResponse{
			PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(etagMismatch()),
		}, nil
	}
	head, err := s.head(ctx, tx)
	if err != nil {
		return nil, err
	}
	before := cur.toAPI(head)
	next := *cur
	if b := req.Body; b != nil {
		if b.Name != nil {
			next.Name = *b.Name
		}
		if b.Host != nil {
			next.Host = *b.Host
		}
		if b.Port != nil {
			next.Port = *b.Port
		}
		if b.Transport != nil {
			next.Transport = string(*b.Transport)
		}
		if b.Format != nil {
			next.Format = string(*b.Format)
		}
		if b.Enabled != nil {
			next.Enabled = *b.Enabled
		}
		// null clears an optional member (RFC 7396, issue #190); null
		// classes export all classes, like an empty list.
		if b.Classes.IsSpecified() {
			next.Classes = []string{}
			if cs := mergepatch.Get(b.Classes); cs != nil {
				next.Classes = append(next.Classes, *cs...)
			}
		}
		if b.Tls.IsSpecified() {
			// "tls": null and an empty object clear both settings; null or
			// an empty string clears one (ADR-0037 item 12).
			t := mergepatch.Get(b.Tls)
			if t == nil || !t.ServerName.IsSpecified() && !t.CaBundlePem.IsSpecified() {
				next.ServerName, next.CA = nil, nil
			}
			if t != nil && t.ServerName.IsSpecified() {
				next.ServerName = emptyToNil(mergepatch.Get(t.ServerName))
			}
			if t != nil && t.CaBundlePem.IsSpecified() {
				next.CA = emptyToNil(mergepatch.Get(t.CaBundlePem))
			}
		}
	}
	if errs := validate(&next); len(errs) > 0 {
		return adminapi.UpdateSiemDestination422ApplicationProblemPlusJSONResponse{
			ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(invalid(errs)),
		}, nil
	}
	_, err = tx.Exec(ctx, `UPDATE siem_destinations SET name = $2, host = $3, port = $4, transport = $5, format = $6,
		classes = $7, tls_server_name = $8, tls_ca_bundle_pem = $9, enabled = $10, version = version + 1, updated_at = $11
		WHERE id = $1`, next.ID, next.Name, next.Host, next.Port, next.Transport, next.Format, next.Classes,
		next.ServerName, next.CA, next.Enabled, s.now())
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return adminapi.UpdateSiemDestination409ApplicationProblemPlusJSONResponse{
			ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(nameTaken()),
		}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("siem: update: %w", err)
	}
	stored, err := s.load(ctx, tx, next.ID, false)
	if err != nil {
		return nil, err
	}
	after := stored.toAPI(head)
	if err := s.auditChange(ctx, tx, "update", next.ID, next.Name, &before, &after); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	s.kick()
	return adminapi.UpdateSiemDestination200JSONResponse{Body: after, Headers: adminapi.UpdateSiemDestination200ResponseHeaders{ETag: after.Etag}}, nil
}

// DeleteSiemDestination serves DELETE /siem-destinations/{id} with
// If-Match. The deletion is audited with before.
func (s *Service) DeleteSiemDestination(ctx context.Context, req adminapi.DeleteSiemDestinationRequestObject) (adminapi.DeleteSiemDestinationResponseObject, error) {
	tx, err := s.d.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	cur, err := s.load(ctx, tx, req.Id.String(), true)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return adminapi.DeleteSiemDestination404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(notFound()),
		}, nil
	}
	if !ifMatch(req.Params.IfMatch, cur.Version) {
		return adminapi.DeleteSiemDestination412ApplicationProblemPlusJSONResponse{
			PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(etagMismatch()),
		}, nil
	}
	head, err := s.head(ctx, tx)
	if err != nil {
		return nil, err
	}
	before := cur.toAPI(head)
	if _, err := tx.Exec(ctx, `DELETE FROM siem_destinations WHERE id = $1`, cur.ID); err != nil {
		return nil, fmt.Errorf("siem: delete: %w", err)
	}
	if err := s.auditChange(ctx, tx, "delete", cur.ID, cur.Name, &before, nil); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	s.kick()
	return adminapi.DeleteSiemDestination204Response{}, nil
}

// auditChange appends the admin event about a destination in the
// transaction of the change, so both commit or neither does (FR-AUD-02),
// without a second pool connection.
func (s *Service) auditChange(ctx context.Context, tx pgx.Tx, action, id, name string, before, after *adminapi.SiemDestination) error {
	details := map[string]any{}
	for k, v := range map[string]*adminapi.SiemDestination{"before": before, "after": after} {
		if v == nil {
			continue
		}
		c := *v
		c.Delivery = nil // export state, not configuration
		m, err := toMap(c)
		if err != nil {
			return err
		}
		details[k] = m
	}
	actor := audit.Actor{Type: "admin", ID: "unknown"}
	if p, ok := contracts.PrincipalFromContext(ctx); ok {
		actor = audit.Actor{Type: "admin", ID: p.ID, Name: p.Name, IdP: p.IdpID}
		if p.Type == adminapi.PrincipalTypeApiToken {
			actor = audit.Actor{Type: "api_token", ID: p.ID, Name: p.Name}
		}
	}
	ev := audit.Event{
		ID: audit.NewEventID(), Time: s.now(), Class: audit.ClassAdmin, Action: action, Outcome: audit.OutcomeSuccess,
		Actor: actor, Target: &audit.Target{Type: "siem_destination", ID: id, Name: name},
		Component: audit.ComponentControlPlane, Details: details,
	}
	if rid := logging.RequestID(ctx); rid != "" && requestIDRe.MatchString(rid) {
		ev.RequestID = rid
	}
	rec, err := ev.Record()
	if err != nil {
		return fmt.Errorf("siem: audit event: %w", err)
	}
	return s.d.Audit.AppendTx(ctx, tx, []*commonv1.AuditRecord{rec})
}

func toMap(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return audit.DecodeEvent(raw)
}
