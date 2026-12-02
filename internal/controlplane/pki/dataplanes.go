package pki

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminaudit"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// DataPlaneEdgeLink is one edge link a control plane replica holds to a
// data plane replica.
type DataPlaneEdgeLink struct {
	ControlPlaneReplica string
	ConnectedSince      time.Time
}

// DataPlaneRuntime is what the edge links know about a data plane replica.
type DataPlaneRuntime struct {
	// LastSeen is the last time any control plane replica heard from it.
	LastSeen *time.Time
	// Links are the edge links held to it by all control plane replicas.
	Links []DataPlaneEdgeLink
}

// DataPlaneStatusSource reports the edge links of data plane replicas for
// the Admin API (IF-1 DataPlane state, last_seen_at, edge_links). WS1
// provides it, since it holds the edge links. Replicas missing from the
// result have no link.
type DataPlaneStatusSource interface {
	DataPlaneStatus(ctx context.Context, replicas []string) (map[string]DataPlaneRuntime, error)
}

// dataPlane is a data plane replica record (ca_subjects, role dataplane)
// with its newest certificate.
type dataPlane struct {
	ID           uuid.UUID
	Name         string
	Version      string
	JoinedAt     time.Time
	JoinTokenID  *uuid.UUID
	RevokedAt    *time.Time
	RevokeReason *string
	CreatedAt    time.Time
	UpdatedAt    time.Time
	Serial       string
	NotBefore    time.Time
	NotAfter     time.Time
}

// etag covers the stored record and its newest certificate.
func (d dataPlane) etag() string {
	h := sha256.New()
	revoked := ""
	if d.RevokedAt != nil {
		revoked = d.RevokedAt.UTC().Format(time.RFC3339Nano)
	}
	_, _ = fmt.Fprintf(h, "%s|%s|%s|%s|%s|%s", d.ID, d.UpdatedAt.UTC().Format(time.RFC3339Nano), revoked, d.Serial, d.Version, d.JoinedAt.UTC().Format(time.RFC3339Nano))
	return `"` + hex.EncodeToString(h.Sum(nil)[:8]) + `"`
}

func (d dataPlane) expired(now time.Time) bool { return !now.Before(d.NotAfter) }

// The join token is reported only while its record exists.
const dataPlaneColumns = `s.id, s.name, coalesce(s.version, ''), coalesce(s.joined_at, s.created_at),
	(SELECT t.id FROM enrollment_tokens t WHERE t.id = s.join_token_id),
	s.revoked_at, s.revoke_reason, s.created_at, s.updated_at, c.serial, c.not_before, c.not_after`

// The newest certificate is the one not superseded; a replica always has
// one, since join issues it in the transaction that creates the record.
const dataPlaneFrom = ` FROM ca_subjects s
	JOIN ca_issued_certificates c ON c.subject_id = s.id AND c.superseded_at IS NULL
	WHERE s.role = 'dataplane' AND s.deleted_at IS NULL`

func scanDataPlane(row pgx.Row) (dataPlane, error) {
	var d dataPlane
	err := row.Scan(&d.ID, &d.Name, &d.Version, &d.JoinedAt, &d.JoinTokenID, &d.RevokedAt, &d.RevokeReason,
		&d.CreatedAt, &d.UpdatedAt, &d.Serial, &d.NotBefore, &d.NotAfter)
	if errors.Is(err, pgx.ErrNoRows) {
		return d, errDataPlaneNotFound()
	}
	return d, err
}

func errDataPlaneNotFound() error {
	return &problem.Error{Kind: problem.KindNotFound, Code: "not_found", Detail: "Data plane replica not found."}
}

func (s *Service) getDataPlane(ctx context.Context, q pgx.Tx, id uuid.UUID) (dataPlane, error) {
	query := `SELECT ` + dataPlaneColumns + dataPlaneFrom + ` AND s.id = $1`
	if q != nil {
		return scanDataPlane(q.QueryRow(ctx, query+` FOR UPDATE OF s`, id))
	}
	return scanDataPlane(s.db.QueryRow(ctx, query, id))
}

// listDataPlanes returns replicas newest first; the cursor is the last ID
// seen.
func (s *Service) listDataPlanes(ctx context.Context, cursor string, limit int) ([]dataPlane, string, error) {
	limit = clampLimit(limit)
	after, err := parseCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	rows, err := s.db.Query(ctx, `SELECT `+dataPlaneColumns+dataPlaneFrom+`
		AND ($1::uuid IS NULL OR s.id < $1) ORDER BY s.id DESC LIMIT $2`, after, limit+1)
	if err != nil {
		return nil, "", err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (dataPlane, error) { return scanDataPlane(r) })
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = out[limit-1].ID.String()
	}
	return out, next, nil
}

// RevokedDataPlanes returns the names of the revoked data plane replicas
// whose records exist (ADR-0049). WS1 leaves them out of the configuration's
// DataPlaneReplica list; a deleted record frees its name for a new join.
func (s *Service) RevokedDataPlanes(ctx context.Context) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT name FROM ca_subjects
		WHERE role = 'dataplane' AND revoked_at IS NOT NULL AND deleted_at IS NULL ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// revokeDataPlane revokes the replica with the Admin API ID id (IF-1
// POST /dataplanes/{id}:revoke, section 8.4, ADR-0049). In one transaction
// the record is marked revoked and all its unexpired certificates enter the
// revocation list of the trust bundle, and admin.invoke is written to the
// audit outbox; then a revision is published and this replica's edge links
// to it are closed. A
// repeated call changes nothing, keeps the first reason and closes any link
// again.
func (s *Service) revokeDataPlane(ctx context.Context, id uuid.UUID, ifMatch, reason string) (dataPlane, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return dataPlane{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	d, err := s.getDataPlane(ctx, tx, id)
	if err != nil {
		return dataPlane{}, err
	}
	if ifMatch != "" && ifMatch != d.etag() {
		return dataPlane{}, etagMismatch()
	}
	before := d
	first := d.RevokedAt == nil
	if first {
		now := s.now()
		if _, err := tx.Exec(ctx, `UPDATE ca_subjects SET revoked_at = $2, revoke_reason = $3, updated_at = $2 WHERE id = $1`,
			id, now, truncate(reason, 500)); err != nil {
			return dataPlane{}, err
		}
		if _, err := tx.Exec(ctx, `UPDATE ca_issued_certificates SET revoked_at = $2
			WHERE subject_id = $1 AND revoked_at IS NULL AND not_after > $2`, id, now); err != nil {
			return dataPlane{}, err
		}
		if d, err = s.getDataPlane(ctx, tx, id); err != nil {
			return dataPlane{}, err
		}
		if err := s.appendAdminAudit(ctx, tx, adminaudit.ActionInvoke, d, nil, nil, map[string]any{
			"operation": "revoke", "reason": truncate(reason, 500),
			"before": s.dataPlaneToAPI(before, nil), "after": s.dataPlaneToAPI(d, nil)}); err != nil {
			return dataPlane{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return dataPlane{}, err
	}
	if first {
		s.changed(context.WithoutCancel(ctx), "data plane replica revoked")
	}
	if s.linkCloser != nil {
		if n, err := s.linkCloser.CloseDataPlaneLinks(ctx, d.Name); err != nil {
			// The other control plane replicas, and this one on its next
			// check, close the links from the new revision (ADR-0052).
			s.log.WarnContext(ctx, "close edge links of a revoked data plane", "replica", d.Name, "error", err)
		} else if n > 0 {
			s.log.InfoContext(ctx, "closed edge links of a revoked data plane", "replica", d.Name, "links", n)
		}
	}
	return d, nil
}

// deleteDataPlane removes the record of a revoked replica or of one whose
// certificate has expired (IF-1 DELETE /dataplanes/{id}, ADR-0049 decision
// 5). The record is kept as a tombstone, with its certificates and their
// revocation entries, and the replica name is free for a new join.
func (s *Service) deleteDataPlane(ctx context.Context, id uuid.UUID, ifMatch string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	d, err := s.getDataPlane(ctx, tx, id)
	if err != nil {
		return err
	}
	if ifMatch != d.etag() {
		return etagMismatch()
	}
	if d.RevokedAt == nil && !d.expired(s.now()) {
		return &problem.Error{Kind: problem.KindConflict, Code: "dataplane_active",
			Detail: "Only a revoked replica or one whose certificate has expired can be deleted; revoke it first."}
	}
	if _, err := tx.Exec(ctx, `UPDATE ca_subjects SET deleted_at = $2, updated_at = $2 WHERE id = $1`, id, s.now()); err != nil {
		return err
	}
	if err := s.appendAdminAudit(ctx, tx, adminaudit.ActionDelete, d, s.dataPlaneToAPI(d, nil), nil, nil); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// runtimeOf asks the status source about replicas. Without a source, or
// when it fails, the replicas are reported without links (offline).
func (s *Service) runtimeOf(ctx context.Context, names []string) map[string]DataPlaneRuntime {
	if s.dpStatus == nil || len(names) == 0 {
		return nil
	}
	m, err := s.dpStatus.DataPlaneStatus(ctx, names)
	if err != nil {
		s.log.WarnContext(ctx, "data plane edge link status", "error", err)
		return nil
	}
	return m
}

func (s *Service) dataPlaneToAPI(d dataPlane, rt *DataPlaneRuntime) adminapi.DataPlane {
	id, name, version, joined, created, updated := d.ID, d.Name, d.Version, d.JoinedAt, d.CreatedAt, d.UpdatedAt
	spiffe := mtls.ID{Role: mtls.RoleDataPlane, Name: d.Name}.String()
	etag := d.etag()
	renewAfter := d.NotBefore.Add(d.NotAfter.Sub(d.NotBefore) * 2 / 3)
	links := []struct {
		ConnectedSince      time.Time `json:"connected_since"`
		ControlplaneReplica string    `json:"controlplane_replica"`
	}{}
	var lastSeen *time.Time
	if rt != nil {
		lastSeen = rt.LastSeen
		for _, l := range rt.Links {
			links = append(links, struct {
				ConnectedSince      time.Time `json:"connected_since"`
				ControlplaneReplica string    `json:"controlplane_replica"`
			}{ConnectedSince: l.ConnectedSince, ControlplaneReplica: l.ControlPlaneReplica})
		}
	}
	state := adminapi.DataPlaneStateOffline
	switch {
	case d.RevokedAt != nil:
		state = adminapi.DataPlaneStateRevoked
	case len(links) > 0:
		state = adminapi.DataPlaneStateOnline
	}
	return adminapi.DataPlane{
		Id: &id, Name: &name, SpiffeId: &spiffe, Version: &version, State: &state, JoinedAt: &joined, LastSeenAt: lastSeen,
		JoinTokenId: d.JoinTokenID,
		Certificate: &struct {
			NotAfter   time.Time  `json:"not_after"`
			RenewAfter *time.Time `json:"renew_after,omitempty"`
			Serial     string     `json:"serial"`
		}{NotAfter: d.NotAfter, RenewAfter: &renewAfter, Serial: d.Serial},
		EdgeLinks: &links, RevokedAt: d.RevokedAt, RevocationReason: d.RevokeReason, CreatedAt: &created, UpdatedAt: &updated, Etag: &etag,
	}
}

// auditOutboxFunc writes an admin audit event in a transaction.
type auditOutboxFunc func(context.Context, pgx.Tx, adminaudit.Event) error

// appendAdminAudit writes an admin class event (IF-8, FR-AUD-02) for a
// data plane replica to the Admin API audit outbox inside tx (ADR-0016), so
// the change and its audit entry commit together. Interim use of WS1's
// outbox until a contract exists (ADR-0054). The actor is the
// authenticated principal and the source the client of the request.
func (s *Service) appendAdminAudit(ctx context.Context, tx pgx.Tx, action string, d dataPlane, before, after any, extra map[string]any) error {
	ev, err := adminaudit.New(ctx, action, adminaudit.Target{Type: "dataplane", ID: d.ID.String(), Name: d.Name}, before, after, extra)
	if err != nil {
		return fmt.Errorf("pki: audit event: %w", err)
	}
	if s.auditOutbox != nil {
		return s.auditOutbox(ctx, tx, ev)
	}
	return adminaudit.Append(ctx, tx, ev)
}

var _ contracts.DataPlanesHandlers = (*AdminHandlers)(nil)

// ListDataPlanes implements GET /dataplanes.
func (h *AdminHandlers) ListDataPlanes(ctx context.Context, req adminapi.ListDataPlanesRequestObject) (adminapi.ListDataPlanesResponseObject, error) {
	dps, next, err := h.s.listDataPlanes(ctx, deref(req.Params.Cursor), derefInt(req.Params.Limit))
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(dps))
	for _, d := range dps {
		names = append(names, d.Name)
	}
	rt := h.s.runtimeOf(ctx, names)
	resp := adminapi.ListDataPlanes200JSONResponse{Items: []adminapi.DataPlane{}}
	for _, d := range dps {
		var r *DataPlaneRuntime
		if x, ok := rt[d.Name]; ok {
			r = &x
		}
		resp.Items = append(resp.Items, h.s.dataPlaneToAPI(d, r))
	}
	if next != "" {
		resp.NextCursor = &next
	}
	return resp, nil
}

func (h *AdminHandlers) dataPlaneResponse(ctx context.Context, d dataPlane) (adminapi.DataPlane, string) {
	var r *DataPlaneRuntime
	if x, ok := h.s.runtimeOf(ctx, []string{d.Name})[d.Name]; ok {
		r = &x
	}
	return h.s.dataPlaneToAPI(d, r), d.etag()
}

// GetDataPlane implements GET /dataplanes/{id}.
func (h *AdminHandlers) GetDataPlane(ctx context.Context, req adminapi.GetDataPlaneRequestObject) (adminapi.GetDataPlaneResponseObject, error) {
	d, err := h.s.getDataPlane(ctx, nil, req.Id)
	if err != nil {
		return nil, err
	}
	body, etag := h.dataPlaneResponse(ctx, d)
	return adminapi.GetDataPlane200JSONResponse{Body: body, Headers: adminapi.GetDataPlane200ResponseHeaders{ETag: &etag}}, nil
}

// DeleteDataPlane implements DELETE /dataplanes/{id}.
func (h *AdminHandlers) DeleteDataPlane(ctx context.Context, req adminapi.DeleteDataPlaneRequestObject) (adminapi.DeleteDataPlaneResponseObject, error) {
	if req.Params.IfMatch == "" {
		return adminapi.DeleteDataPlane428ApplicationProblemPlusJSONResponse{PreconditionRequiredApplicationProblemPlusJSONResponse: preconditionRequired()}, nil
	}
	if err := h.s.deleteDataPlane(ctx, req.Id, req.Params.IfMatch); err != nil {
		return nil, err
	}
	return adminapi.DeleteDataPlane204Response{}, nil
}

// RevokeDataPlane implements POST /dataplanes/{id}:revoke.
func (h *AdminHandlers) RevokeDataPlane(ctx context.Context, req adminapi.RevokeDataPlaneRequestObject) (adminapi.RevokeDataPlaneResponseObject, error) {
	if req.Body == nil || req.Body.Reason == "" || utf8.RuneCountInString(req.Body.Reason) > 500 {
		return nil, &problem.Error{Kind: problem.KindInvalidArgument, Code: "invalid_reason", Detail: "reason must be 1 to 500 characters."}
	}
	d, err := h.s.revokeDataPlane(ctx, req.Id, deref(req.Params.IfMatch), req.Body.Reason)
	if err != nil {
		return nil, err
	}
	body, etag := h.dataPlaneResponse(ctx, d)
	return adminapi.RevokeDataPlane200JSONResponse{Body: body, Headers: adminapi.RevokeDataPlane200ResponseHeaders{ETag: &etag}}, nil
}
