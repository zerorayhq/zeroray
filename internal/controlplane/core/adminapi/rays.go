package adminapi

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminaudit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/mergepatch"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

func (s *Server) groupToAPI(ctx context.Context, q store.Querier, g store.RayGroup, counts *groupCounts) (adminapi.RayGroup, error) {
	if counts == nil {
		c, err := s.loadGroupCounts(ctx, q)
		if err != nil {
			return adminapi.RayGroup{}, err
		}
		counts = c
	}
	return adminapi.RayGroup{
		Id:               ptr(rid(g.ID)),
		Name:             g.Name,
		Description:      g.Description,
		ApplicationCount: ptr(counts.apps[g.ID]),
		RayCount:         ptr(counts.rays[g.ID]),
		OnlineCount:      ptr(counts.online[g.ID]),
		CreatedAt:        ptr(g.CreatedAt.UTC()),
		UpdatedAt:        ptr(g.UpdatedAt.UTC()),
		Etag:             ptr(ETag(g.Version)),
		ManagedBy:        managedByToAPI(g.ManagedBy),
	}, nil
}

type groupCounts struct {
	apps, rays, online map[string]int
}

func (s *Server) loadGroupCounts(ctx context.Context, q store.Querier) (*groupCounts, error) {
	apps, err := store.CountApplicationsByGroup(ctx, q)
	if err != nil {
		return nil, err
	}
	conns, err := store.CountRaysByGroup(ctx, q)
	if err != nil {
		return nil, err
	}
	online := map[string]int{}
	if s.Runtime != nil {
		all, err := store.AllRays(ctx, q)
		if err != nil {
			return nil, err
		}
		for _, c := range all {
			if c.AdminState != store.RayRevoked && len(s.Runtime.RayTunnels(c.ID)) > 0 {
				online[c.RayGroupID]++
			}
		}
	}
	return &groupCounts{apps: apps, rays: conns, online: online}, nil
}

func groupTarget(g store.RayGroup) adminaudit.Target {
	return adminaudit.Target{Type: "ray_group", ID: g.ID, Name: g.Name}
}

// ListRayGroups implements GET /ray-groups.
func (s *Server) ListRayGroups(ctx context.Context, req adminapi.ListRayGroupsRequestObject) (adminapi.ListRayGroupsResponseObject, error) {
	page, err := store.ParsePage(req.Params.Cursor, req.Params.Limit)
	if err != nil {
		return nil, badRequest(err)
	}
	rows, err := store.ListRayGroups(ctx, s.Store.Pool, page,
		store.ManagedByFilter{Tool: req.Params.ManagedByTool, ID: req.Params.ManagedById})
	if err != nil {
		return nil, err
	}
	counts, err := s.loadGroupCounts(ctx, s.Store.Pool)
	if err != nil {
		return nil, err
	}
	out := adminapi.ListRayGroups200JSONResponse{Items: make([]adminapi.RayGroup, 0, len(rows))}
	for _, r := range rows {
		g, err := s.groupToAPI(ctx, s.Store.Pool, r, counts)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, g)
	}
	if len(rows) > 0 {
		if c := store.NextCursor(rows[len(rows)-1].ID, len(rows), page.Limit); c != "" {
			out.NextCursor = &c
		}
	}
	return out, nil
}

// GetRayGroup implements GET /ray-groups/{id}.
func (s *Server) GetRayGroup(ctx context.Context, req adminapi.GetRayGroupRequestObject) (adminapi.GetRayGroupResponseObject, error) {
	row, err := store.GetRayGroup(ctx, s.Store.Pool, req.Id.String(), false)
	if err != nil {
		return nil, err
	}
	g, err := s.groupToAPI(ctx, s.Store.Pool, row, nil)
	if err != nil {
		return nil, err
	}
	return adminapi.GetRayGroup200JSONResponse{Body: g, Headers: adminapi.GetRayGroup200ResponseHeaders{ETag: g.Etag}}, nil
}

// CreateRayGroup implements POST /ray-groups.
func (s *Server) CreateRayGroup(ctx context.Context, req adminapi.CreateRayGroupRequestObject) (adminapi.CreateRayGroupResponseObject, error) {
	var out adminapi.RayGroup
	err := s.Store.Tx(ctx, func(tx pgx.Tx) error {
		row, err := store.InsertRayGroup(ctx, tx, store.RayGroup{ID: store.NewID(), Name: req.Body.Name, Description: req.Body.Description,
			ManagedBy: managedByFromAPI(req.Body.ManagedBy)})
		if err != nil {
			return err
		}
		if out, err = s.groupToAPI(ctx, tx, row, nil); err != nil {
			return err
		}
		if _, err := store.BumpRevision(ctx, tx, "ray group created"); err != nil {
			return err
		}
		ev, err := adminaudit.New(ctx, adminaudit.ActionCreate, groupTarget(row), nil, out, nil)
		if err != nil {
			return err
		}
		return adminaudit.Append(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	loc := "/api/admin/v1/ray-groups/" + out.Id.String()
	return adminapi.CreateRayGroup201JSONResponse{Body: out, Headers: adminapi.CreateRayGroup201ResponseHeaders{ETag: out.Etag, Location: &loc}}, nil
}

// UpdateRayGroup implements PATCH /ray-groups/{id}.
func (s *Server) UpdateRayGroup(ctx context.Context, req adminapi.UpdateRayGroupRequestObject) (adminapi.UpdateRayGroupResponseObject, error) {
	var out adminapi.RayGroup
	err := s.Store.Tx(ctx, func(tx pgx.Tx) error {
		cur, err := store.GetRayGroup(ctx, tx, req.Id.String(), true)
		if err != nil {
			return err
		}
		if err := checkIfMatch(req.Params.IfMatch, cur.Version); err != nil {
			return err
		}
		before, err := s.groupToAPI(ctx, tx, cur, nil)
		if err != nil {
			return err
		}
		next := cur
		if req.Body.Name != nil {
			next.Name = *req.Body.Name
		}
		mergepatch.Ptr(&next.Description, req.Body.Description)
		patchManagedBy(&next.ManagedBy, req.Body.ManagedBy)
		row, err := store.UpdateRayGroup(ctx, tx, next)
		if err != nil {
			return err
		}
		if out, err = s.groupToAPI(ctx, tx, row, nil); err != nil {
			return err
		}
		if _, err := store.BumpRevision(ctx, tx, "ray group updated"); err != nil {
			return err
		}
		ev, err := adminaudit.New(ctx, adminaudit.ActionUpdate, groupTarget(row), before, out,
			map[string]any{"etag_before": ETag(cur.Version), "etag_after": ETag(row.Version)})
		if err != nil {
			return err
		}
		return adminaudit.Append(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	return adminapi.UpdateRayGroup200JSONResponse{Body: out, Headers: adminapi.UpdateRayGroup200ResponseHeaders{ETag: out.Etag}}, nil
}

// DeleteRayGroup implements DELETE /ray-groups/{id}; 409 while
// rays or applications are assigned.
func (s *Server) DeleteRayGroup(ctx context.Context, req adminapi.DeleteRayGroupRequestObject) (adminapi.DeleteRayGroupResponseObject, error) {
	err := s.Store.Tx(ctx, func(tx pgx.Tx) error {
		cur, err := store.GetRayGroup(ctx, tx, req.Id.String(), true)
		if err != nil {
			return err
		}
		if err := checkIfMatch(req.Params.IfMatch, cur.Version); err != nil {
			return err
		}
		before, err := s.groupToAPI(ctx, tx, cur, nil)
		if err != nil {
			return err
		}
		if deref0(before.ApplicationCount) > 0 || deref0(before.RayCount) > 0 {
			return problem.New(problem.KindConflict, "rays or applications are still assigned to this group")
		}
		if err := store.DeleteRayGroup(ctx, tx, cur.ID); err != nil {
			return err
		}
		if _, err := store.BumpRevision(ctx, tx, "ray group deleted"); err != nil {
			return err
		}
		ev, err := adminaudit.New(ctx, adminaudit.ActionDelete, groupTarget(cur), before, nil, nil)
		if err != nil {
			return err
		}
		return adminaudit.Append(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	return adminapi.DeleteRayGroup204Response{}, nil
}

func deref0(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// rayToAPI renders a ray with its live state from the tunnel
// map: revoked, online, draining or offline.
func (s *Server) rayToAPI(c store.Ray) adminapi.Ray {
	out := adminapi.Ray{
		Id:               ptr(rid(c.ID)),
		RayGroupId:       ptr(rid(c.RayGroupID)),
		Name:             c.Name,
		Description:      c.Description,
		Hostname:         c.Hostname,
		Version:          c.SoftwareVersion,
		EnrolledAt:       utc(c.EnrolledAt),
		LastSeenAt:       utc(c.LastSeenAt),
		RevokedAt:        utc(c.RevokedAt),
		RevocationReason: c.RevocationReason,
		CreatedAt:        ptr(c.CreatedAt.UTC()),
		UpdatedAt:        ptr(c.UpdatedAt.UTC()),
		Etag:             ptr(ETag(c.Version)),
	}
	if c.CertificateSerial != nil && c.CertificateNotAfter != nil {
		out.Certificate = &struct {
			NotAfter   time.Time  `json:"not_after"`
			RenewAfter *time.Time `json:"renew_after,omitempty"`
			Serial     string     `json:"serial"`
		}{NotAfter: c.CertificateNotAfter.UTC(), RenewAfter: utc(c.CertificateRenewAfter), Serial: *c.CertificateSerial}
	}
	state := adminapi.RayStateOffline
	open := 0
	var tunnels []struct {
		ConnectedSince   time.Time `json:"connected_since"`
		DataplaneReplica string    `json:"dataplane_replica"`
	}
	if c.AdminState == store.RayRevoked {
		state = adminapi.RayStateRevoked
	} else if s.Runtime != nil {
		ts := s.Runtime.RayTunnels(c.ID)
		for _, t := range ts {
			open = max(open, t.OpenStreams)
			tunnels = append(tunnels, struct {
				ConnectedSince   time.Time `json:"connected_since"`
				DataplaneReplica string    `json:"dataplane_replica"`
			}{ConnectedSince: time.Unix(t.Since, 0).UTC(), DataplaneReplica: t.ReplicaID})
			if t.Draining {
				state = adminapi.RayStateDraining
			} else if state != adminapi.RayStateDraining {
				state = adminapi.RayStateOnline
			}
		}
	}
	out.State = &state
	out.OpenStreams = &open
	if tunnels == nil {
		tunnels = []struct {
			ConnectedSince   time.Time `json:"connected_since"`
			DataplaneReplica string    `json:"dataplane_replica"`
		}{}
	}
	out.Tunnels = &tunnels
	return out
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func rayTarget(c store.Ray) adminaudit.Target {
	return adminaudit.Target{Type: "ray", ID: c.ID, Name: c.Name}
}

// ListRays implements GET /rays.
func (s *Server) ListRays(ctx context.Context, req adminapi.ListRaysRequestObject) (adminapi.ListRaysResponseObject, error) {
	page, err := store.ParsePage(req.Params.Cursor, req.Params.Limit)
	if err != nil {
		return nil, badRequest(err)
	}
	group := ""
	if req.Params.RayGroupId != nil {
		group = req.Params.RayGroupId.String()
	}
	out := adminapi.ListRays200JSONResponse{Items: []adminapi.Ray{}}
	// The state filter applies to the live state, so pages are filled by
	// reading on until limit matching rays are found.
	for {
		rows, err := store.ListRays(ctx, s.Store.Pool, page, group)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			c := s.rayToAPI(r)
			if req.Params.State != nil && string(*c.State) != string(*req.Params.State) {
				continue
			}
			out.Items = append(out.Items, c)
			if len(out.Items) == page.Limit {
				if next := store.NextCursor(r.ID, page.Limit, page.Limit); next != "" {
					out.NextCursor = &next
				}
				return out, nil
			}
		}
		if len(rows) < page.Limit {
			return out, nil
		}
		page.After = rows[len(rows)-1].ID
	}
}

// GetRay implements GET /rays/{id}.
func (s *Server) GetRay(ctx context.Context, req adminapi.GetRayRequestObject) (adminapi.GetRayResponseObject, error) {
	row, err := store.GetRay(ctx, s.Store.Pool, req.Id.String(), false)
	if err != nil {
		return nil, err
	}
	c := s.rayToAPI(row)
	return adminapi.GetRay200JSONResponse{Body: c, Headers: adminapi.GetRay200ResponseHeaders{ETag: c.Etag}}, nil
}

// UpdateRay implements PATCH /rays/{id} (name, description).
func (s *Server) UpdateRay(ctx context.Context, req adminapi.UpdateRayRequestObject) (adminapi.UpdateRayResponseObject, error) {
	var out adminapi.Ray
	err := s.Store.Tx(ctx, func(tx pgx.Tx) error {
		cur, err := store.GetRay(ctx, tx, req.Id.String(), true)
		if err != nil {
			return err
		}
		if err := checkIfMatch(req.Params.IfMatch, cur.Version); err != nil {
			return err
		}
		before := s.rayToAPI(cur)
		next := cur
		if req.Body.Name != nil {
			next.Name = *req.Body.Name
		}
		mergepatch.Ptr(&next.Description, req.Body.Description)
		row, err := store.UpdateRay(ctx, tx, next)
		if err != nil {
			return err
		}
		out = s.rayToAPI(row)
		if _, err := store.BumpRevision(ctx, tx, "ray updated"); err != nil {
			return err
		}
		ev, err := adminaudit.New(ctx, adminaudit.ActionUpdate, rayTarget(row), auditRay(before), auditRay(out),
			map[string]any{"etag_before": ETag(cur.Version), "etag_after": ETag(row.Version)})
		if err != nil {
			return err
		}
		return adminaudit.Append(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	return adminapi.UpdateRay200JSONResponse{Body: out, Headers: adminapi.UpdateRay200ResponseHeaders{ETag: out.Etag}}, nil
}

// auditRay keeps the administrative fields of a ray; live
// state (tunnels, streams) is not a change and stays out of the audit log.
func auditRay(c adminapi.Ray) map[string]any {
	return map[string]any{"name": c.Name, "description": c.Description, "ray_group_id": c.RayGroupId,
		"revoked_at": c.RevokedAt, "revocation_reason": c.RevocationReason}
}

// DeleteRay implements DELETE /rays/{id}: only a revoked
// ray, or one that never connected, can be removed (IF-1).
//
// Deleting must never leave a valid certificate behind (FR-CON-05):
//
//  1. A ray that is not revoked yet is marked revoked (reason
//     "deleted") and audited in its own transaction, as the revoke action
//     does, so WS11's ray observer finds nothing left to change.
//  2. WS11 revokes its certificates. The call is idempotent and is made for
//     every ray with a certificate, revoked or not, so a certificate
//     revocation that failed earlier is retried here. A failure answers 503
//     and keeps the row, so the call can be repeated.
//  3. The row is deleted and audited.
//
// Without a certificate revoker a ray with a certificate cannot be
// deleted.
func (s *Server) DeleteRay(ctx context.Context, req adminapi.DeleteRayRequestObject) (adminapi.DeleteRayResponseObject, error) {
	id := req.Id.String()
	cur, err := store.GetRay(ctx, s.Store.Pool, id, false)
	if err != nil {
		return nil, err
	}
	if err := checkIfMatch(req.Params.IfMatch, cur.Version); err != nil {
		return nil, err
	}
	if err := s.checkDeletable(cur); err != nil {
		return nil, err
	}
	// expect is the row version the delete must find: the client's, or
	// the one this call's own revocation left.
	expect := cur.Version
	if cur.CertificateSerial != nil {
		if cur.AdminState != store.RayRevoked {
			if expect, err = s.revokeForDelete(ctx, id, req.Params.IfMatch); err != nil {
				return nil, err
			}
		}
		if err := s.Certificates.RevokeRay(ctx, id, rayDeletedReason); err != nil && !errors.Is(err, contracts.ErrNotFound) {
			return nil, problem.Wrap(err, problem.KindUnavailable,
				"the ray is revoked, but its certificates could not be revoked yet, so it was not deleted; fetch it again and repeat the call")
		}
		if s.Revoker != nil {
			// A ray that never connected holds no grants; this only
			// matters for one revoked earlier whose grant revocation failed.
			if err := s.Revoker.RevokeRay(ctx, id, rayDeletedReason); err != nil {
				return nil, problem.Wrap(err, problem.KindUnavailable,
					"the ray is revoked, but its grants could not be revoked yet, so it was not deleted; fetch it again and repeat the call")
			}
		}
	}
	err = s.Store.Tx(ctx, func(tx pgx.Tx) error {
		cur, err := store.GetRay(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if cur.Version != expect {
			return problem.New(problem.KindPreconditionFailed, "the ray changed; fetch it again")
		}
		if err := s.checkDeletable(cur); err != nil {
			return err
		}
		before := s.rayToAPI(cur)
		if err := store.DeleteRay(ctx, tx, cur.ID); err != nil {
			return err
		}
		if _, err := store.BumpRevision(ctx, tx, "ray deleted"); err != nil {
			return err
		}
		ev, err := adminaudit.New(ctx, adminaudit.ActionDelete, rayTarget(cur), auditRay(before), nil, nil)
		if err != nil {
			return err
		}
		return adminaudit.Append(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	return adminapi.DeleteRay204Response{}, nil
}

// revokeForDelete marks a ray that is about to be deleted revoked
// and audits it like the revoke action, in one transaction, and returns the
// new row version.
func (s *Server) revokeForDelete(ctx context.Context, id, ifMatch string) (int64, error) {
	var version int64
	err := s.Store.Tx(ctx, func(tx pgx.Tx) error {
		cur, err := store.GetRay(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if err := checkIfMatch(ifMatch, cur.Version); err != nil {
			return err
		}
		if err := s.checkDeletable(cur); err != nil {
			return err
		}
		before := s.rayToAPI(cur)
		now := time.Now().UTC()
		reason := rayDeletedReason
		next := cur
		next.AdminState = store.RayRevoked
		next.RevokedAt = &now
		next.RevocationReason = &reason
		row, err := store.UpdateRay(ctx, tx, next)
		if err != nil {
			return err
		}
		version = row.Version
		if _, err := store.BumpRevision(ctx, tx, "ray revoked"); err != nil {
			return err
		}
		ev, err := adminaudit.New(ctx, adminaudit.ActionInvoke, rayTarget(row), auditRay(before), auditRay(s.rayToAPI(row)),
			map[string]any{"operation": "revoke", "reason": reason})
		if err != nil {
			return err
		}
		return adminaudit.Append(ctx, tx, ev)
	})
	return version, err
}

// rayDeletedReason is the revocation reason of a ray deleted
// without an explicit revocation.
const rayDeletedReason = "deleted"

// checkDeletable refuses to delete a ray that is not revoked and has
// connected (it has a last_seen_at or a tunnel), and one with a certificate
// when no certificate revoker is configured.
func (s *Server) checkDeletable(c store.Ray) error {
	if c.CertificateSerial != nil && s.Certificates == nil {
		return problem.New(problem.KindConflict, "the ray holds a certificate and no certificate authority is configured to revoke it")
	}
	if c.AdminState == store.RayRevoked {
		return nil
	}
	if c.LastSeenAt != nil || (s.Runtime != nil && len(s.Runtime.RayTunnels(c.ID)) > 0) {
		return problem.New(problem.KindConflict, "revoke the ray before deleting it")
	}
	return nil
}

// RevokeRay implements POST /rays/{id}:revoke (FR-CON-05). The
// state change and its audit entry commit together; the new configuration
// revision marks the ray revoked in every group configuration (IF-2:
// its tunnels are closed and refused), and WS3's
// GrantRevoker closes its tunnels and grants. WS11 puts its certificates on
// the revocation list and refuses their renewal. The action is idempotent,
// so repeating it retries a failed certificate or grant revocation.
func (s *Server) RevokeRay(ctx context.Context, req adminapi.RevokeRayRequestObject) (adminapi.RevokeRayResponseObject, error) {
	var out adminapi.Ray
	reason := req.Body.Reason
	err := s.Store.Tx(ctx, func(tx pgx.Tx) error {
		cur, err := store.GetRay(ctx, tx, req.Id.String(), true)
		if err != nil {
			return err
		}
		if req.Params.IfMatch != nil {
			if err := checkIfMatch(*req.Params.IfMatch, cur.Version); err != nil {
				return err
			}
		}
		if cur.AdminState == store.RayRevoked {
			out = s.rayToAPI(cur)
			return nil
		}
		before := s.rayToAPI(cur)
		now := time.Now().UTC()
		next := cur
		next.AdminState = store.RayRevoked
		next.RevokedAt = &now
		next.RevocationReason = &reason
		row, err := store.UpdateRay(ctx, tx, next)
		if err != nil {
			return err
		}
		out = s.rayToAPI(row)
		if _, err := store.BumpRevision(ctx, tx, "ray revoked"); err != nil {
			return err
		}
		ev, err := adminaudit.New(ctx, adminaudit.ActionInvoke, rayTarget(row), auditRay(before), auditRay(out),
			map[string]any{"operation": "revoke", "reason": reason})
		if err != nil {
			return err
		}
		return adminaudit.Append(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	// Both revocations run even if one fails, so a WS11 outage does not
	// keep the ray's tunnels open (FR-CON-05). The ray is
	// revoked in the configuration either way; repeating the idempotent
	// call retries what failed.
	var errs []error
	if s.Certificates != nil {
		// A ray that never enrolled has no certificate to revoke.
		if err := s.Certificates.RevokeRay(ctx, req.Id.String(), reason); err != nil && !errors.Is(err, contracts.ErrNotFound) {
			errs = append(errs, fmt.Errorf("certificates: %w", err))
		}
	}
	if s.Revoker != nil {
		if err := s.Revoker.RevokeRay(ctx, req.Id.String(), reason); err != nil {
			errs = append(errs, fmt.Errorf("grants: %w", err))
		}
	}
	if len(errs) > 0 {
		return nil, problem.Wrap(errors.Join(errs...), problem.KindUnavailable,
			"the ray is revoked, but its certificates or grants could not be revoked yet; repeat the call without If-Match or with the current ETag")
	}
	return adminapi.RevokeRay200JSONResponse{Body: out, Headers: adminapi.RevokeRay200ResponseHeaders{ETag: out.Etag}}, nil
}
