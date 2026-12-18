package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// RayGroup is a row of the ray_groups table.
type RayGroup struct {
	ID          string
	Name        string
	Description *string
	// ManagedBy is the ownership marker (ADR-0085); nil when no tool
	// manages the group.
	ManagedBy *ManagedBy
	Version   int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

const groupColumns = `id::text, name, description, managed_by_tool, managed_by_id, row_version, created_at, updated_at`

func scanGroup(row pgx.Row) (RayGroup, error) {
	var g RayGroup
	var mbTool, mbID *string
	err := row.Scan(&g.ID, &g.Name, &g.Description, &mbTool, &mbID, &g.Version, &g.CreatedAt, &g.UpdatedAt)
	g.ManagedBy = scanManagedBy(mbTool, mbID)
	return g, mapErr(err)
}

// GetRayGroup returns one group; forUpdate locks the row.
func GetRayGroup(ctx context.Context, q Querier, id string, forUpdate bool) (RayGroup, error) {
	if !ValidID(id) {
		return RayGroup{}, ErrNotFound
	}
	sql := `SELECT ` + groupColumns + ` FROM ray_groups WHERE id = $1`
	if forUpdate {
		sql += ` FOR UPDATE`
	}
	return scanGroup(q.QueryRow(ctx, sql, id))
}

// ListRayGroups returns one page of groups ordered by ID, narrowed by the
// ownership marker filter f.
func ListRayGroups(ctx context.Context, q Querier, p Page, f ManagedByFilter) ([]RayGroup, error) {
	rows, err := q.Query(ctx, `SELECT `+groupColumns+` FROM ray_groups WHERE id > $1
		AND ($3::text IS NULL OR managed_by_tool = $3)
		AND ($4::text IS NULL OR managed_by_id = $4)
		ORDER BY id LIMIT $2`, afterID(p), p.Limit, f.Tool, f.ID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (RayGroup, error) { return scanGroup(r) })
}

// AllRayGroups returns every group ordered by ID.
func AllRayGroups(ctx context.Context, q Querier) ([]RayGroup, error) {
	rows, err := q.Query(ctx, `SELECT `+groupColumns+` FROM ray_groups ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (RayGroup, error) { return scanGroup(r) })
}

// InsertRayGroup inserts a group.
func InsertRayGroup(ctx context.Context, q Querier, g RayGroup) (RayGroup, error) {
	return scanGroup(q.QueryRow(ctx, `INSERT INTO ray_groups (id, name, description, managed_by_tool, managed_by_id)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING `+groupColumns, g.ID, g.Name, g.Description, g.ManagedBy.tool(), g.ManagedBy.id()))
}

// UpdateRayGroup writes name, description and the ownership marker and
// increments the version.
func UpdateRayGroup(ctx context.Context, q Querier, g RayGroup) (RayGroup, error) {
	return scanGroup(q.QueryRow(ctx, `UPDATE ray_groups SET name = $2, description = $3,
		managed_by_tool = $4, managed_by_id = $5,
		row_version = row_version + 1, updated_at = now() WHERE id = $1 RETURNING `+groupColumns,
		g.ID, g.Name, g.Description, g.ManagedBy.tool(), g.ManagedBy.id()))
}

// DeleteRayGroup deletes a group; ErrInUse while rays or
// applications reference it.
func DeleteRayGroup(ctx context.Context, q Querier, id string) error {
	tag, err := q.Exec(ctx, `DELETE FROM ray_groups WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Ray admin states (column admin_state).
const (
	RayActive   = "active"
	RayDisabled = "disabled"
	RayRevoked  = "revoked"
)

// Ray is a row of the rays table.
type Ray struct {
	ID                    string
	RayGroupID            string
	Name                  string
	Description           *string
	Hostname              *string
	SoftwareVersion       *string
	AdminState            string
	CertificateSerial     *string
	CertificateNotAfter   *time.Time
	CertificateRenewAfter *time.Time
	EnrolledAt            *time.Time
	LastSeenAt            *time.Time
	RevokedAt             *time.Time
	RevocationReason      *string
	Version               int64
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

const rayColumns = `id::text, ray_group_id::text, name, description, hostname, software_version, admin_state,
	certificate_serial, certificate_not_after, certificate_renew_after, enrolled_at, last_seen_at,
	revoked_at, revocation_reason, row_version, created_at, updated_at`

func scanRay(row pgx.Row) (Ray, error) {
	var c Ray
	err := row.Scan(&c.ID, &c.RayGroupID, &c.Name, &c.Description, &c.Hostname, &c.SoftwareVersion, &c.AdminState,
		&c.CertificateSerial, &c.CertificateNotAfter, &c.CertificateRenewAfter, &c.EnrolledAt, &c.LastSeenAt,
		&c.RevokedAt, &c.RevocationReason, &c.Version, &c.CreatedAt, &c.UpdatedAt)
	return c, mapErr(err)
}

// GetRay returns one ray; forUpdate locks the row.
func GetRay(ctx context.Context, q Querier, id string, forUpdate bool) (Ray, error) {
	if !ValidID(id) {
		return Ray{}, ErrNotFound
	}
	sql := `SELECT ` + rayColumns + ` FROM rays WHERE id = $1`
	if forUpdate {
		sql += ` FOR UPDATE`
	}
	return scanRay(q.QueryRow(ctx, sql, id))
}

// ListRays returns one page of rays ordered by ID, optionally
// of one group.
func ListRays(ctx context.Context, q Querier, p Page, groupID string) ([]Ray, error) {
	rows, err := q.Query(ctx, `SELECT `+rayColumns+` FROM rays
		WHERE id > $1 AND ($2 = '' OR ray_group_id::text = $2) ORDER BY id LIMIT $3`, afterID(p), groupID, p.Limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Ray, error) { return scanRay(r) })
}

// AllRays returns every ray ordered by ID.
func AllRays(ctx context.Context, q Querier) ([]Ray, error) {
	rows, err := q.Query(ctx, `SELECT `+rayColumns+` FROM rays ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Ray, error) { return scanRay(r) })
}

// InsertRay records an enrolled ray. Rays are created by
// enrollment (IF-4), not by the Admin API: package rayreg calls this
// from WS11's enrollment transaction (issue #94).
func InsertRay(ctx context.Context, q Querier, c Ray) (Ray, error) {
	return scanRay(q.QueryRow(ctx, `INSERT INTO rays
		(id, ray_group_id, name, description, hostname, software_version, admin_state,
		 certificate_serial, certificate_not_after, certificate_renew_after, enrolled_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING `+rayColumns,
		c.ID, c.RayGroupID, c.Name, c.Description, c.Hostname, c.SoftwareVersion, c.AdminState,
		c.CertificateSerial, c.CertificateNotAfter, c.CertificateRenewAfter, c.EnrolledAt))
}

// UpdateRay writes name, description and the revocation columns and
// increments the version.
func UpdateRay(ctx context.Context, q Querier, c Ray) (Ray, error) {
	return scanRay(q.QueryRow(ctx, `UPDATE rays SET name = $2, description = $3, admin_state = $4,
		revoked_at = $5, revocation_reason = $6, row_version = row_version + 1, updated_at = now()
		WHERE id = $1 RETURNING `+rayColumns, c.ID, c.Name, c.Description, c.AdminState, c.RevokedAt, c.RevocationReason))
}

// DeleteRay deletes a ray.
func DeleteRay(ctx context.Context, q Querier, id string) error {
	tag, err := q.Exec(ctx, `DELETE FROM rays WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// CountRaysByGroup returns the number of rays per group.
func CountRaysByGroup(ctx context.Context, q Querier) (map[string]int, error) {
	rows, err := q.Query(ctx, `SELECT ray_group_id::text, count(*) FROM rays GROUP BY ray_group_id`)
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// RenewRayCertificate writes the certificate columns of a renewed
// ray, and its software version when version is not empty. It
// returns ErrNotFound when the ray has no row.
func RenewRayCertificate(ctx context.Context, q Querier, id, serial string, notAfter, renewAfter time.Time, version string) error {
	tag, err := q.Exec(ctx, `UPDATE rays SET certificate_serial = $2, certificate_not_after = $3,
		certificate_renew_after = $4, software_version = coalesce(nullif($5, ''), software_version),
		row_version = row_version + 1, updated_at = now() WHERE id = $1`, id, serial, notAfter, renewAfter, version)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkRayRevoked revokes a ray that is not revoked yet and
// reports whether it changed anything; an unknown or already revoked
// ray is left alone.
func MarkRayRevoked(ctx context.Context, q Querier, id, reason string, at time.Time) (bool, error) {
	if !ValidID(id) {
		return false, nil
	}
	tag, err := q.Exec(ctx, `UPDATE rays SET admin_state = 'revoked', revoked_at = $2, revocation_reason = $3,
		row_version = row_version + 1, updated_at = now() WHERE id = $1 AND admin_state <> 'revoked'`, id, at, reason)
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

// lastSeenGranularity bounds how often a ray's last_seen_at is
// rewritten while it stays connected, so tunnel reports every few seconds
// do not rewrite the row every time.
const lastSeenGranularity = time.Minute

// TouchRaysSeen sets last_seen_at of the listed rays to at,
// unless it is already within a minute of at. Only the timestamp changes:
// the row version, and so the ETag and the configuration, stay as they are.
// Unknown IDs are ignored.
func TouchRaysSeen(ctx context.Context, q Querier, ids []string, at time.Time) error {
	valid := make([]string, 0, len(ids))
	for _, id := range ids {
		if ValidID(id) {
			valid = append(valid, id)
		}
	}
	if len(valid) == 0 {
		return nil
	}
	_, err := q.Exec(ctx, `UPDATE rays SET last_seen_at = $2::timestamptz
		WHERE id = ANY($1::uuid[]) AND (last_seen_at IS NULL OR last_seen_at < $2::timestamptz - make_interval(secs => $3::double precision))`,
		valid, at, lastSeenGranularity.Seconds())
	return mapErr(err)
}
