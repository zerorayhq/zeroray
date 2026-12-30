package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

// SettingsKey is the settings row that holds the system settings document.
const SettingsKey = "system"

// SettingsRow is one row of the settings table.
type SettingsRow struct {
	Key       string
	Value     []byte // JSON
	Version   int64
	UpdatedAt time.Time
}

func scanSettings(row pgx.Row) (SettingsRow, error) {
	var s SettingsRow
	var v string
	err := row.Scan(&s.Key, &v, &s.Version, &s.UpdatedAt)
	s.Value = []byte(v)
	return s, mapErr(err)
}

// GetSettings returns the settings row; ErrNotFound when it was never
// written (the caller then uses the defaults).
func GetSettings(ctx context.Context, q Querier, key string, forUpdate bool) (SettingsRow, error) {
	sql := `SELECT key, value::text, row_version, updated_at FROM settings WHERE key = $1`
	if forUpdate {
		sql += ` FOR UPDATE`
	}
	return scanSettings(q.QueryRow(ctx, sql, key))
}

// EnsureSettings inserts the default value when the row does not exist and
// returns the stored row, locked for update.
func EnsureSettings(ctx context.Context, q Querier, key string, defaults []byte) (SettingsRow, error) {
	if _, err := q.Exec(ctx, `INSERT INTO settings (key, value) VALUES ($1, $2::jsonb) ON CONFLICT (key) DO NOTHING`, key, string(defaults)); err != nil {
		return SettingsRow{}, err
	}
	return GetSettings(ctx, q, key, true)
}

// PutSettings replaces the value and increments the version.
func PutSettings(ctx context.Context, q Querier, key string, value []byte) (SettingsRow, error) {
	return scanSettings(q.QueryRow(ctx, `UPDATE settings SET value = $2::jsonb, row_version = row_version + 1, updated_at = now()
		WHERE key = $1 RETURNING key, value::text, row_version, updated_at`, key, string(value)))
}

// TunnelReport is a row of dataplane_tunnel_reports.
type TunnelReport struct {
	ReplicaID           string
	PeerAddress         string
	Report              []byte // serialized edgev1.ReportTunnelsRequest
	ControlPlaneReplica string
	UpdatedAt           time.Time
	// ConfigRevision is the report's config_revision, kept in its own
	// column for the ACME challenge publisher (ADR-0076).
	ConfigRevision uint64
}

// PutTunnelReport stores the latest full tunnel state of a data plane
// replica, bumps the tunnel map generation and announces it (ADR-0017).
//
// The upsert commits before the generation is drawn: nextval is not
// transactional, so a generation drawn in the same transaction would be
// visible to other replicas before the report it stands for, and they
// could build two different maps under one generation (IF-4
// TunnelMap.generation increases with every change). Two statements, so
// two round trips and two commits; there were three before (#409,
// ADR-0091). q must therefore not be a transaction.
func PutTunnelReport(ctx context.Context, q Querier, r TunnelReport) error {
	if _, err := q.Exec(ctx, `INSERT INTO dataplane_tunnel_reports (replica_id, peer_address, report, controlplane_replica, config_revision, updated_at)
		VALUES ($1, $2, $3, $4, $5, now())
		ON CONFLICT (replica_id) DO UPDATE SET peer_address = EXCLUDED.peer_address, report = EXCLUDED.report,
			controlplane_replica = EXCLUDED.controlplane_replica, config_revision = EXCLUDED.config_revision, updated_at = now()`,
		r.ReplicaID, r.PeerAddress, r.Report, r.ControlPlaneReplica, int64(min(r.ConfigRevision, math.MaxInt64))); err != nil {
		return err
	}
	if _, err := q.Exec(ctx, `SELECT nextval('tunnel_map_generation'), pg_notify($1, $2)`, TunnelChannel, r.ReplicaID); err != nil {
		return fmt.Errorf("%w: %w", ErrTunnelReportUnannounced, err)
	}
	return nil
}

// ErrTunnelReportUnannounced is returned by PutTunnelReport when the report
// was stored but the new map generation and its notification failed; the
// periodic rebuild distributes the stored report.
var ErrTunnelReportUnannounced = errors.New("store: tunnel report stored, map generation not announced")

// DeleteStaleTunnelReports removes reports older than maxAge and reports
// whether any row was removed (the map generation is then bumped).
func DeleteStaleTunnelReports(ctx context.Context, q Querier, maxAge time.Duration) (bool, error) {
	tag, err := q.Exec(ctx, `DELETE FROM dataplane_tunnel_reports WHERE updated_at < now() - make_interval(secs => $1)`, maxAge.Seconds())
	if err != nil || tag.RowsAffected() == 0 {
		return false, err
	}
	if _, err := q.Exec(ctx, `SELECT nextval('tunnel_map_generation')`); err != nil {
		return true, err
	}
	_, err = q.Exec(ctx, `SELECT pg_notify($1, '')`, TunnelChannel)
	return true, err
}

// ExpireTunnelReport backdates the report of a data plane replica by age
// when its stream on this control plane replica ended, so that the cleanup
// removes it after the rest of the maximum age. A newer report from another
// stream is left alone.
func ExpireTunnelReport(ctx context.Context, q Querier, replicaID, controlPlaneReplica string, age time.Duration) error {
	_, err := q.Exec(ctx, `UPDATE dataplane_tunnel_reports SET updated_at = now() - make_interval(secs => $3)
		WHERE replica_id = $1 AND controlplane_replica = $2 AND updated_at > now() - make_interval(secs => $3)`,
		replicaID, controlPlaneReplica, age.Seconds())
	return err
}

// TunnelReports returns every stored report and the current map
// generation.
func TunnelReports(ctx context.Context, q Querier) ([]TunnelReport, uint64, error) {
	var gen int64
	if err := q.QueryRow(ctx, `SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM tunnel_map_generation`).Scan(&gen); err != nil {
		return nil, 0, err
	}
	rows, err := q.Query(ctx, `SELECT replica_id, peer_address, report, controlplane_replica, updated_at
		FROM dataplane_tunnel_reports ORDER BY replica_id`)
	if err != nil {
		return nil, 0, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (TunnelReport, error) {
		var t TunnelReport
		err := r.Scan(&t.ReplicaID, &t.PeerAddress, &t.Report, &t.ControlPlaneReplica, &t.UpdatedAt)
		return t, err
	})
	return out, nonNegative(gen), err
}
