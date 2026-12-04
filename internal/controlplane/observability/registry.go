package observability

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// Component kinds as stored and as named in the Admin API.
const (
	kindControlPlane = "controlplane"
	kindDataPlane    = "dataplane"
	kindRay          = "ray"
)

// statusName stores a ComponentStatus as its lower-case name without the
// prefix, for example "ready" or "degraded".
func statusName(s commonv1.ComponentStatus) string {
	return strings.ToLower(strings.TrimPrefix(s.String(), "COMPONENT_STATUS_"))
}

// componentID is the Admin API ID of a component: the external key when it
// is already a UUID (rays, and replicas named by UUID), otherwise a
// new UUIDv7.
func componentID(key string) (uuid.UUID, error) {
	if u, err := uuid.Parse(key); err == nil {
		return u, nil
	}
	return uuid.NewV7()
}

// upsertComponent records that a component reported. Fields left at their
// zero value keep the stored value, except last_seen_at.
type componentReport struct {
	kind, key, name, version, status string
	revision                         uint64
	group                            string
	seen                             time.Time
}

func upsertComponent(ctx context.Context, q pgx.Tx, r componentReport) error {
	id, err := componentID(r.key)
	if err != nil {
		return err
	}
	if r.name == "" {
		r.name = r.key
	}
	var group *uuid.UUID
	if g, err := uuid.Parse(r.group); err == nil {
		group = &g
	}
	_, err = q.Exec(ctx, `
INSERT INTO components (id, kind, external_key, name, version, status, config_revision, ray_group, first_seen_at, last_seen_at)
VALUES ($1, $2, $3, $4, $5, coalesce(nullif($6, ''), 'unspecified'), $7, $8, $9, $9)
ON CONFLICT (kind, external_key) DO UPDATE SET
    version         = coalesce(nullif(EXCLUDED.version, ''), components.version),
    status          = CASE WHEN $6 = '' THEN components.status ELSE EXCLUDED.status END,
    config_revision = CASE WHEN $7 = 0 THEN components.config_revision ELSE EXCLUDED.config_revision END,
    ray_group = coalesce(EXCLUDED.ray_group, components.ray_group),
    last_seen_at    = greatest(components.last_seen_at, EXCLUDED.last_seen_at)`,
		id, r.kind, r.key, r.name, r.version, r.status, int64(min(r.revision, math.MaxInt64)), group, r.seen)
	return err
}

func (s *Service) inTx(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.o.Pool, fn)
}

// ReportComponentState records ComponentState events relayed by WS1's
// TelemetryService (contracts.ComponentStateSink). The receive time, not
// the reporter's clock, counts as last seen.
func (s *Service) ReportComponentState(ctx context.Context, states []*edgev1.ComponentState) error {
	now := s.now()
	return s.inTx(ctx, func(tx pgx.Tx) error {
		for _, st := range states {
			var kind string
			switch st.GetKind() {
			case edgev1.ComponentKind_COMPONENT_KIND_DATA_PLANE:
				kind = kindDataPlane
			case edgev1.ComponentKind_COMPONENT_KIND_RAY:
				kind = kindRay
			default:
				continue
			}
			if st.GetComponentId() == "" {
				continue
			}
			status := ""
			if st.GetStatus() != commonv1.ComponentStatus_COMPONENT_STATUS_UNSPECIFIED {
				status = statusName(st.GetStatus())
			}
			if err := upsertComponent(ctx, tx, componentReport{
				kind: kind, key: st.GetComponentId(), version: st.GetVersion(),
				status: status, revision: st.GetConfigRevision(), seen: now,
			}); err != nil {
				return fmt.Errorf("observability: record component state: %w", err)
			}
		}
		return nil
	})
}

// ReportTunnels records a data plane replica's tunnel report (WS1's
// TunnelRegistryService, contracts.ComponentStateSink): the replica counts
// as seen, a full report replaces its tunnel list, a partial one updates the
// listed tunnels, and every ray with an open tunnel counts as seen
// with the version, status and revision from its latest health message.
func (s *Service) ReportTunnels(ctx context.Context, replicaID string, report *edgev1.ReportTunnelsRequest) error {
	if replicaID == "" {
		return nil
	}
	now := s.now()
	return s.inTx(ctx, func(tx pgx.Tx) error {
		if err := upsertComponent(ctx, tx, componentReport{
			kind: kindDataPlane, key: replicaID, status: statusName(commonv1.ComponentStatus_COMPONENT_STATUS_READY),
			revision: report.GetConfigRevision(), seen: now,
		}); err != nil {
			return fmt.Errorf("observability: record data plane: %w", err)
		}
		if report.GetFull() {
			if _, err := tx.Exec(ctx, `DELETE FROM component_tunnels WHERE replica_key = $1`, replicaID); err != nil {
				return err
			}
		}
		for _, t := range report.GetTunnels() {
			if t.GetTunnelId() == "" || t.GetRayId() == "" {
				continue
			}
			var state string
			switch t.GetState() {
			case edgev1.TunnelState_TUNNEL_STATE_CONNECTED:
				state = "connected"
			case edgev1.TunnelState_TUNNEL_STATE_DRAINING:
				state = "draining"
			default:
				if _, err := tx.Exec(ctx, `DELETE FROM component_tunnels WHERE replica_key = $1 AND tunnel_id = $2`, replicaID, t.GetTunnelId()); err != nil {
					return err
				}
				continue
			}
			var connectedAt *time.Time
			if t.GetConnectedAt() != nil {
				c := t.GetConnectedAt().AsTime()
				connectedAt = &c
			}
			if _, err := tx.Exec(ctx, `
INSERT INTO component_tunnels (replica_key, tunnel_id, ray_key, state, connected_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (replica_key, tunnel_id) DO UPDATE SET
    ray_key = EXCLUDED.ray_key, state = EXCLUDED.state,
    connected_at = EXCLUDED.connected_at, updated_at = EXCLUDED.updated_at`,
				replicaID, t.GetTunnelId(), t.GetRayId(), state, connectedAt, now); err != nil {
				return err
			}
			status := ""
			if t.GetStatus() != commonv1.ComponentStatus_COMPONENT_STATUS_UNSPECIFIED {
				status = statusName(t.GetStatus())
			}
			if err := upsertComponent(ctx, tx, componentReport{
				kind: kindRay, key: t.GetRayId(), version: t.GetRayVersion(),
				status: status, revision: t.GetRayConfigRevision(), group: t.GetRayGroupId(), seen: now,
			}); err != nil {
				return fmt.Errorf("observability: record ray: %w", err)
			}
		}
		return nil
	})
}

// componentRow is one row of components with the derived tunnel state.
type componentRow struct {
	id                      uuid.UUID
	kind, key, name         string
	version, status         string
	revision                int64
	group                   *uuid.UUID
	firstSeen, lastSeen     time.Time
	offlineSince, behindSin *time.Time
	// For rays: open tunnels on replicas that reported recently.
	tunnelsConnected, tunnelsDraining int
}

// loadComponents reads the registry. Tunnels count only while their replica
// reported within ReportStale.
func (s *Service) loadComponents(ctx context.Context, now time.Time) ([]componentRow, error) {
	rows, err := s.o.Pool.Query(ctx, `
SELECT c.id, c.kind, c.external_key, c.name, c.version, c.status, c.config_revision, c.ray_group,
       c.first_seen_at, c.last_seen_at, c.offline_since, c.behind_since,
       count(t.tunnel_id) FILTER (WHERE t.state = 'connected'),
       count(t.tunnel_id) FILTER (WHERE t.state = 'draining')
FROM components c
LEFT JOIN component_tunnels t ON c.kind = 'ray' AND t.ray_key = c.external_key
    AND EXISTS (SELECT 1 FROM components r WHERE r.kind = 'dataplane' AND r.external_key = t.replica_key AND r.last_seen_at >= $1)
GROUP BY c.id
ORDER BY c.kind, c.name, c.id`, now.Add(-s.th.ReportStale))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (componentRow, error) {
		var c componentRow
		err := r.Scan(&c.id, &c.kind, &c.key, &c.name, &c.version, &c.status, &c.revision, &c.group,
			&c.firstSeen, &c.lastSeen, &c.offlineSince, &c.behindSin, &c.tunnelsConnected, &c.tunnelsDraining)
		return c, err
	})
}

// fresh reports whether a replica reported recently. Rays are fresh
// while they hold a tunnel.
func (s *Service) fresh(c componentRow, now time.Time) bool {
	if c.kind == kindRay {
		return c.tunnelsConnected+c.tunnelsDraining > 0
	}
	return !c.lastSeen.Before(now.Add(-s.th.ReportStale))
}

// replaced returns the control plane and data plane replicas that stopped
// reporting and have a successor (Thresholds.ReplacementWindow, ADR-0030,
// #171). Each kind is matched as a whole, one to one: the stale replicas,
// earliest stopped first, each take at most one successor of the same kind
// that was first seen
//   - after the stale replica's last report minus ReplacementWindow (a
//     rolling update starts the new pod shortly before it stops the old
//     one), and
//   - at least ReplacementWindow after the stale replica was first seen, so
//     replicas that started together (an install, one rollout) never count
//     as each other's replacement.
//
// A successor may itself have stopped since: the rows of replaced replicas
// stay in the registry until ReplicaRetention, so the replicas of an earlier
// rollout keep their successors and a later loss among those successors
// finds none. A replica lost without a replacement, a scale-down and a node
// that comes back with fewer replicas therefore stay down until
// ReplicaRetention. Replaced replicas are hidden, never deleted early.
func (s *Service) replaced(rows []componentRow, now time.Time) map[uuid.UUID]bool {
	out := map[uuid.UUID]bool{}
	byKind := map[string][]componentRow{}
	for _, r := range rows {
		if r.kind == kindControlPlane || r.kind == kindDataPlane {
			byKind[r.kind] = append(byKind[r.kind], r)
		}
	}
	for _, reps := range byKind {
		var stale []componentRow
		for _, c := range reps {
			if !s.fresh(c, now) {
				stale = append(stale, c)
			}
		}
		sort.SliceStable(stale, func(i, j int) bool {
			if !stale[i].lastSeen.Equal(stale[j].lastSeen) {
				return stale[i].lastSeen.Before(stale[j].lastSeen)
			}
			return stale[i].key < stale[j].key
		})
		used := map[uuid.UUID]bool{}
		for _, st := range stale {
			after := st.lastSeen.Add(-s.th.ReplacementWindow)
			if t := st.firstSeen.Add(s.th.ReplacementWindow); t.After(after) {
				after = t
			}
			best := -1
			for i, r := range reps {
				if used[r.id] || !r.firstSeen.After(after) {
					continue
				}
				if best < 0 || r.firstSeen.Before(reps[best].firstSeen) ||
					r.firstSeen.Equal(reps[best].firstSeen) && r.key < reps[best].key {
					best = i
				}
			}
			if best >= 0 {
				used[reps[best].id] = true
				out[st.id] = true
			}
		}
	}
	return out
}

// visible leaves out replaced replicas (see replaced): the dashboard,
// /status.json and issue detection all read the registry through it.
func (s *Service) visible(rows []componentRow, now time.Time) []componentRow {
	repl := s.replaced(rows, now)
	out := make([]componentRow, 0, len(rows))
	for _, c := range rows {
		if !repl[c.id] {
			out = append(out, c)
		}
	}
	return out
}

// expireReplicas removes control plane and data plane replicas that have
// not reported for ReplicaRetention while another replica of the same kind
// still reports (Thresholds.ReplicaRetention, ADR-0030). Replaced replicas
// are only hidden before that (see replaced), so their rows remain as
// evidence for matching. Their open component_down and revision_drift
// issues resolve when the issues of this detection run are stored (or of
// the next run, if storing fails), because those categories are evaluated
// over the remaining, visible components.
func (s *Service) expireReplicas(ctx context.Context, now time.Time) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
DELETE FROM components c
WHERE c.kind IN ('controlplane', 'dataplane') AND c.last_seen_at < $1
  AND EXISTS (SELECT 1 FROM components f WHERE f.kind = c.kind AND f.last_seen_at >= $2)
RETURNING c.kind, c.external_key, c.last_seen_at`,
			now.Add(-s.th.ReplicaRetention), now.Add(-s.th.ReportStale))
		if err != nil {
			return err
		}
		type gone struct {
			kind, key string
			last      time.Time
		}
		removed, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (gone, error) {
			var g gone
			err := r.Scan(&g.kind, &g.key, &g.last)
			return g, err
		})
		if err != nil {
			return err
		}
		for _, g := range removed {
			s.log.Info("replica left the component registry", "kind", g.kind, "replica", g.key, "last_seen", g.last.UTC())
			switch g.kind {
			case kindDataPlane:
				if _, err := tx.Exec(ctx, `DELETE FROM component_tunnels WHERE replica_key = $1`, g.key); err != nil {
					return err
				}
			case kindControlPlane:
				// The accounted integrity count stays, so a replica that
				// returns under the same name is not counted twice.
				if _, err := tx.Exec(ctx, `DELETE FROM observability_samples WHERE replica = $1 AND metric <> $2`, g.key, sampleIntegritySeen); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
