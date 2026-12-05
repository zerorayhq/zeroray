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
	// For data plane replicas: since when the running control plane
	// replicas have been able to receive its reports (see watchedSince);
	// zero when unknown.
	watchedSince time.Time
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
	all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (componentRow, error) {
		var c componentRow
		err := r.Scan(&c.id, &c.kind, &c.key, &c.name, &c.version, &c.status, &c.revision, &c.group,
			&c.firstSeen, &c.lastSeen, &c.offlineSince, &c.behindSin, &c.tunnelsConnected, &c.tunnelsDraining)
		return c, err
	})
	if err != nil {
		return nil, err
	}
	s.setWatchedSince(all, now)
	return all, nil
}

// setWatchedSince sets watchedSince on the data plane rows whose silence
// may be due to a control plane restart (see watchedSince).
func (s *Service) setWatchedSince(all []componentRow, now time.Time) {
	since, stopped := s.watchedSince(all, now)
	if since.IsZero() || stopped.IsZero() {
		return
	}
	for i := range all {
		c := &all[i]
		// A replica that was already down when the last control plane
		// replica stopped reporting keeps counting from its own last report,
		// so a restart neither resolves nor reopens its component_down.
		if c.kind == kindDataPlane && !c.lastSeen.Add(s.th.ReportStale+s.th.ReplacementGrace).Before(stopped) {
			c.watchedSince = since
		}
	}
}

// watchedSince returns since, the earliest first report of the control
// plane replicas that report now, and stopped, the last report of the
// control plane replica that stopped reporting most recently (zero when
// none is in the registry). A data plane replica reports only over an edge
// link that a running control plane replica dialed, so while no control
// plane replica runs (a single replica restarting, or all of them) no data
// plane replica can report, and a successor reports only after the new
// control plane replica has started and dialed it (#198). Before since, a
// data plane replica's silence says nothing about it. Only a replica that
// still counted as up when the control plane replica stopped (stopped) is
// affected, which bounds the extra time: such a replica is down at most
// ReportStale plus ReplacementGrace after since.
func (s *Service) watchedSince(all []componentRow, now time.Time) (since, stopped time.Time) {
	for _, c := range all {
		if c.kind != kindControlPlane {
			continue
		}
		if !s.fresh(c, now) {
			if c.lastSeen.After(stopped) {
				stopped = c.lastSeen
			}
			continue
		}
		if since.IsZero() || c.firstSeen.Before(since) {
			since = c.firstSeen
		}
	}
	return since, stopped
}

// fresh reports whether a replica reported recently. Rays are fresh
// while they hold a tunnel.
func (s *Service) fresh(c componentRow, now time.Time) bool {
	if c.kind == kindRay {
		return c.tunnelsConnected+c.tunnelsDraining > 0
	}
	return !c.lastSeen.Before(now.Add(-s.th.ReportStale))
}

// down reports whether a visible component counts as down: a stale ray,
// or a control plane or data plane replica that has not reported for
// ReportStale plus ReplacementGrace. A replaced replica is not visible
// (see replaced), so within the grace a stale replica whose successor
// reports late is never shown down (#198). For a data plane replica the
// silence counts only from when the running control plane replicas could
// receive its reports (watchedSince): after a control plane restart its
// successor cannot report before the new control plane replica dials it.
func (s *Service) down(c componentRow, now time.Time) bool {
	if s.fresh(c, now) {
		return false
	}
	if c.kind != kindControlPlane && c.kind != kindDataPlane {
		return true
	}
	silentSince := c.lastSeen
	if c.watchedSince.After(silentSince) {
		silentSince = c.watchedSince
	}
	return silentSince.Before(now.Add(-s.th.ReportStale - s.th.ReplacementGrace))
}

// replaced returns the control plane and data plane replicas that stopped
// reporting and have a successor (Thresholds.ReplacementWindow and
// CohortWindow, ADR-0030, #171). Each kind is matched as a whole, one to
// one: each stale replica takes at most one successor of the same kind,
// and a valid successor was first seen
//   - after the stale replica's last report minus ReplacementWindow (a
//     rolling update starts the new pod shortly before it stops the old
//     one),
//   - after the stale replica was first seen itself, and
//   - outside its cohort: a replica of the same generation (see
//     generation) first seen within CohortWindow of the stale one, and
//     while the stale one still reported, started together with it (an
//     install, one rollout) and is its peer, not its replacement. One first
//     seen after the stale replica's last report is a replacement even
//     within CohortWindow (the same ReplicaSet recreated after a restore).
//
// Pairs are taken closest first (successor first seen nearest to the stale
// replica's last report), so that when successors run short the replicas
// that really lost theirs are the ones shown down; augmenting paths then
// give every stale replica that can still be matched a successor.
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
		for i, j := range s.matchSuccessors(stale, reps) {
			if j >= 0 {
				out[stale[i].id] = true
			}
		}
	}
	return out
}

// matchSuccessors returns, for each stale replica, the index in reps of
// its successor or -1 (see replaced).
func (s *Service) matchSuccessors(stale, reps []componentRow) []int {
	type pair struct {
		st, rep int
		gap     time.Duration
	}
	var pairs []pair
	cands := make([][]int, len(stale))
	for i, st := range stale {
		after := st.lastSeen.Add(-s.th.ReplacementWindow)
		for j, r := range reps {
			if !r.firstSeen.After(after) || !r.firstSeen.After(st.firstSeen) {
				continue
			}
			if generation(r.key) == generation(st.key) && !r.firstSeen.After(st.firstSeen.Add(s.th.CohortWindow)) &&
				!r.firstSeen.After(st.lastSeen) {
				continue
			}
			gap := r.firstSeen.Sub(st.lastSeen)
			if gap < 0 {
				gap = -gap
			}
			pairs = append(pairs, pair{i, j, gap})
		}
	}
	sort.SliceStable(pairs, func(a, b int) bool {
		pa, pb := pairs[a], pairs[b]
		if pa.gap != pb.gap {
			return pa.gap < pb.gap
		}
		if ka, kb := stale[pa.st].key, stale[pb.st].key; ka != kb {
			return ka < kb
		}
		return reps[pa.rep].key < reps[pb.rep].key
	})
	match := make([]int, len(stale))
	for i := range match {
		match[i] = -1
	}
	owner := make([]int, len(reps))
	for j := range owner {
		owner[j] = -1
	}
	for _, p := range pairs {
		cands[p.st] = append(cands[p.st], p.rep)
		if match[p.st] < 0 && owner[p.rep] < 0 {
			match[p.st], owner[p.rep] = p.rep, p.st
		}
	}
	// Augmenting paths keep every matched stale replica matched and add
	// the ones the closest-first pass left without a successor.
	var augment func(i int, seen []bool) bool
	augment = func(i int, seen []bool) bool {
		for _, j := range cands[i] {
			if seen[j] {
				continue
			}
			seen[j] = true
			if owner[j] < 0 || augment(owner[j], seen) {
				match[i], owner[j] = j, i
				return true
			}
		}
		return false
	}
	for i := range stale {
		if match[i] < 0 {
			augment(i, make([]bool, len(reps)))
		}
	}
	return match
}

// generation is a replica key without its last "-" segment: for a
// Kubernetes pod name (<deployment>-<pod-template-hash>-<suffix>) the
// ReplicaSet that created it. A key without "-" has generation "", so
// such replicas are told apart by CohortWindow alone.
func generation(key string) string {
	if i := strings.LastIndexByte(key, '-'); i > 0 {
		return key[:i]
	}
	return ""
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
