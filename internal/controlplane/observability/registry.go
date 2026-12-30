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
	"github.com/jackc/pgx/v5/pgtype"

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

// componentReport is one component's report. Fields left at their zero
// value keep the stored value, except last_seen_at.
type componentReport struct {
	kind, key, name, version, status string
	revision                         uint64
	group                            string
	seen                             time.Time
}

// upsertComponentsSQL writes the given components, sorted by kind and key
// (componentReports.sorted), in one statement. A row is written only when
// it is new, when a reported field differs from the stored one, or when
// its last_seen_at is older than seenGranularity: data plane replicas
// report every few seconds and repeat unchanged rows, and rewriting them
// every time dominated the database's write load under the NFR-PERF-01
// load (#409, ADR-0091). Rows are read without a lock to decide, so an
// unchanged report locks and writes nothing; the rows that are written
// are inserted in input order (ORDER BY ord), so concurrent reports lock
// them in one global order (#289). Under READ COMMITTED two concurrent
// reports can both read the old row, and the one whose value is newer may
// then skip as unchanged: a lost update that heals at the row's next write,
// at the latest the next last_seen_at refresh (ADR-0091 decision 2).
//
// An empty status is passed as 'unspecified', which no reporter sends
// (statusName is used only for a specified status), so it keeps the
// stored status like an empty version, revision 0 or no ray group.
func upsertComponentsSQL(reports []componentReport, seenGranularity time.Duration) (string, []any, error) {
	n := len(reports)
	ids := make([]pgtype.UUID, n)
	kinds := make([]string, n)
	keys := make([]string, n)
	names := make([]string, n)
	versions := make([]string, n)
	statuses := make([]string, n)
	revisions := make([]int64, n)
	groups := make([]pgtype.UUID, n)
	seen := make([]time.Time, n)
	for i, r := range reports {
		id, err := componentID(r.key)
		if err != nil {
			return "", nil, err
		}
		ids[i] = pgtype.UUID{Bytes: id, Valid: true}
		kinds[i], keys[i], names[i], versions[i] = r.kind, r.key, r.name, r.version
		if names[i] == "" {
			names[i] = r.key
		}
		statuses[i] = r.status
		if statuses[i] == "" {
			statuses[i] = statusUnspecified
		}
		revisions[i] = int64(min(r.revision, math.MaxInt64))
		if g, err := uuid.Parse(r.group); err == nil {
			groups[i] = pgtype.UUID{Bytes: g, Valid: true}
		}
		seen[i] = r.seen
	}
	return `
INSERT INTO components AS c (id, kind, external_key, name, version, status, config_revision, ray_group, first_seen_at, last_seen_at)
SELECT u.id, u.kind, u.key, u.name, u.version, u.status, u.rev, u.grp, u.seen, u.seen
FROM unnest($1::uuid[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::bigint[], $8::uuid[], $9::timestamptz[])
     WITH ORDINALITY AS u(id, kind, key, name, version, status, rev, grp, seen, ord)
LEFT JOIN components o ON o.kind = u.kind AND o.external_key = u.key
WHERE o.id IS NULL
   OR (u.version <> '' AND u.version <> o.version)
   OR (u.status <> 'unspecified' AND u.status <> o.status)
   OR (u.rev <> 0 AND u.rev <> o.config_revision)
   OR (u.grp IS NOT NULL AND u.grp IS DISTINCT FROM o.ray_group)
   OR o.last_seen_at < u.seen - make_interval(secs => $10::double precision)
ORDER BY u.ord
ON CONFLICT (kind, external_key) DO UPDATE SET
    version         = coalesce(nullif(EXCLUDED.version, ''), c.version),
    status          = CASE WHEN EXCLUDED.status = 'unspecified' THEN c.status ELSE EXCLUDED.status END,
    config_revision = CASE WHEN EXCLUDED.config_revision = 0 THEN c.config_revision ELSE EXCLUDED.config_revision END,
    ray_group       = coalesce(EXCLUDED.ray_group, c.ray_group),
    last_seen_at    = greatest(c.last_seen_at, EXCLUDED.last_seen_at)`,
		[]any{ids, kinds, keys, names, versions, statuses, revisions, groups, seen, seenGranularity.Seconds()}, nil
}

// statusUnspecified is the stored status of a component that never
// reported one.
const statusUnspecified = "unspecified"

// seenGranularity bounds how often an unchanged component's last_seen_at
// is rewritten: a sixth of ReportStale (5 s by default), so a component
// that keeps reporting never looks stale for want of a write (ADR-0091).
func (s *Service) seenGranularity() time.Duration {
	return s.th.ReportStale / 6
}

// upsertComponent records that one component reported (see
// upsertComponentsSQL).
func (s *Service) upsertComponent(ctx context.Context, q pgx.Tx, r componentReport) error {
	sql, args, err := upsertComponentsSQL([]componentReport{r}, s.seenGranularity())
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, sql, args...)
	return err
}

func (s *Service) inTx(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.o.Pool, fn)
}

// ReportComponentState records ComponentState events relayed by WS1's
// TelemetryService (contracts.ComponentStateSink). The receive time, not
// the reporter's clock, counts as last seen. One statement, so no explicit
// transaction (see upsertComponentsSQL).
func (s *Service) ReportComponentState(ctx context.Context, states []*edgev1.ComponentState) error {
	now := s.now()
	var reports componentReports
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
		reports.add(componentReport{
			kind: kind, key: st.GetComponentId(), version: st.GetVersion(),
			status: status, revision: st.GetConfigRevision(), seen: now,
		})
	}
	if len(reports.byKey) == 0 {
		return nil
	}
	sql, args, err := upsertComponentsSQL(reports.sorted(), s.seenGranularity())
	if err != nil {
		return err
	}
	if _, err := s.o.Pool.Exec(ctx, sql, args...); err != nil {
		return fmt.Errorf("observability: record component state: %w", err)
	}
	return nil
}

// ReportTunnels records a data plane replica's tunnel report (WS1's
// TunnelRegistryService, contracts.ComponentStateSink): the replica counts
// as seen, a full report replaces its tunnel list, a partial one updates the
// listed tunnels, and every ray with an open tunnel counts as seen
// with the version, status and revision from its latest health message.
//
// A replica reports at least every 10 s and after every ray health
// message, mostly repeating the previous report. The report is written
// with three statements in one round trip and one implicit transaction
// (pgx.Batch): the components, the tunnels that left, and the tunnels
// that are new or changed. Unchanged rows are neither locked nor
// rewritten, so a repeated report writes nothing (#409, ADR-0091).
func (s *Service) ReportTunnels(ctx context.Context, replicaID string, report *edgev1.ReportTunnelsRequest) error {
	if replicaID == "" {
		return nil
	}
	now := s.now()
	var comps componentReports
	comps.add(componentReport{
		kind: kindDataPlane, key: replicaID, status: statusName(commonv1.ComponentStatus_COMPONENT_STATUS_READY),
		revision: report.GetConfigRevision(), seen: now,
	})
	// The last entry of a tunnel wins, as consecutive statements would
	// leave it.
	type tunnelRow struct {
		ray, state  string
		connectedAt pgtype.Timestamptz
	}
	open := map[string]tunnelRow{}
	closed := map[string]bool{}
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
			delete(open, t.GetTunnelId())
			closed[t.GetTunnelId()] = true
			continue
		}
		delete(closed, t.GetTunnelId())
		row := tunnelRow{ray: t.GetRayId(), state: state}
		if t.GetConnectedAt() != nil {
			row.connectedAt = pgtype.Timestamptz{Time: t.GetConnectedAt().AsTime(), Valid: true}
		}
		open[t.GetTunnelId()] = row
		status := ""
		if t.GetStatus() != commonv1.ComponentStatus_COMPONENT_STATUS_UNSPECIFIED {
			status = statusName(t.GetStatus())
		}
		comps.add(componentReport{
			kind: kindRay, key: t.GetRayId(), version: t.GetRayVersion(),
			status: status, revision: t.GetRayConfigRevision(), group: t.GetRayGroupId(), seen: now,
		})
	}
	openIDs := make([]string, 0, len(open))
	for id := range open {
		openIDs = append(openIDs, id)
	}
	sort.Strings(openIDs)
	closedIDs := make([]string, 0, len(closed))
	for id := range closed {
		closedIDs = append(closedIDs, id)
	}
	sort.Strings(closedIDs)
	rays := make([]string, len(openIDs))
	states := make([]string, len(openIDs))
	connected := make([]pgtype.Timestamptz, len(openIDs))
	for i, id := range openIDs {
		r := open[id]
		rays[i], states[i], connected[i] = r.ray, r.state, r.connectedAt
	}

	compSQL, compArgs, err := upsertComponentsSQL(comps.sorted(), s.seenGranularity())
	if err != nil {
		return err
	}
	b := &pgx.Batch{}
	// Data plane before rays: the global (kind, external key) order.
	b.Queue(compSQL, compArgs...)
	// A full report replaces the replica's list: tunnels it no longer
	// lists go, as do the ones reported closed.
	b.Queue(`
DELETE FROM component_tunnels
WHERE replica_key = $1 AND (tunnel_id = ANY($2::text[]) OR ($3::boolean AND tunnel_id <> ALL($4::text[])))`,
		replicaID, closedIDs, report.GetFull(), openIDs)
	b.Queue(`
INSERT INTO component_tunnels AS c (replica_key, tunnel_id, ray_key, state, connected_at, updated_at)
SELECT $1, u.tunnel_id, u.ray_key, u.state, u.connected_at, $5
FROM unnest($2::text[], $3::text[], $4::text[], $6::timestamptz[]) AS u(tunnel_id, ray_key, state, connected_at)
LEFT JOIN component_tunnels o ON o.replica_key = $1 AND o.tunnel_id = u.tunnel_id
WHERE o.tunnel_id IS NULL OR (o.ray_key, o.state, o.connected_at) IS DISTINCT FROM (u.ray_key, u.state, u.connected_at)
ORDER BY u.tunnel_id
ON CONFLICT (replica_key, tunnel_id) DO UPDATE SET
    ray_key = EXCLUDED.ray_key, state = EXCLUDED.state,
    connected_at = EXCLUDED.connected_at, updated_at = EXCLUDED.updated_at`,
		replicaID, openIDs, rays, states, now, connected)
	if err := s.o.Pool.SendBatch(ctx, b).Close(); err != nil {
		return fmt.Errorf("observability: record tunnel report: %w", err)
	}
	return nil
}

// componentReports collects the component rows a transaction writes so
// that it can write each row once and in one global order (kind, then
// external key). Data plane replicas report the same rays concurrently;
// rows locked in report order deadlocked (40P01, #289).
type componentReports struct {
	byKey map[[2]string]componentReport
}

// add merges r into the report of the same component: a later report's
// non-empty fields win, as consecutive upserts would leave them.
func (c *componentReports) add(r componentReport) {
	if c.byKey == nil {
		c.byKey = map[[2]string]componentReport{}
	}
	k := [2]string{r.kind, r.key}
	prev, ok := c.byKey[k]
	if !ok {
		c.byKey[k] = r
		return
	}
	if r.version != "" {
		prev.version = r.version
	}
	if r.status != "" {
		prev.status = r.status
	}
	if r.revision != 0 {
		prev.revision = r.revision
	}
	if r.group != "" {
		if _, err := uuid.Parse(r.group); err == nil {
			prev.group = r.group
		}
	}
	if r.name != "" {
		prev.name = r.name
	}
	if r.seen.After(prev.seen) {
		prev.seen = r.seen
	}
	c.byKey[k] = prev
}

func (c *componentReports) sorted() []componentReport {
	out := make([]componentReport, 0, len(c.byKey))
	for _, r := range c.byKey {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].kind != out[j].kind {
			return out[i].kind < out[j].kind
		}
		return out[i].key < out[j].key
	})
	return out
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

// down reports whether a visible component counts as down: a stale ray,
// or a control plane or data plane replica that has not reported for
// ReportStale plus ReplacementGrace. A replaced replica is not visible
// (see replaced), so within the grace a stale replica whose successor
// reports late is never shown down (#198).
func (s *Service) down(c componentRow, now time.Time) bool {
	if s.fresh(c, now) {
		return false
	}
	if c.kind != kindControlPlane && c.kind != kindDataPlane {
		return true
	}
	return c.lastSeen.Before(now.Add(-s.th.ReportStale - s.th.ReplacementGrace))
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
