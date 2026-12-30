package observability

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// rowVersions returns every registry row's physical version (ctid, xmin,
// xmax) by table and key. A row that is rewritten gets a new ctid and xmin;
// a row that is only locked gets a new xmax.
func rowVersions(t *testing.T, e *env) map[string]string {
	t.Helper()
	rows, err := e.owner.Query(context.Background(), `
SELECT 'c/' || kind || '/' || external_key, ctid::text || ' ' || xmin::text || ' ' || xmax::text FROM components
UNION ALL
SELECT 't/' || replica_key || '/' || tunnel_id, ctid::text || ' ' || xmin::text || ' ' || xmax::text FROM component_tunnels`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		out[k] = v
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// changedRows lists the keys whose version differs between a and b, and
// the keys present in only one of them.
func changedRows(a, b map[string]string) []string {
	var out []string
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			out = append(out, k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k)
		}
	}
	return out
}

// TestRepeatedTunnelReportWritesNothing_FR_ADM_04_NFR_PERF_03: data plane
// replicas repeat their full tunnel report every few seconds and after every
// ray health message. A repeated report that changes nothing the registry
// stores (only the observation time, health time and stream counts) must
// neither rewrite nor lock a row (#409, ADR-0091), so the registry does not
// compete with policy decision commits for the synchronous commit path. A
// changed field rewrites only its row, and last_seen_at is refreshed once
// seenGranularity has passed.
func TestRepeatedTunnelReportWritesNothing_FR_ADM_04_NFR_PERF_03(t *testing.T) {
	c := startCluster(t)
	e := c.newEnv(t)
	ctx := t.Context()

	const replica, rays = "dataplane-a", 50
	group := uuid.NewString()
	rayIDs := make([]string, rays)
	for i := range rayIDs {
		rayIDs[i] = uuid.NewString()
	}
	revision := make([]uint64, rays)
	for i := range revision {
		revision[i] = 7
	}
	draining := map[int]bool{}
	report := func(streams uint32) *edgev1.ReportTunnelsRequest {
		now := e.clock.Now()
		req := &edgev1.ReportTunnelsRequest{ObservedAt: timestamppb.New(now), Full: true, ConfigRevision: 3}
		for i, id := range rayIDs {
			state := edgev1.TunnelState_TUNNEL_STATE_CONNECTED
			if draining[i] {
				state = edgev1.TunnelState_TUNNEL_STATE_DRAINING
			}
			req.Tunnels = append(req.Tunnels, &edgev1.TunnelStatus{
				TunnelId: fmt.Sprintf("t-%02d", i), RayId: id, RayGroupId: group, State: state,
				RayVersion: "1.0.0", Status: commonv1.ComponentStatus_COMPONENT_STATUS_READY,
				RayConfigRevision: revision[i], ConnectedAt: timestamppb.New(start.Add(123456789 * time.Nanosecond)),
				OpenStreams: streams, LastHealthAt: timestamppb.New(now),
			})
		}
		return req
	}
	send := func(req *edgev1.ReportTunnelsRequest) {
		t.Helper()
		if err := e.svc.ReportTunnels(ctx, replica, req); err != nil {
			t.Fatal(err)
		}
	}
	states := func() []*edgev1.ComponentState {
		out := []*edgev1.ComponentState{{Kind: edgev1.ComponentKind_COMPONENT_KIND_DATA_PLANE, ComponentId: replica, Version: "1.0.0"}}
		for _, id := range rayIDs {
			out = append(out, &edgev1.ComponentState{Kind: edgev1.ComponentKind_COMPONENT_KIND_RAY, ComponentId: id,
				Version: "1.0.0", Status: commonv1.ComponentStatus_COMPONENT_STATUS_READY})
		}
		return out
	}

	send(report(1))
	if err := e.svc.ReportComponentState(ctx, states()); err != nil {
		t.Fatal(err)
	}
	before := rowVersions(t, e)
	if len(before) != 1+2*rays {
		t.Fatalf("%d registry rows, want %d", len(before), 1+2*rays)
	}

	// Repeated within seenGranularity: nothing is written or locked.
	for i := range 3 {
		e.clock.Advance(time.Second)
		send(report(uint32(i + 2)))
		if err := e.svc.ReportComponentState(ctx, states()); err != nil {
			t.Fatal(err)
		}
	}
	if ch := changedRows(before, rowVersions(t, e)); len(ch) != 0 {
		t.Fatalf("an unchanged report rewrote or locked %d rows: %v", len(ch), ch)
	}

	// One changed ray revision and one draining tunnel rewrite one row each.
	revision[4] = 8
	draining[9] = true
	send(report(9))
	after := rowVersions(t, e)
	want := []string{"c/ray/" + rayIDs[4], fmt.Sprintf("t/%s/t-%02d", replica, 9)}
	if ch := changedRows(before, after); !sameSet(ch, want) {
		t.Fatalf("changed rows %v, want %v", ch, want)
	}
	var rev int64
	var state string
	if err := e.owner.QueryRow(ctx, `SELECT config_revision FROM components WHERE kind = 'ray' AND external_key = $1`, rayIDs[4]).Scan(&rev); err != nil {
		t.Fatal(err)
	}
	if err := e.owner.QueryRow(ctx, `SELECT state FROM component_tunnels WHERE replica_key = $1 AND tunnel_id = 't-09'`, replica).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if rev != 8 || state != "draining" {
		t.Fatalf("revision %d, state %q; want 8, draining", rev, state)
	}

	// Once seenGranularity has passed, last_seen_at is refreshed on the
	// component rows; the tunnel rows stay as they are.
	before = after
	e.clock.Advance(e.svc.seenGranularity() + time.Second)
	send(report(9))
	after = rowVersions(t, e)
	var comps, tunnels int
	for _, k := range changedRows(before, after) {
		switch k[0] {
		case 'c':
			comps++
		default:
			tunnels++
		}
	}
	if comps != 1+rays || tunnels != 0 {
		t.Fatalf("after seenGranularity %d component and %d tunnel rows written, want %d and 0", comps, tunnels, 1+rays)
	}
	var stale int
	if err := e.owner.QueryRow(ctx, `SELECT count(*) FROM components WHERE last_seen_at <> $1`, e.clock.Now()).Scan(&stale); err != nil {
		t.Fatal(err)
	}
	if stale != 0 {
		t.Fatalf("%d components without the latest last_seen_at", stale)
	}

	// A full report without a tunnel removes it; a partial report closes
	// another one and leaves the rest alone.
	before = after
	req := report(9)
	req.Tunnels = req.Tunnels[1:]
	send(req)
	send(&edgev1.ReportTunnelsRequest{ObservedAt: timestamppb.New(e.clock.Now()), Tunnels: []*edgev1.TunnelStatus{{
		TunnelId: "t-02", RayId: rayIDs[2], State: edgev1.TunnelState_TUNNEL_STATE_CLOSED,
	}}})
	after = rowVersions(t, e)
	want = []string{fmt.Sprintf("t/%s/t-00", replica), fmt.Sprintf("t/%s/t-02", replica)}
	if ch := changedRows(before, after); !sameSet(ch, want) {
		t.Fatalf("changed rows %v, want %v", ch, want)
	}
	for _, k := range want {
		if _, ok := after[k]; ok {
			t.Fatalf("%s still stored", k)
		}
	}
}

func sameSet(a, b []string) bool {
	m := map[string]int{}
	for _, x := range a {
		m[x]++
	}
	for _, x := range b {
		m[x]--
	}
	for _, v := range m {
		if v != 0 {
			return false
		}
	}
	return true
}

// TestReportingComponentNeverStale_FR_ADM_04_NFR_HA_02: last_seen_at is
// rewritten only when it is older than seenGranularity (ADR-0091), so a
// data plane replica that reports at the slowest allowed rate (every 10 s,
// section 5.5) and the control plane replica that publishes every
// PublishInterval must still never be shown stale, however long they keep
// reporting. A draining data plane replica is stored at once.
func TestReportingComponentNeverStale_FR_ADM_04_NFR_HA_02(t *testing.T) {
	c := startCluster(t)
	e := c.newEnv(t)
	ctx := t.Context()
	const replica, reportEvery, step = "dataplane-a", 10 * time.Second, time.Second
	ray := uuid.NewString()
	report := func() {
		t.Helper()
		e.report(replica, 3, tunnel{id: "t-1", ray: ray, group: uuid.NewString()})
	}
	status := func() string {
		t.Helper()
		var s string
		if err := e.owner.QueryRow(ctx, `SELECT status FROM components WHERE kind = 'dataplane' AND external_key = $1`, replica).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	report()
	if err := e.svc.PublishOnce(ctx); err != nil {
		t.Fatal(err)
	}
	var sinceReport, sincePublish time.Duration
	for elapsed := time.Duration(0); elapsed < 4*e.svc.th.ReportStale; elapsed += step {
		e.clock.Advance(step)
		sinceReport += step
		sincePublish += step
		if sinceReport >= reportEvery {
			sinceReport = 0
			report()
		}
		if sincePublish >= e.svc.th.PublishInterval {
			sincePublish = 0
			if err := e.svc.PublishOnce(ctx); err != nil {
				t.Fatal(err)
			}
		}
		// Checked just before each report too: the oldest a
		// last_seen_at gets.
		comps, err := e.svc.loadComponents(ctx, e.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		if len(comps) != 3 {
			t.Fatalf("%d components, want the control plane, the data plane and the ray", len(comps))
		}
		for _, cr := range comps {
			if !e.svc.fresh(cr, e.clock.Now()) {
				t.Fatalf("after %s of reports %s %s shown stale (last seen %s ago)", elapsed+step, cr.kind, cr.key, e.clock.Now().Sub(cr.lastSeen))
			}
		}
	}

	// Within seenGranularity of the last write, a draining replica is
	// written at once.
	if err := e.svc.ReportComponentState(ctx, []*edgev1.ComponentState{{Kind: edgev1.ComponentKind_COMPONENT_KIND_DATA_PLANE,
		ComponentId: replica, Status: commonv1.ComponentStatus_COMPONENT_STATUS_DRAINING}}); err != nil {
		t.Fatal(err)
	}
	if got := status(); got != "draining" {
		t.Fatalf("data plane status %q right after a draining report, want draining", got)
	}
}

// TestPublishIntervalValidated: the control plane's own last_seen_at can
// be PublishInterval plus seenGranularity old (ADR-0091), so New refuses a
// PublishInterval that would let it look stale.
func TestPublishIntervalValidated(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://observability@127.0.0.1:1/none")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := New(Options{Pool: pool, Replica: "controlplane-0", Thresholds: Thresholds{PublishInterval: 25 * time.Second, ReportStale: 30 * time.Second}}); err == nil {
		t.Error("New accepted PublishInterval 25 s with ReportStale 30 s")
	}
	if _, err := New(Options{Pool: pool, Replica: "controlplane-0", Thresholds: Thresholds{PublishInterval: 24 * time.Second, ReportStale: 30 * time.Second}}); err != nil {
		t.Errorf("PublishInterval 24 s with ReportStale 30 s rejected: %v", err)
	}
}
