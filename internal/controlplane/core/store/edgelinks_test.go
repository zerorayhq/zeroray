package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// TestEdgeLinkStates covers the shared edge link state of ADR-0063 (#190,
// IF-1 DataPlane state, edge_links, last_seen_at; FR-ADM-03, FR-ADM-04,
// NFR-HA-01): links two control plane replicas report are held while
// fresh; two links to one data plane replica count once; a link a replica
// stops reporting is down but keeps its last time; a replica that stops
// reporting loses its links after the freshness bound; old rows are pruned
// except the newest of each data plane replica. Time is moved by ageing
// rows, since reports use the database clock.
func TestEdgeLinkStates(t *testing.T) {
	pool := coretest.StartDB(t)
	ctx := context.Background()
	const fresh = 30 * time.Second
	since := time.Date(2026, 11, 30, 11, 0, 0, 0, time.UTC)
	report := func(cp string, links ...store.EdgeLink) {
		t.Helper()
		for i := range links {
			links[i].ControlPlaneReplica = cp
			if links[i].ConnectedSince.IsZero() {
				links[i].ConnectedSince = since
			}
		}
		if err := store.ReportEdgeLinks(ctx, pool, cp, links); err != nil {
			t.Fatal(err)
		}
	}
	link := func(dp string) store.EdgeLink { return store.EdgeLink{DataPlaneReplica: dp} }
	age := func(d time.Duration, cps ...string) {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE edge_links SET updated_at = updated_at - make_interval(secs => $1::float8)
			WHERE coalesce(cardinality($2::text[]), 0) = 0 OR controlplane_replica = ANY($2::text[])`, d.Seconds(), cps); err != nil {
			t.Fatal(err)
		}
	}
	states := func() map[string]store.EdgeLinkState {
		t.Helper()
		m, err := store.EdgeLinkStates(ctx, pool, []string{"dp-0", "dp-1", "dp-2"}, fresh)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	// cp-1 reaches dp-0 through two addresses: one row, the earlier time.
	report("cp-0", link("dp-0"), link("dp-1"))
	report("cp-1", store.EdgeLink{DataPlaneReplica: "dp-0", ConnectedSince: since.Add(time.Minute)},
		store.EdgeLink{DataPlaneReplica: "dp-0", ConnectedSince: since.Add(-time.Minute)})
	m := states()
	if got := m["dp-0"]; len(got.Links) != 2 || got.LastSeen.IsZero() ||
		!got.Links[0].ConnectedSince.Equal(since) || !got.Links[1].ConnectedSince.Equal(since.Add(-time.Minute)) {
		t.Fatalf("dp-0: %+v", got)
	}
	if got := m["dp-1"]; len(got.Links) != 1 || got.Links[0].ControlPlaneReplica != "cp-0" {
		t.Fatalf("dp-1: %+v", got)
	}
	if _, ok := m["dp-2"]; ok {
		t.Fatal("a replica that was never linked has a state")
	}

	// cp-0 loses its link to dp-1: down, last seen at the earlier report.
	age(15 * time.Second)
	report("cp-0", link("dp-0"))
	report("cp-1", link("dp-0"))
	m = states()
	if got := m["dp-1"]; len(got.Links) != 0 || got.LastSeen.IsZero() || !got.LastSeen.Before(m["dp-0"].LastSeen) {
		t.Fatalf("dp-1 after the link dropped: %+v (dp-0 %+v)", got, m["dp-0"])
	}
	// cp-1 stops reporting: its link is no longer held after the bound.
	age(time.Minute, "cp-1")
	if got := states()["dp-0"]; len(got.Links) != 1 || got.Links[0].ControlPlaneReplica != "cp-0" {
		t.Fatalf("dp-0 after cp-1 stopped: %+v", got)
	}
	// A replica that shuts down marks its links down at once.
	if err := store.MarkEdgeLinksDown(ctx, pool, "cp-0"); err != nil {
		t.Fatal(err)
	}
	if got := states()["dp-0"]; len(got.Links) != 0 || got.LastSeen.IsZero() {
		t.Fatalf("dp-0 after cp-0 stopped: %+v", got)
	}
	// Rows older than the retention are pruned by the next report, but
	// each data plane replica keeps its newest row for last_seen_at.
	want := states()
	age(store.EdgeLinkRetention + time.Hour)
	report("cp-2")
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM edge_links`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	m = states()
	if rows != 2 || len(m["dp-0"].Links) != 0 ||
		!m["dp-0"].LastSeen.Equal(want["dp-0"].LastSeen.Add(-store.EdgeLinkRetention-time.Hour)) ||
		!m["dp-1"].LastSeen.Equal(want["dp-1"].LastSeen.Add(-store.EdgeLinkRetention-time.Hour)) {
		t.Fatalf("after pruning: %d rows, %+v", rows, m)
	}
}
