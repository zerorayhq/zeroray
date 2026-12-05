package store_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// TestConfigStreamsAcrossReplicas covers the multi-replica view of
// ADR-0076 decision 1 (FR-CRT-01, ADR-0053 decision 5): the streams that
// several control plane replicas report make up one list of connected data
// plane replicas; a stale replica's rows stop counting after the freshness
// window; a data plane with streams on two replicas has only the
// capabilities both advertise; rows go when a data plane leaves and when a
// replica shuts down; rows of a stopped replica are pruned after an hour.
// Time is moved by ageing rows, since reports use the database clock.
func TestConfigStreamsAcrossReplicas(t *testing.T) {
	pool := coretest.StartDB(t)
	ctx := context.Background()
	const fresh = 15 * time.Second
	const acme = "acme-challenges/1"
	report := func(cp string, streams map[string][]string) {
		t.Helper()
		if err := store.ReportConfigStreams(ctx, pool, cp, streams); err != nil {
			t.Fatal(err)
		}
	}
	connected := func() map[string][]string {
		t.Helper()
		got, err := store.ConnectedConfigStreams(ctx, pool, fresh)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string][]string{}
		for _, s := range got {
			out[s.DataPlaneReplica] = s.Capabilities
		}
		return out
	}
	age := func(cp string, d time.Duration) {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE config_streams SET updated_at = updated_at - make_interval(secs => $2::float8)
			WHERE controlplane_replica = $1`, cp, d.Seconds()); err != nil {
			t.Fatal(err)
		}
	}
	rows := func(cp string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM config_streams WHERE controlplane_replica = $1`, cp).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	report("cp-a", map[string][]string{"dp-1": {"other/1", acme}, "dp-2": {acme}})
	report("cp-b", map[string][]string{"dp-1": {acme}, "dp-3": {}})
	got := connected()
	if len(got) != 3 || !slices.Equal(got["dp-1"], []string{acme}) || !slices.Equal(got["dp-2"], []string{acme}) || len(got["dp-3"]) != 0 {
		t.Fatalf("connected %v", got)
	}
	// The same data plane with a stream without the capability on another
	// replica: only the capability both advertise is left.
	report("cp-b", map[string][]string{"dp-1": {"other/1"}, "dp-3": {}})
	if got := connected(); !slices.Equal(got["dp-1"], []string{"other/1"}) {
		t.Fatalf("intersection %v", got["dp-1"])
	}
	// cp-b stops reporting: after the freshness window its streams do not
	// count, so dp-3 is gone and dp-1 has cp-a's capabilities again.
	age("cp-b", fresh+time.Second)
	if got := connected(); len(got) != 2 || got["dp-3"] != nil || !slices.Equal(got["dp-1"], []string{"other/1", acme}) {
		t.Fatalf("after cp-b went stale: %v", got)
	}
	// dp-2 leaves cp-a.
	report("cp-a", map[string][]string{"dp-1": {acme}})
	if got := connected(); len(got) != 1 || got["dp-1"] == nil {
		t.Fatalf("after dp-2 left: %v", got)
	}
	// cp-b's stale rows are kept for the hour, then pruned by any report.
	if rows("cp-b") != 2 {
		t.Fatalf("cp-b rows pruned early: %d", rows("cp-b"))
	}
	age("cp-b", time.Hour)
	report("cp-a", map[string][]string{"dp-1": {acme}})
	if rows("cp-b") != 0 {
		t.Fatalf("cp-b rows after an hour: %d", rows("cp-b"))
	}
	// Shutdown removes the replica's rows.
	report("cp-a", nil)
	if rows("cp-a") != 0 || len(connected()) != 0 {
		t.Fatalf("rows after shutdown: %d", rows("cp-a"))
	}
}

// TestAcmeChallengeRows covers the challenge storage of ADR-0076
// decision 3 (FR-CRT-01): expired rows are never returned and are removed
// by the next put, a put replaces the other challenges of its host, and
// the reported revisions come from the tunnel reports.
func TestAcmeChallengeRows(t *testing.T) {
	pool := coretest.StartDB(t)
	ctx := context.Background()
	now := time.Now()
	put := func(host, token string, exp time.Time) {
		t.Helper()
		if err := store.PutAcmeChallenge(ctx, pool, store.AcmeChallenge{Host: host, Token: token, Type: 2, KeyAuthorization: token + ".k", ExpiresAt: exp}, now); err != nil {
			t.Fatal(err)
		}
	}
	tokens := func() []string {
		t.Helper()
		var out []string
		rows, err := pool.Query(ctx, `SELECT host || '/' || token FROM acme_challenges ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			_ = rows.Scan(&s)
			out = append(out, s)
		}
		return out
	}
	if _, err := pool.Exec(ctx, `INSERT INTO acme_challenges (host, token, type, key_authorization, expires_at)
		VALUES ('old.example.org', 'x', 2, 'x.k', $1)`, now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	active, err := store.ActiveAcmeChallenges(ctx, pool, now)
	if err != nil || len(active) != 0 {
		t.Fatalf("expired challenge returned: %v %v", active, err)
	}
	put("a.example.org", "t1", now.Add(time.Hour))
	put("b.example.org", "t1", now.Add(time.Hour))
	if got := tokens(); !slices.Equal(got, []string{"a.example.org/t1", "b.example.org/t1"}) {
		t.Fatalf("after puts: %v", got)
	}
	// A leftover of a crashed order for a.example.org cannot hide the new
	// challenge: the put replaces it.
	put("a.example.org", "t2", now.Add(time.Hour))
	if got := tokens(); !slices.Equal(got, []string{"a.example.org/t2", "b.example.org/t1"}) {
		t.Fatalf("after same-host put: %v", got)
	}
	if err := store.PutTunnelReport(ctx, pool, store.TunnelReport{ReplicaID: "dp-1", PeerAddress: "10.0.0.1:8444", Report: []byte{}, ControlPlaneReplica: "cp-a", ConfigRevision: 42}); err != nil {
		t.Fatal(err)
	}
	revs, err := store.ReportedRevisions(ctx, pool, []string{"dp-1", "dp-2"})
	if err != nil || len(revs) != 1 || revs["dp-1"] != 42 {
		t.Fatalf("reported revisions %v %v", revs, err)
	}
}
