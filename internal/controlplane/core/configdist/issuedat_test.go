package configdist_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	adminv1 "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// TestRayConfigIssuedAtMonotonic_NFR_SEC_03_NFR_HA_02 proves that the
// issued_at of the signed ray configuration never decreases as the
// revision grows, even when the replica that signs the next revision has
// a clock behind the one that signed the previous revision: it writes the
// later of its clock and the previous issued_at (api/spec/access-grant.md
// section 2.3, ADR-0042, NFR-SEC-03, NFR-HA-02).
func TestRayConfigIssuedAtMonotonic_NFR_SEC_03_NFR_HA_02(t *testing.T) {
	pool := coretest.StartDB(t)
	ctx := context.Background()
	if _, err := store.InsertRayGroup(ctx, pool, store.RayGroup{ID: groupID, Name: "prg-dc1"}); err != nil {
		t.Fatal(err)
	}
	st := store.New(pool)
	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	// Two replicas sharing the database, each with its own clock.
	replica := func(clock *time.Time) *configdist.Builder {
		return &configdist.Builder{
			Store:    st,
			Settings: func(context.Context) (adminv1.Settings, error) { return adminv1.Settings{}, nil },
			Sources:  configdist.Sources{Signer: plainSigner{}},
			Now:      func() time.Time { return *clock },
		}
	}
	clockA, clockB := t0, t0
	a, b := replica(&clockA), replica(&clockB)
	bump := func() {
		t.Helper()
		if err := st.Tx(ctx, func(tx pgx.Tx) error {
			_, err := store.BumpRevision(ctx, tx, "change")
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	build := func(bl *configdist.Builder) (uint64, time.Time) {
		t.Helper()
		snap, rev, err := bl.Build(ctx)
		if err != nil {
			t.Fatal(err)
		}
		groups := snap.GetRayGroups()
		if len(groups) != 1 {
			t.Fatalf("snapshot groups %v", groups)
		}
		cfg := groupConfig(t, groups[0])
		if cfg.Revision != rev {
			t.Fatalf("configuration revision %d, snapshot revision %d", cfg.Revision, rev)
		}
		return rev, cfg.IssuedAt.AsTime()
	}

	bump()
	rev1, issued1 := build(a)
	if !issued1.Equal(t0) {
		t.Fatalf("issued_at %v, want the clock %v", issued1, t0)
	}

	// Replica B lags 10 seconds and signs the next revision: it must not
	// look older than the previous one.
	clockB = t0.Add(-10 * time.Second)
	bump()
	rev2, issued2 := build(b)
	if rev2 <= rev1 || issued2.Before(issued1) {
		t.Fatalf("revision %d issued %v after revision %d issued %v", rev2, issued2, rev1, issued1)
	}

	// Replica A rebuilds the same revision with a clock that went back:
	// it must not go below what B recorded either.
	clockA = t0.Add(-time.Minute)
	if rev, issued := build(a); rev != rev2 || issued.Before(issued2) {
		t.Fatalf("rebuild of revision %d issued %v, before %v", rev, issued, issued2)
	}

	// Once the lagging clock passes the previous issued_at, it is used.
	clockB = t0.Add(5 * time.Second)
	bump()
	rev3, issued3 := build(b)
	if rev3 <= rev2 || !issued3.Equal(clockB) {
		t.Fatalf("revision %d issued %v, want the clock %v", rev3, issued3, clockB)
	}

	// A re-sign revision keeps the order too, and an issued_at with
	// nanoseconds round-trips without moving backwards.
	clockA = t0.Add(5*time.Second + 999)
	if _, err := pool.Exec(ctx, `UPDATE config_revisions SET created_at = now() - interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	if _, bumped, err := store.BumpRevisionIfOlder(ctx, pool, time.Minute, time.Now()); err != nil || !bumped {
		t.Fatalf("re-sign revision not taken: %v %v", bumped, err)
	}
	rev4, issued4 := build(a)
	if rev4 <= rev3 || issued4.Before(issued3) {
		t.Fatalf("revision %d issued %v after revision %d issued %v", rev4, issued4, rev3, issued3)
	}
}

// TestIssueTimeStaleBuild_NFR_SEC_03_NFR_HA_02 covers a build that read
// revision N from its snapshot while another replica took revision N+1 and
// recorded its issued_at first: the late build of N must not record a
// later issued_at than N+1, or issued_at would decrease as the revision
// grows (api/spec/access-grant.md section 2.3, NFR-SEC-03, NFR-HA-02).
func TestIssueTimeStaleBuild_NFR_SEC_03_NFR_HA_02(t *testing.T) {
	pool := coretest.StartDB(t)
	ctx := context.Background()
	st := store.New(pool)
	bump := func() uint64 {
		t.Helper()
		var rev uint64
		if err := st.Tx(ctx, func(tx pgx.Tx) error {
			var err error
			rev, err = store.BumpRevision(ctx, tx, "change")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return rev
	}
	issue := func(rev uint64, now time.Time) time.Time {
		t.Helper()
		got, err := store.IssueTime(ctx, pool, rev, now)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	revN := bump()
	revN1 := bump()
	// Replica B signs N+1 at t0; replica A, with a clock ahead, signs N
	// late.
	issuedN1 := issue(revN1, t0)
	issuedN := issue(revN, t0.Add(10*time.Second))
	if issuedN.After(issuedN1) {
		t.Fatalf("revision %d issued %v after revision %d issued %v", revN, issuedN, revN1, issuedN1)
	}
	// The next revision still uses the clock when it is later.
	revN2 := bump()
	if got, want := issue(revN2, t0.Add(20*time.Second)), t0.Add(20*time.Second); !got.Equal(want) {
		t.Fatalf("revision %d issued %v, want %v", revN2, got, want)
	}
	// Recorded values never decrease with the revision.
	rows, err := pool.Query(ctx, `SELECT issued_at FROM config_revisions WHERE issued_at IS NOT NULL ORDER BY revision`)
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil {
		t.Fatal(err)
	}
	if len(recorded) != 3 {
		t.Fatalf("%d recorded issued_at values, want 3", len(recorded))
	}
	for i := 1; i < len(recorded); i++ {
		if recorded[i].Before(recorded[i-1]) {
			t.Fatalf("recorded issued_at decreases: %v", recorded)
		}
	}
}
