package migrate

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

func TestIndexStatements(t *testing.T) {
	got := indexStatements(NoTransactionMarker + "\n-- a comment; with a semicolon\n" +
		"CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS \"Odd \"\"name\" ON ONLY public.items (name) WHERE name <> ';';\n" +
		"/* block */ create index concurrently b_idx on items(id)\n")
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Name != `"Odd ""name"` || got[0].Table != "public.items" || unquoteIdent(got[0].Name) != `Odd "name` {
		t.Fatalf("first statement %+v", got[0])
	}
	if got[1].Name != "b_idx" || got[1].Table != "items" || !strings.HasPrefix(got[1].SQL, "create index") {
		t.Fatalf("second statement %+v", got[1])
	}
	for name, sql := range map[string]string{
		"not an index":     "ALTER TYPE t ADD VALUE 'x';",
		"mixed":            "CREATE INDEX CONCURRENTLY a ON t (x); VACUUM t;",
		"unnamed":          "CREATE INDEX CONCURRENTLY ON t (x);",
		"not concurrently": "CREATE INDEX a ON t (x);",
		"dollar quoting":   "CREATE INDEX CONCURRENTLY a ON t (x) WHERE y = $$a$$;",
		"empty":            "-- nothing\n",
	} {
		if got := indexStatements(sql); got != nil {
			t.Errorf("%s: got %+v, want nil", name, got)
		}
	}
}

// TestLoadRejectsUnresumableIndexMigration covers NFR-OPS-01: a concurrent
// index migration that the runner could not resume after an interruption
// is refused when the migrations are loaded, before it reaches a database.
func TestLoadRejectsUnresumableIndexMigration(t *testing.T) {
	for name, body := range map[string]string{
		"unnamed": "CREATE INDEX CONCURRENTLY ON a (id);\n",
		"mixed":   "CREATE INDEX CONCURRENTLY a_idx ON a (id);\nVACUUM a;\n",
		"dollar":  "CREATE INDEX CONCURRENTLY a_idx ON a (id) WHERE id::text <> $$x$$;\n",
		// PostgreSQL would truncate it to 63 bytes.
		"long name": "CREATE INDEX CONCURRENTLY " + strings.Repeat("x", 64) + " ON a (id);\n",
	} {
		t.Run(name, func(t *testing.T) {
			fsys := fstest.MapFS{
				"SEQUENCE.md":    {Data: []byte(seq("| 0001 | ws0 | 0001_a.sql | x |"))},
				"ws0/0001_a.sql": {Data: []byte(NoTransactionMarker + "\n" + body)},
			}
			if _, err := Load(fsys); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	other := fstest.MapFS{
		"SEQUENCE.md":    {Data: []byte(seq("| 0001 | ws0 | 0001_a.sql | x |"))},
		"ws0/0001_a.sql": {Data: []byte(NoTransactionMarker + "\nALTER TYPE t ADD VALUE 'x';\n")},
	}
	if _, err := Load(other); err != nil {
		t.Fatalf("other no-transaction migration refused: %v", err)
	}
	// Exactly 63 bytes is PostgreSQL's limit and is accepted, quoted too.
	for name, idx := range map[string]string{"plain": strings.Repeat("x", 63), "quoted": `"` + strings.Repeat("X", 63) + `"`} {
		fsys := fstest.MapFS{
			"SEQUENCE.md":    {Data: []byte(seq("| 0001 | ws0 | 0001_a.sql | x |"))},
			"ws0/0001_a.sql": {Data: []byte(NoTransactionMarker + "\nCREATE INDEX CONCURRENTLY " + idx + " ON a (id);\n")},
		}
		if _, err := Load(fsys); err != nil {
			t.Fatalf("63-byte %s index name refused: %v", name, err)
		}
	}
}

// slowIndexMigrations builds an index whose expression sleeps per row, so
// the concurrent build reliably takes a few seconds and can be interrupted
// while it runs.
func slowIndexMigrations(t *testing.T) []Migration {
	t.Helper()
	fsys := fstest.MapFS{
		"SEQUENCE.md": {Data: []byte(seq(
			"| 0001 | ws0 | 0001_items.sql | Items |",
			"| 0002 | ws9 | 0002_items_slow_idx.sql | Slow concurrent index |",
		))},
		"ws0/0001_items.sql": {Data: []byte(`CREATE TABLE items (id int PRIMARY KEY);
INSERT INTO items SELECT generate_series(1, 60);
-- Declared IMMUTABLE so it can be indexed; it only slows the build down.
CREATE FUNCTION slow_id(i int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT i FROM pg_sleep(0.05)';
`)},
		"ws9/0002_items_slow_idx.sql": {Data: []byte(NoTransactionMarker + "\n-- Interrupted by the test.\nCREATE INDEX CONCURRENTLY items_slow_idx ON items (slow_id(id));\n")},
	}
	migs, err := Load(fsys)
	if err != nil {
		t.Fatal(err)
	}
	return migs
}

// indexState returns whether the index exists and is valid.
func indexState(t *testing.T, pool *pgxpool.Pool, name string) (exists, valid bool, oid uint32) {
	t.Helper()
	err := pool.QueryRow(context.Background(), `SELECT true, i.indisvalid, i.indexrelid::oid::int8
FROM pg_index i WHERE i.indexrelid = to_regclass($1)`, name).Scan(&exists, &valid, &oid)
	if err != nil && !strings.Contains(err.Error(), "no rows") {
		t.Fatal(err)
	}
	return exists, valid, oid
}

func recorded(t *testing.T, pool *pgxpool.Pool, version int) bool {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), "SELECT count(*) FROM schema_migrations WHERE version = $1", version).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// waitForIndexBuild waits until a CREATE INDEX CONCURRENTLY is in its
// building phase.
func waitForIndexBuild(ctx context.Context, t *testing.T, pool *pgxpool.Pool) int {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		var pid int
		err := pool.QueryRow(ctx, `SELECT pid FROM pg_stat_progress_create_index
WHERE command = 'CREATE INDEX CONCURRENTLY' AND phase LIKE 'building index%'`).Scan(&pid)
		if err == nil {
			return pid
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("concurrent index build did not start")
	return 0
}

// TestInterruptedConcurrentIndex covers NFR-OPS-01 (issue #130): a control
// plane killed or cancelled in the middle of a CREATE INDEX CONCURRENTLY
// migration starts again without manual steps.
func TestInterruptedConcurrentIndex(t *testing.T) {
	dsn := pgtest.Start(t)
	ctx := context.Background()

	interrupt := map[string]func(t *testing.T, pool *pgxpool.Pool, cancel context.CancelFunc, pid int){
		// The runner's context ends (SIGTERM during shutdown): pgx cancels
		// the statement and closes the connection.
		"runner context cancelled": func(_ *testing.T, _ *pgxpool.Pool, cancel context.CancelFunc, _ int) { cancel() },
		// The session is killed on the server (a pod killed by the kubelet
		// whose connection the server then drops, an operator's
		// pg_terminate_backend, a failover).
		"session terminated": func(t *testing.T, pool *pgxpool.Pool, _ context.CancelFunc, pid int) {
			if _, err := pool.Exec(ctx, "SELECT pg_terminate_backend($1)", pid); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, stop := range interrupt {
		t.Run(name, func(t *testing.T) {
			pool := newPool(t, dsn)
			resetSchema(t, pool)
			migs := slowIndexMigrations(t)

			// First start: interrupted in the middle of the build.
			rctx, cancel := context.WithCancel(ctx)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := (&Runner{Pool: newPool(t, dsn)}).Up(rctx, migs)
				done <- err
			}()
			stop(t, pool, cancel, waitForIndexBuild(ctx, t, pool))
			if err := <-done; err == nil {
				t.Fatal("interrupted run reported success")
			}
			if exists, valid, _ := indexState(t, pool, "items_slow_idx"); !exists || valid {
				t.Fatalf("after the interruption: exists=%v valid=%v, want an INVALID index", exists, valid)
			}
			if recorded(t, pool, 2) {
				t.Fatal("interrupted migration was recorded")
			}
			// Before the fix, the next start failed with "relation already
			// exists" on every restart.
			got, err := (&Runner{Pool: newPool(t, dsn)}).Up(ctx, migs)
			if err != nil {
				t.Fatalf("restart: %v", err)
			}
			if len(got) != 1 || got[0] != 2 {
				t.Fatalf("restart applied %v, want [2]", got)
			}
			if exists, valid, _ := indexState(t, pool, "items_slow_idx"); !exists || !valid {
				t.Fatalf("after the restart: exists=%v valid=%v, want a valid index", exists, valid)
			}
			if !recorded(t, pool, 2) {
				t.Fatal("migration not recorded after the restart")
			}
		})
	}
}

// TestResumeConcurrentIndex covers NFR-OPS-01 (issue #130): the states an
// interrupted CREATE INDEX CONCURRENTLY can leave behind.
func TestResumeConcurrentIndex(t *testing.T) {
	dsn := pgtest.Start(t)
	ctx := context.Background()

	t.Run("waiting for the lock is logged", func(t *testing.T) {
		pool := newPool(t, dsn)
		resetSchema(t, pool)
		// Another session holds the lock, like the orphaned session of a
		// killed pod whose build still runs.
		holder, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := holder.Exec(ctx, "SELECT pg_advisory_lock($1)", LockKey); err != nil {
			t.Fatal(err)
		}
		var logs syncBuffer
		r := &Runner{Pool: newPool(t, dsn), Logger: slog.New(slog.NewJSONHandler(&logs, nil)),
			PollInterval: 20 * time.Millisecond, LockLogInterval: 50 * time.Millisecond}
		done := make(chan error, 1)
		go func() { _, err := r.Up(ctx, testMigrations(t, false)); done <- err }()
		deadline := time.Now().Add(10 * time.Second)
		for strings.Count(logs.String(), "waiting for migration lock") < 2 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if _, err := holder.Exec(ctx, "SELECT pg_advisory_unlock($1)", LockKey); err != nil {
			t.Fatal(err)
		}
		holder.Release()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		out := logs.String()
		if strings.Count(out, "waiting for migration lock") < 2 || !strings.Contains(out, `"holder_pids":[`) {
			t.Fatalf("lock wait not logged periodically with the holder:\n%s", out)
		}
	})

	testResumeStates(t, dsn)
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func testResumeStates(t *testing.T, dsn string) {
	ctx := context.Background()

	t.Run("valid index without a schema_migrations row is recorded", func(t *testing.T) {
		pool := newPool(t, dsn)
		resetSchema(t, pool)
		migs := testMigrations(t, false)
		if _, err := (&Runner{Pool: pool}).Up(ctx, migs[:3]); err != nil {
			t.Fatal(err)
		}
		// The build finished but the session ended before the bookkeeping
		// row was written.
		if _, err := pool.Exec(ctx, "CREATE INDEX CONCURRENTLY items_name_idx ON items (name)"); err != nil {
			t.Fatal(err)
		}
		_, _, before := indexState(t, pool, "items_name_idx")
		got, err := (&Runner{Pool: pool}).Up(ctx, migs)
		if err != nil || len(got) != 1 || got[0] != 4 {
			t.Fatalf("applied %v, %v", got, err)
		}
		if _, valid, after := indexState(t, pool, "items_name_idx"); !valid || after != before {
			t.Fatalf("index rebuilt or invalid: valid=%v oid %d -> %d", valid, before, after)
		}
		if !recorded(t, pool, 4) {
			t.Fatal("not recorded")
		}
	})

	t.Run("INVALID index is dropped and built again", func(t *testing.T) {
		pool := newPool(t, dsn)
		resetSchema(t, pool)
		migs := testMigrations(t, false)
		if _, err := (&Runner{Pool: pool}).Up(ctx, migs[:3]); err != nil {
			t.Fatal(err)
		}
		// A duplicate key makes the unique build fail and leaves an
		// INVALID index of the migration's name behind.
		if _, err := pool.Exec(ctx, "INSERT INTO items VALUES (1, 'x'), (2, 'x')"); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "CREATE UNIQUE INDEX CONCURRENTLY items_name_idx ON items (name)"); err == nil {
			t.Fatal("unique build succeeded")
		}
		if exists, valid, _ := indexState(t, pool, "items_name_idx"); !exists || valid {
			t.Fatalf("setup: exists=%v valid=%v", exists, valid)
		}
		got, err := (&Runner{Pool: pool}).Up(ctx, migs)
		if err != nil || len(got) != 1 || got[0] != 4 {
			t.Fatalf("applied %v, %v", got, err)
		}
		if _, valid, _ := indexState(t, pool, "items_name_idx"); !valid {
			t.Fatal("index still INVALID")
		}
	})

	t.Run("relation of the same name that is not the index is refused", func(t *testing.T) {
		for name, setup := range map[string]string{
			"table":                "CREATE TABLE items_name_idx (id int)",
			"index on other table": "CREATE TABLE other (name text); CREATE INDEX items_name_idx ON other (name)",
		} {
			t.Run(name, func(t *testing.T) {
				pool := newPool(t, dsn)
				resetSchema(t, pool)
				migs := testMigrations(t, false)
				if _, err := (&Runner{Pool: pool}).Up(ctx, migs[:3]); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, setup); err != nil {
					t.Fatal(err)
				}
				_, err := (&Runner{Pool: pool}).Up(ctx, migs)
				if !errors.Is(err, ErrIndexConflict) || !strings.Contains(err.Error(), `"public"."items_name_idx"`) ||
					!strings.Contains(err.Error(), "docs/operations/upgrade.md") {
					t.Fatalf("got %v, want an actionable ErrIndexConflict", err)
				}
				if recorded(t, pool, 4) {
					t.Fatal("recorded despite the conflict")
				}
			})
		}
	})

	t.Run("repository migration 0030 resumes from an INVALID index", func(t *testing.T) {
		pool := newPool(t, dsn)
		resetSchema(t, pool)
		migs, err := Load(os.DirFS("../../../db/migrations"))
		if err != nil {
			t.Fatal(err)
		}
		var target Migration
		for _, m := range migs {
			if m.Path() == "ws9/0030_audit_events_class_action_time_idx.sql" {
				target = m
			}
		}
		if !target.NoTx || indexStatements(target.SQL) == nil {
			t.Fatalf("0030 is not a resumable index migration: %+v", target.Entry)
		}
		if _, err := (&Runner{Pool: pool}).Up(ctx, migs[:target.Seq-1]); err != nil {
			t.Fatal(err)
		}
		// Simulate the state a killed build leaves: the index exists and
		// is marked INVALID in the catalog.
		if _, err := pool.Exec(ctx, "CREATE INDEX audit_events_class_action_time_idx ON audit_events (class, action, time, seq)"); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'audit_events_class_action_time_idx'::regclass"); err != nil {
			t.Fatal(err)
		}
		if _, err := (&Runner{Pool: pool}).Up(ctx, migs); err != nil {
			t.Fatal(err)
		}
		if _, valid, _ := indexState(t, pool, "audit_events_class_action_time_idx"); !valid {
			t.Fatal("index still INVALID")
		}
		if !recorded(t, pool, target.Seq) {
			t.Fatal("0030 not recorded")
		}
	})
}
