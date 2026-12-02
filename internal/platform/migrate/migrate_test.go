package migrate

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

func newPool(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// resetSchema gives each subtest an empty public schema.
func resetSchema(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), "DROP SCHEMA public CASCADE; CREATE SCHEMA public"); err != nil {
		t.Fatal(err)
	}
}

func testMigrations(t *testing.T, sleep bool) []Migration {
	t.Helper()
	slow := ""
	if sleep {
		// Keeps the first runner inside the lock long enough for the
		// concurrency test to overlap.
		slow = "SELECT pg_sleep(0.5);\n"
	}
	fsys := fstest.MapFS{
		"SEQUENCE.md": {Data: []byte(seq(
			"| 0001 | ws0 | 0001_init.sql | Baseline |",
			"| 0002 | ws1 | 0002_items.sql | Items |",
			"| 0003 | ws3 | 0003_items_name.sql | Column added by a later workstream |",
			"| 0004 | ws9 | 0004_items_idx.sql | Concurrent index |",
		))},
		"ws0/0001_init.sql":  {Data: []byte("CREATE TABLE ordering (seq int, at timestamptz DEFAULT clock_timestamp());\nINSERT INTO ordering (seq) VALUES (1);\n")},
		"ws1/0002_items.sql": {Data: []byte(slow + "CREATE TABLE items (id int PRIMARY KEY);\nINSERT INTO ordering (seq) VALUES (2);\n")},
		// Depends on 0002: fails if the order is wrong.
		"ws3/0003_items_name.sql": {Data: []byte("ALTER TABLE items ADD COLUMN name text;\nINSERT INTO ordering (seq) VALUES (3);\n")},
		"ws9/0004_items_idx.sql":  {Data: []byte(NoTransactionMarker + "\nCREATE INDEX CONCURRENTLY items_name_idx ON items (name);\n")},
	}
	migs, err := Load(fsys)
	if err != nil {
		t.Fatal(err)
	}
	return migs
}

// TestRunner covers NFR-OPS-01: schema migrations are applied automatically,
// in the global order, exactly once, by one replica at a time.
func TestRunner(t *testing.T) {
	dsn := pgtest.Start(t)
	ctx := context.Background()

	t.Run("order and idempotency", func(t *testing.T) {
		pool := newPool(t, dsn)
		resetSchema(t, pool)
		r := &Runner{Pool: pool}
		migs := testMigrations(t, false)
		got, err := r.Up(ctx, migs)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 4 || got[0] != 1 || got[3] != 4 {
			t.Fatalf("applied %v", got)
		}
		rows, _ := pool.Query(ctx, "SELECT seq FROM ordering ORDER BY at")
		var order []int
		for rows.Next() {
			var s int
			_ = rows.Scan(&s)
			order = append(order, s)
		}
		rows.Close()
		if len(order) != 3 || order[0] != 1 || order[1] != 2 || order[2] != 3 {
			t.Fatalf("execution order %v", order)
		}
		again, err := r.Up(ctx, migs)
		if err != nil || len(again) != 0 {
			t.Fatalf("second run applied %v, %v", again, err)
		}
		var n int
		_ = pool.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&n)
		if n != 4 {
			t.Fatalf("schema_migrations has %d rows", n)
		}
	})

	t.Run("two concurrent runners, one applies", func(t *testing.T) {
		resetSchema(t, newPool(t, dsn))
		migs := testMigrations(t, true)
		var wg sync.WaitGroup
		results := make([][]int, 2)
		errs := make([]error, 2)
		for i := range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// Separate pools stand in for separate replicas.
				results[i], errs[i] = (&Runner{Pool: newPool(t, dsn)}).Up(ctx, migs)
			}()
		}
		wg.Wait()
		if errs[0] != nil || errs[1] != nil {
			t.Fatalf("errors: %v, %v", errs[0], errs[1])
		}
		if len(results[0])+len(results[1]) != 4 || (len(results[0]) != 0 && len(results[1]) != 0) {
			t.Fatalf("applied by runner 1: %v, runner 2: %v; want all by exactly one", results[0], results[1])
		}
	})

	t.Run("modified applied migration is refused", func(t *testing.T) {
		pool := newPool(t, dsn)
		resetSchema(t, pool)
		r := &Runner{Pool: pool}
		migs := testMigrations(t, false)
		if _, err := r.Up(ctx, migs[:2]); err != nil {
			t.Fatal(err)
		}
		changed := append([]Migration(nil), migs...)
		changed[1].Checksum = strings.Repeat("0", 64)
		if _, err := r.Up(ctx, changed); !errors.Is(err, ErrChecksum) {
			t.Fatalf("got %v, want ErrChecksum", err)
		}
	})

	t.Run("pending migration older than applied is refused", func(t *testing.T) {
		pool := newPool(t, dsn)
		resetSchema(t, pool)
		r := &Runner{Pool: pool}
		migs := testMigrations(t, false)
		if _, err := r.Up(ctx, []Migration{migs[0], migs[1], migs[2]}); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "DELETE FROM schema_migrations WHERE version = 2"); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Up(ctx, migs); !errors.Is(err, ErrOutOfOrder) {
			t.Fatalf("got %v, want ErrOutOfOrder", err)
		}
	})

	t.Run("failed migration rolls back and is retried", func(t *testing.T) {
		pool := newPool(t, dsn)
		resetSchema(t, pool)
		r := &Runner{Pool: pool}
		migs := testMigrations(t, false)
		broken := append([]Migration(nil), migs[:2]...)
		broken[1].SQL = "CREATE TABLE items (id int PRIMARY KEY);\nSELECT * FROM does_not_exist;\n"
		got, err := r.Up(ctx, broken)
		if err == nil || len(got) != 1 {
			t.Fatalf("got %v %v", got, err)
		}
		var exists bool
		_ = pool.QueryRow(ctx, "SELECT to_regclass('items') IS NOT NULL").Scan(&exists)
		if exists {
			t.Fatal("failed migration was not rolled back")
		}
		if got, err := r.Up(ctx, migs); err != nil || len(got) != 3 {
			t.Fatalf("retry applied %v, %v", got, err)
		}
	})

	t.Run("newer database tolerated by older binary", func(t *testing.T) {
		pool := newPool(t, dsn)
		resetSchema(t, pool)
		r := &Runner{Pool: pool}
		migs := testMigrations(t, false)
		if _, err := r.Up(ctx, migs); err != nil {
			t.Fatal(err)
		}
		if got, err := r.Up(ctx, migs[:2]); err != nil || len(got) != 0 {
			t.Fatalf("older binary: %v %v", got, err)
		}
	})

	t.Run("repository migrations apply", func(t *testing.T) {
		pool := newPool(t, dsn)
		resetSchema(t, pool)
		migs, err := Load(os.DirFS("../../../db/migrations"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (&Runner{Pool: pool}).Up(ctx, migs); err != nil {
			t.Fatal(err)
		}
	})
}
