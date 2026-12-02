package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// TestMasterKeyMarker covers the ADR-0025 marker (FR-CRT-04): an
// unmigrated database has no marker, the first mark records the label,
// and a later mark keeps the first one.
func TestMasterKeyMarker(t *testing.T) {
	ctx := context.Background()
	empty, err := pgx.Connect(ctx, pgtest.Start(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = empty.Close(ctx) }()
	if marked, err := store.MasterKeyMarked(ctx, empty); err != nil || marked {
		t.Fatalf("unmigrated database: marked %v, err %v", marked, err)
	}

	pool := coretest.StartDB(t)
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if marked, err := store.MasterKeyMarked(ctx, conn.Conn()); err != nil || marked {
		t.Fatalf("before the first start: marked %v, err %v", marked, err)
	}
	if err := store.MarkMasterKey(ctx, pool, "first"); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkMasterKey(ctx, pool, "second"); err != nil {
		t.Fatal(err)
	}
	if marked, err := store.MasterKeyMarked(ctx, conn.Conn()); err != nil || !marked {
		t.Fatalf("after the first start: marked %v, err %v", marked, err)
	}
	var label string
	if err := pool.QueryRow(ctx, `SELECT value #>> '{}' FROM settings WHERE key = $1`, store.MasterKeyKey).Scan(&label); err != nil || label != "first" {
		t.Fatalf("marker %q, err %v", label, err)
	}
}
