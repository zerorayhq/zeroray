package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// TestRevisionsFollowCommitOrder proves that a revision bump waits for an
// open bump to commit, so a reader never sees a later revision before an
// earlier one (section 5.1).
func TestRevisionsFollowCommitOrder(t *testing.T) {
	pool := coretest.StartDB(t)
	ctx := context.Background()
	a, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	revA, err := store.BumpRevision(ctx, a, "a")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan uint64)
	go func() {
		b, err := pool.Begin(ctx)
		if err != nil {
			t.Error(err)
			close(done)
			return
		}
		rev, err := store.BumpRevision(ctx, b, "b")
		if err != nil {
			t.Error(err)
		}
		_ = b.Commit(ctx)
		done <- rev
	}()
	select {
	case <-done:
		t.Fatal("second bump did not wait for the open one")
	case <-time.After(300 * time.Millisecond):
	}
	if err := a.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if revB := <-done; revB <= revA {
		t.Fatalf("revisions %d then %d", revA, revB)
	}
}
