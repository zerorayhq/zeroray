package audit

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
)

// TestAppendGroupCommit covers NFR-PERF-03 and FR-AUD-01 (#409):
// concurrent Append calls share group transactions, so a policy decision
// no longer waits for one chain-lock hold and one commit per earlier
// decision, and waiting callers hold no pool connection. Every event is
// still stored once, in one valid chain, before its Append returns.
func TestAppendGroupCommit(t *testing.T) {
	c := startCluster(t)

	t.Run("concurrent appends share transactions", func(t *testing.T) {
		db := c.newDB(t)
		var groups atomic.Int32
		db.store.insertStep = func(int) {
			if groups.Add(1) == 1 {
				time.Sleep(200 * time.Millisecond) // let the others queue
			}
		}
		const workers, each = 32, 10
		var wg sync.WaitGroup
		errs := make(chan error, workers*each)
		for w := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range each {
					r := accessEvent(t, "allow", time.Now(), "user-"+string(rune('a'+w%26)))
					if err := db.store.Append(t.Context(), []*commonv1.AuditRecord{r}); err != nil {
						errs <- err
						return
					}
					// Committed before Append returns.
					var n int
					if err := db.owner.QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE id = $1`, r.EventId).Scan(&n); err != nil || n != 1 {
						errs <- errors.New("event not stored when Append returned")
						return
					}
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		var n int
		if err := db.owner.QueryRow(t.Context(), `SELECT count(*) FROM audit_events`).Scan(&n); err != nil || n != workers*each {
			t.Fatalf("stored %d events, want %d (%v)", n, workers*each, err)
		}
		if g := groups.Load(); g > workers*each/4 {
			t.Errorf("%d transactions for %d concurrent appends, want them grouped", g, workers*each)
		}
		if res := db.verify(t); !res.Valid {
			t.Errorf("chain not valid after grouped appends: %+v", res)
		}
		if got := testCounter(t, db.store.appended); got != workers*each {
			t.Errorf("appended counter = %v, want %d", got, workers*each)
		}
	})

	// blocked starts an append that holds the writer until release is
	// closed, so later appends queue behind it.
	blocked := func(t *testing.T, db *testDB) (release chan struct{}, done chan error) {
		t.Helper()
		release, done = make(chan struct{}), make(chan error, 1)
		var once sync.Once
		started := make(chan struct{})
		db.store.insertStep = func(int) {
			once.Do(func() { close(started); <-release })
		}
		go func() {
			done <- db.store.Append(t.Context(), []*commonv1.AuditRecord{accessEvent(t, "allow", time.Now(), "blocker")})
		}()
		<-started
		return release, done
	}
	stored := func(t *testing.T, db *testDB, id string) int {
		t.Helper()
		var n int
		if err := db.owner.QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE id = $1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Run("abandoned batch is not written", func(t *testing.T) {
		db := c.newDB(t)
		release, done := blocked(t, db)
		r := accessEvent(t, "allow", time.Now(), "alice")
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if err := db.store.Append(ctx, []*commonv1.AuditRecord{r}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Append past its deadline = %v, want DeadlineExceeded", err)
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		// The caller reported failure (a decision issued no grant), so the
		// event must not appear later (FR-AUD-01).
		if err := db.store.Append(t.Context(), []*commonv1.AuditRecord{accessEvent(t, "allow", time.Now(), "after")}); err != nil {
			t.Fatal(err)
		}
		if n := stored(t, db, r.EventId); n != 0 {
			t.Fatalf("abandoned event stored %d times", n)
		}
		// Its retry stores it once.
		if err := db.store.Append(t.Context(), []*commonv1.AuditRecord{r}); err != nil {
			t.Fatal(err)
		}
		if n := stored(t, db, r.EventId); n != 1 {
			t.Fatalf("retried event stored %d times, want once", n)
		}
	})

	t.Run("same event from two callers is stored once", func(t *testing.T) {
		db := c.newDB(t)
		release, done := blocked(t, db)
		r := accessEvent(t, "allow", time.Now(), "alice")
		errs := make(chan error, 2)
		for range 2 {
			go func() {
				// Each caller parses its own copy, as two deliveries would.
				cp := &commonv1.AuditRecord{EventId: r.EventId, EventJson: append([]byte(nil), r.EventJson...)}
				errs <- db.store.Append(t.Context(), []*commonv1.AuditRecord{cp})
			}()
		}
		time.Sleep(100 * time.Millisecond) // both queued behind the blocker
		close(release)
		for range 2 {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if n := stored(t, db, r.EventId); n != 1 {
			t.Fatalf("event stored %d times, want once", n)
		}
		if res := db.verify(t); !res.Valid {
			t.Errorf("chain not valid: %+v", res)
		}
	})

	t.Run("full queue fails at once", func(t *testing.T) {
		db := c.newDB(t)
		db.store.group.limit = 2
		release, done := blocked(t, db)
		queued := make(chan error, 2)
		for range 2 {
			go func() {
				queued <- db.store.Append(t.Context(), []*commonv1.AuditRecord{accessEvent(t, "allow", time.Now(), "q")})
			}()
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			db.store.group.mu.Lock()
			n := db.store.group.queued
			db.store.group.mu.Unlock()
			if n == 2 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d events queued, want 2", n)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err := db.store.Append(t.Context(), []*commonv1.AuditRecord{accessEvent(t, "allow", time.Now(), "over")}); !errors.Is(err, ErrBusy) {
			t.Fatalf("Append on a full queue = %v, want ErrBusy", err)
		}
		close(release)
		for range 2 {
			if err := <-queued; err != nil {
				t.Fatal(err)
			}
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}
