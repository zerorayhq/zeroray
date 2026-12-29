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
		if g := groups.Load(); g >= workers*each/2 {
			t.Errorf("%d transactions for %d concurrent appends, want them grouped", g, workers*each)
		}
		if res := db.verify(t); !res.Valid {
			t.Errorf("chain not valid after grouped appends: %+v", res)
		}
		if got := testCounter(t, db.store.appended); got != workers*each {
			t.Errorf("appended counter = %v, want %d", got, workers*each)
		}
	})

	t.Run("caller stops waiting at its deadline", func(t *testing.T) {
		db := c.newDB(t)
		release := make(chan struct{})
		db.store.insertStep = func(int) { <-release }
		r := accessEvent(t, "allow", time.Now(), "alice")
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if err := db.store.Append(ctx, []*commonv1.AuditRecord{r}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Append past its deadline = %v, want DeadlineExceeded", err)
		}
		close(release)
		// The caller retries; the event is stored once (at-least-once).
		if err := db.store.Append(t.Context(), []*commonv1.AuditRecord{r}); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := db.owner.QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE id = $1`, r.EventId).Scan(&n); err != nil || n != 1 {
			t.Fatalf("event stored %d times (%v), want once", n, err)
		}
	})
}
