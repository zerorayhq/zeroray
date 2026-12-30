package audit

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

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

// TestGroupCommitMetrics covers NFR-PERF-03 (#409): the group commit
// observes the events of each group transaction, the queue wait of each
// caller's batch and the time of each transaction, so a burst shows where
// an append waited.
func TestGroupCommitMetrics(t *testing.T) {
	c := startCluster(t)
	newHist := func(name string, buckets []float64) prometheus.Histogram {
		return prometheus.NewHistogram(prometheus.HistogramOpts{Name: name, Buckets: buckets})
	}
	events := newHist("events", []float64{1, 2, 5, 10, 20, 50, 100})
	wait := newHist("wait_seconds", prometheus.DefBuckets)
	commit := newHist("commit_seconds", prometheus.DefBuckets)
	db := c.newDBWith(t, func(o *Options) {
		o.GroupEvents, o.GroupQueueWait, o.GroupCommit = events, wait, commit
	})
	var groups atomic.Int32
	db.store.insertStep = func(int) {
		if groups.Add(1) == 1 {
			time.Sleep(100 * time.Millisecond) // let the others queue
		}
	}
	const workers = 8
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w > 0 {
				time.Sleep(20 * time.Millisecond) // queue behind the first
			}
			r := accessEvent(t, "allow", time.Now(), "user-"+string(rune('a'+w)))
			if err := db.store.Append(t.Context(), []*commonv1.AuditRecord{r}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	g := uint64(groups.Load())
	ev, wt, cm := histogramOf(t, events), histogramOf(t, wait), histogramOf(t, commit)
	if ev.GetSampleCount() != g || cm.GetSampleCount() != g {
		t.Fatalf("observed %d group sizes and %d commits, want %d each", ev.GetSampleCount(), cm.GetSampleCount(), g)
	}
	if ev.GetSampleSum() != workers {
		t.Errorf("group sizes sum to %v, want %d events", ev.GetSampleSum(), workers)
	}
	if g >= workers {
		t.Errorf("%d groups for %d appends, want them grouped", g, workers)
	}
	if wt.GetSampleCount() != workers {
		t.Errorf("observed %d queue waits, want one per append (%d)", wt.GetSampleCount(), workers)
	}
	// The appends queued behind the first group waited for its commit.
	if wt.GetSampleSum() < 0.05 {
		t.Errorf("queue waits sum to %vs, want the wait behind the first group", wt.GetSampleSum())
	}
	if cm.GetSampleSum() < 0.1 {
		t.Errorf("commit times sum to %vs, want at least the held first group", cm.GetSampleSum())
	}
}

// TestGroupCommitMetricsSkipFailedGroups: a group that fails with one
// caller's statement is written again batch by batch; only the committed
// transactions are observed, so the group sizes add up to the events
// stored, not to twice as many (review of #416, NFR-PERF-03).
func TestGroupCommitMetricsSkipFailedGroups(t *testing.T) {
	c := startCluster(t)
	events := prometheus.NewHistogram(prometheus.HistogramOpts{Name: "events", Buckets: []float64{1, 2, 5, 10}})
	commit := prometheus.NewHistogram(prometheus.HistogramOpts{Name: "commit_seconds", Buckets: prometheus.DefBuckets})
	db := c.newDBWith(t, func(o *Options) { o.GroupEvents, o.GroupCommit = events, commit })
	ctx := t.Context()
	if _, err := db.owner.Exec(ctx, `CREATE TABLE side_writes (id text PRIMARY KEY);
		GRANT INSERT, SELECT ON side_writes TO zeroray_app;
		INSERT INTO side_writes (id) VALUES ('taken')`); err != nil {
		t.Fatal(err)
	}
	request := func(id string) *groupRequest {
		t.Helper()
		ev, err := parseRecord(accessEvent(t, "allow", time.Now(), "user-"+id))
		if err != nil {
			t.Fatal(err)
		}
		return &groupRequest{ctx: ctx, batch: []pending{{id: ev["id"].(string), ev: ev}},
			writes: []write{{sql: `INSERT INTO side_writes (id) VALUES ($1)`, args: []any{id}}}, done: make(chan struct{})}
	}
	reqs := []*groupRequest{request("a"), request("taken"), request("b")} // "taken": duplicate key, class 23
	db.store.writeGroup(reqs)
	for i, r := range reqs {
		<-r.done
		if (r.err != nil) != (i == 1) {
			t.Fatalf("request %d: err %v", i, r.err)
		}
	}
	ev, cm := histogramOf(t, events), histogramOf(t, commit)
	if ev.GetSampleCount() != 2 || ev.GetSampleSum() != 2 {
		t.Errorf("observed %d groups with %v events, want the 2 committed single-batch groups with 2 events", ev.GetSampleCount(), ev.GetSampleSum())
	}
	if cm.GetSampleCount() != 2 {
		t.Errorf("observed %d commit durations, want 2", cm.GetSampleCount())
	}
}

func histogramOf(t *testing.T, h prometheus.Histogram) *dto.Histogram {
	t.Helper()
	var m dto.Metric
	if err := h.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetHistogram()
}
