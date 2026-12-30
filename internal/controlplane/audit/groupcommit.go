package audit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Group commit of Append (#409, NFR-PERF-03). Every append takes the
// chain lock, so appends of one cluster are serial. When each one ran its
// own transaction, concurrent callers (one per policy decision) each held
// a pool connection while they queued for the lock, and every append paid
// a full commit, which waits for a synchronous replica. Now the callers of
// one control plane replica queue their batches here and a single writer
// stores everything queued in one transaction: one lock hold, one commit
// and one pool connection per group, however many callers wait.

const (
	// maxGroupEvents bounds the events of one group transaction; a caller's
	// batch is never split, so a larger batch forms a group of its own.
	maxGroupEvents = 1000
	// groupTimeout bounds one group transaction. Callers stop waiting when
	// their own context ends; the group is still written, and a retried
	// batch drops the events already stored (at-least-once delivery).
	groupTimeout = 30 * time.Second
	// maxQueuedEvents bounds the events waiting for the writer (default of
	// groupCommit.limit). Beyond it Append fails at once, so a database
	// outage cannot build a backlog that delays every decision after
	// recovery.
	maxQueuedEvents = 20000
)

// ErrBusy is returned by Append when the group commit queue is full. Like
// every error but a RejectedError it means nothing was stored.
var ErrBusy = errors.New("audit: append queue full")

// groupCommit is the queue of Append batches waiting for the writer.
type groupCommit struct {
	mu      sync.Mutex
	queue   []*groupRequest
	queued  int // events in queue
	running bool
	// limit overrides maxQueuedEvents when set (tests only).
	limit int
}

// groupRequest is one caller's validated batch and, once done is closed,
// its result.
type groupRequest struct {
	ctx    context.Context
	batch  []pending
	writes []write
	err    error
	done   chan struct{}
	queued time.Time // when the batch entered the queue
}

// chainError is an error of linking one event into the chain, or a data
// or integrity error (SQLSTATE class 22 or 23) of a caller's statement
// (AppendWith), not of the database: it fails only the batch that
// contains the event or statement.
type chainError struct{ err error }

func (e *chainError) Error() string { return e.err.Error() }
func (e *chainError) Unwrap() error { return e.err }

// commitGrouped stores batch through the group commit and returns once it
// is committed, or when ctx ends first.
func (s *Store) commitGrouped(ctx context.Context, batch []pending, writes []write) error {
	r := &groupRequest{ctx: ctx, batch: batch, writes: writes, done: make(chan struct{}), queued: time.Now()}
	g := &s.group
	g.mu.Lock()
	limit := maxQueuedEvents
	if g.limit > 0 {
		limit = g.limit
	}
	if g.queued > 0 && g.queued+len(batch) > limit {
		g.mu.Unlock()
		return ErrBusy
	}
	g.queue = append(g.queue, r)
	g.queued += len(batch)
	if !g.running {
		g.running = true
		go s.writeGroups()
	}
	g.mu.Unlock()
	select {
	case <-r.done:
		return r.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// writeGroups writes queued batches until the queue is empty. Only one
// runs at a time, so it exits when idle and the store needs no Close.
func (s *Store) writeGroups() {
	g := &s.group
	for {
		g.mu.Lock()
		n, events := 0, 0
		for n < len(g.queue) && (n == 0 || events+len(g.queue[n].batch) <= maxGroupEvents) {
			events += len(g.queue[n].batch)
			n++
		}
		if n == 0 {
			g.running = false
			g.mu.Unlock()
			return
		}
		reqs := g.queue[:n:n]
		g.queue = g.queue[n:]
		g.queued -= events
		g.mu.Unlock()
		// A caller that stopped waiting has already reported failure (for a
		// decision: no grant was issued), so its batch is not written; it
		// would record what never took effect (FR-AUD-01). Only a batch
		// abandoned while its group commits can still be stored.
		live := reqs[:0:0]
		for _, r := range reqs {
			if err := r.ctx.Err(); err != nil {
				r.err = err
				close(r.done)
				continue
			}
			live = append(live, r)
		}
		if len(live) > 0 {
			start := time.Now()
			for _, r := range live {
				s.groupQueueWait.Observe(start.Sub(r.queued).Seconds())
			}
			s.writeGroup(live)
		}
	}
}

// writeGroup stores the batches of reqs in one transaction, in queue
// order. When one event cannot be chained or one caller's statement
// fails with its own error, each batch whose caller still waits is written
// alone so that it fails only its own caller.
func (s *Store) writeGroup(reqs []*groupRequest) {
	err := s.safeInsertGroup(reqs)
	var ce *chainError
	if err != nil && len(reqs) > 1 && errors.As(err, &ce) {
		for _, r := range reqs {
			// A caller that stopped waiting meanwhile has reported
			// failure; its batch is not written (as in writeGroups).
			if cerr := r.ctx.Err(); cerr != nil {
				r.err = cerr
			} else {
				r.err = s.safeInsertGroup([]*groupRequest{r})
			}
			close(r.done)
		}
		return
	}
	for _, r := range reqs {
		r.err = err
		close(r.done)
	}
}

// safeInsertGroup is insertGroup, with a panic turned into the group's
// error: the writer runs outside any request's recovery, and its callers
// must still be answered.
func (s *Store) safeInsertGroup(reqs []*groupRequest) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = &chainError{err: fmt.Errorf("audit: group commit panic: %v", p)}
		}
	}()
	return s.insertGroup(reqs)
}

func (s *Store) insertGroup(reqs []*groupRequest) error {
	var batch []pending
	var writes []write
	seen := map[string]bool{}
	for _, r := range reqs {
		writes = append(writes, r.writes...)
		for _, p := range r.batch {
			if !seen[p.id] { // two callers may deliver the same event
				seen[p.id] = true
				batch = append(batch, p)
			}
		}
	}
	start := time.Now()
	if s.insertStep != nil {
		s.insertStep(len(batch))
	}
	ctx, cancel := context.WithTimeout(context.Background(), groupTimeout)
	defer cancel()
	n, err := s.insert(ctx, batch, writes)
	if err != nil {
		// A failed group is written again batch by batch (writeGroup);
		// only committed groups are observed, so no event counts twice.
		return err
	}
	s.groupCommit.Observe(time.Since(start).Seconds())
	s.groupEvents.Observe(float64(len(batch)))
	s.appended.Add(float64(n))
	return nil
}
