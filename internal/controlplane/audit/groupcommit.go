package audit

import (
	"context"
	"errors"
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
)

// groupCommit is the queue of Append batches waiting for the writer.
type groupCommit struct {
	mu      sync.Mutex
	queue   []*groupRequest
	running bool
}

// groupRequest is one caller's validated batch and, once done is closed,
// its result.
type groupRequest struct {
	batch []pending
	err   error
	done  chan struct{}
}

// chainError is an error of linking one event into the chain (not of the
// database): it fails only the batch that contains the event.
type chainError struct{ err error }

func (e *chainError) Error() string { return e.err.Error() }
func (e *chainError) Unwrap() error { return e.err }

// commitGrouped stores batch through the group commit and returns once it
// is committed, or when ctx ends first.
func (s *Store) commitGrouped(ctx context.Context, batch []pending) error {
	r := &groupRequest{batch: batch, done: make(chan struct{})}
	g := &s.group
	g.mu.Lock()
	g.queue = append(g.queue, r)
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
		g.mu.Unlock()
		s.writeGroup(reqs)
	}
}

// writeGroup stores the batches of reqs in one transaction, in queue
// order. When one event cannot be chained, each batch is written alone so
// that it fails only its own caller.
func (s *Store) writeGroup(reqs []*groupRequest) {
	err := s.insertGroup(reqs)
	var ce *chainError
	if err != nil && len(reqs) > 1 && errors.As(err, &ce) {
		for _, r := range reqs {
			r.err = s.insertGroup([]*groupRequest{r})
			close(r.done)
		}
		return
	}
	for _, r := range reqs {
		r.err = err
		close(r.done)
	}
}

func (s *Store) insertGroup(reqs []*groupRequest) error {
	var batch []pending
	seen := map[string]bool{}
	for _, r := range reqs {
		for _, p := range r.batch {
			if !seen[p.id] { // two callers may deliver the same event
				seen[p.id] = true
				batch = append(batch, p)
			}
		}
	}
	if s.insertStep != nil {
		s.insertStep(len(batch))
	}
	ctx, cancel := context.WithTimeout(context.Background(), groupTimeout)
	defer cancel()
	n, err := s.insert(ctx, batch)
	if err != nil {
		return err
	}
	s.appended.Add(float64(n))
	return nil
}
