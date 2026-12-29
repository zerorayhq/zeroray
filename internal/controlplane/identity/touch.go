package identity

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Deferred session touches (ADR-0089 decision 2, NFR-PERF-03). A data
// plane decision touches its session (GetSession with touch); when the
// touch is due it extends the idle expiry. Writing it on the request path
// costs a transaction and a synchronous commit, about a fifth of all
// decisions under load and so their 95th percentile. A plain touch, one
// that changes neither the request context nor ends the session, is
// therefore queued and written by Run within touchFlushInterval, all
// queued touches in one statement. GetSession answers with the extended
// expiry at once.
//
// A touch stays synchronous when the stored idle expiry is less than
// touchSyncMargin away, so that no replica's expiry sweep can end a
// session whose extension is still queued, and when Run is not running.
// A replica that stops abruptly loses at most touchFlushInterval of
// touches, each of which then extends the idle expiry at the session's
// next touch instead.

const (
	// touchFlushInterval is how often Run writes the queued touches.
	touchFlushInterval = time.Second
	// touchSyncMargin is the least remaining idle time for which a touch
	// may be deferred; far above touchFlushInterval.
	touchSyncMargin = 30 * time.Second
)

// pendingTouch is a queued touch of one session.
type pendingTouch struct {
	userID   string
	lastSeen time.Time
	idleExp  time.Time
}

// touchQueue holds the touches waiting for Run.
type touchQueue struct {
	mu      sync.Mutex
	active  bool // Run is writing touches
	pending map[string]pendingTouch
}

// deferTouch queues the touch of stored session x that sessionUpdate
// turned into y and reports whether it did. It refuses when Run is not
// running or x's idle expiry is less than touchSyncMargin after now.
func (s *Service) deferTouch(x, y *sessionRow, now time.Time) bool {
	if x.IdleExpiresAt.Sub(now) < touchSyncMargin {
		return false
	}
	q := &s.touches
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.active {
		return false
	}
	if q.pending == nil {
		q.pending = map[string]pendingTouch{}
	}
	if p, ok := q.pending[y.ID]; ok && !p.lastSeen.Before(y.LastSeenAt) {
		return true
	}
	q.pending[y.ID] = pendingTouch{userID: y.UserID, lastSeen: y.LastSeenAt, idleExp: y.IdleExpiresAt}
	return true
}

// setTouchWriter marks whether Run writes deferred touches.
func (s *Service) setTouchWriter(active bool) {
	s.touches.mu.Lock()
	s.touches.active = active
	s.touches.mu.Unlock()
}

// flushTouches writes the queued touches in one statement. A touch never
// moves last_seen_at back and never touches an ended session; the idle
// expiry is capped at the absolute expiry as in sessionUpdate. On failure
// the touches are queued again unless a newer one arrived meanwhile.
func (s *Service) flushTouches(ctx context.Context) error {
	q := &s.touches
	q.mu.Lock()
	pending := q.pending
	q.pending = nil
	q.mu.Unlock()
	if len(pending) == 0 {
		return nil
	}
	ids := make([]string, 0, len(pending))
	seen := make([]time.Time, 0, len(pending))
	idle := make([]time.Time, 0, len(pending))
	for id, p := range pending {
		ids, seen, idle = append(ids, id), append(seen, p.lastSeen), append(idle, p.idleExp)
	}
	_, err := s.db.Exec(ctx, `WITH t AS (
			SELECT * FROM unnest($1::uuid[], $2::timestamptz[], $3::timestamptz[]) AS t(id, seen, idle)
		), touched AS (
			UPDATE sessions s SET last_seen_at = t.seen, idle_expires_at = LEAST(t.idle, s.expires_at)
			FROM t WHERE s.id = t.id AND s.ended_at IS NULL AND s.last_seen_at < t.seen
			RETURNING s.user_id, t.seen
		)
		UPDATE users u SET last_seen_at = m.seen
		FROM (SELECT user_id, max(seen) AS seen FROM touched GROUP BY user_id) m
		WHERE u.id = m.user_id AND u.last_seen_at < m.seen`, ids, seen, idle)
	if err != nil {
		q.mu.Lock()
		if q.pending == nil {
			q.pending = map[string]pendingTouch{}
		}
		for id, p := range pending {
			if cur, ok := q.pending[id]; !ok || cur.lastSeen.Before(p.lastSeen) {
				q.pending[id] = p
			}
		}
		q.mu.Unlock()
	}
	return err
}

// runTouches writes deferred touches until ctx ends, then writes the rest.
func (s *Service) runTouches(ctx context.Context) {
	s.setTouchWriter(true)
	tick := time.NewTicker(touchFlushInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			s.setTouchWriter(false)
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			if err := s.flushTouches(fctx); err != nil {
				s.log.Warn("identity: final session touch write failed", slog.Any("error", err))
			}
			cancel()
			return
		case <-tick.C:
			if err := s.flushTouches(ctx); err != nil && ctx.Err() == nil {
				s.log.Warn("identity: session touch write failed", slog.Any("error", err))
			}
		}
	}
}
