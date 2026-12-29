package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Deferred session touches (ADR-0089 decision 2, NFR-PERF-03). A data
// plane decision touches its session (GetSession with touch); when the
// touch is due it extends the idle expiry. Writing it on the request path
// costs a transaction and a synchronous commit, about a fifth of all
// decisions under load and so their 95th percentile. A plain touch, one
// that changes neither the request context nor ends the session, is
// therefore queued and written by Run within touchFlushInterval, all
// queued touches in one transaction. GetSession answers with the extended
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

// flushTouches writes the queued touches. A touch never moves
// last_seen_at back and never touches an ended session; the idle expiry is
// capped at the absolute expiry as in sessionUpdate. On failure the
// touches are queued again unless a newer one arrived meanwhile; after a
// data or integrity error (SQLSTATE class 22 or 23), which would repeat
// on every attempt and block all later touches, they are dropped and the
// sessions keep their stored idle expiry (fails safe).
func (s *Service) flushTouches(ctx context.Context) error {
	q := &s.touches
	q.mu.Lock()
	pending := q.pending
	q.pending = nil
	q.mu.Unlock()
	if len(pending) == 0 {
		return nil
	}
	err := s.writeTouches(ctx, pending)
	if err != nil && permanentTouchError(err) {
		s.log.WarnContext(ctx, "identity: session touches dropped", "sessions", len(pending), "error", err)
		return err
	}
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

// writeTouches stores touches in one transaction. Rows are locked in a
// fixed order, the sessions by ID and then their users by ID, so that
// replicas writing overlapping touches at the same time, and the
// synchronous touch, which locks one session and then its user, never
// wait on each other in a cycle (no deadlock, SQLSTATE 40P01).
func (s *Service) writeTouches(ctx context.Context, pending map[string]pendingTouch) error {
	ids := make([]string, 0, len(pending))
	for id := range pending {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	seen := make([]time.Time, len(ids))
	idle := make([]time.Time, len(ids))
	for i, id := range ids {
		seen[i], idle[i] = pending[id].lastSeen, pending[id].idleExp
	}
	return s.inTx(ctx, func(tx *txn) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM sessions WHERE id = ANY($1::uuid[]) AND ended_at IS NULL
			ORDER BY id FOR NO KEY UPDATE`, ids); err != nil {
			return fmt.Errorf("identity: lock touched sessions: %w", err)
		}
		rows, err := tx.Query(ctx, `UPDATE sessions s SET last_seen_at = t.seen, idle_expires_at = LEAST(t.idle, s.expires_at)
			FROM unnest($1::uuid[], $2::timestamptz[], $3::timestamptz[]) AS t(id, seen, idle)
			WHERE s.id = t.id AND s.ended_at IS NULL AND s.last_seen_at < t.seen
			RETURNING s.user_id::text, t.seen`, ids, seen, idle)
		if err != nil {
			return fmt.Errorf("identity: write session touches: %w", err)
		}
		users := map[string]time.Time{}
		var uid string
		var at time.Time
		if _, err := pgx.ForEachRow(rows, []any{&uid, &at}, func() error {
			if cur, ok := users[uid]; !ok || cur.Before(at) {
				users[uid] = at
			}
			return nil
		}); err != nil {
			return fmt.Errorf("identity: write session touches: %w", err)
		}
		if len(users) == 0 {
			return nil
		}
		uids := make([]string, 0, len(users))
		for id := range users {
			uids = append(uids, id)
		}
		slices.Sort(uids)
		useen := make([]time.Time, len(uids))
		for i, id := range uids {
			useen[i] = users[id]
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id = ANY($1::uuid[]) ORDER BY id FOR NO KEY UPDATE`, uids); err != nil {
			return fmt.Errorf("identity: lock touched users: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE users u SET last_seen_at = m.seen
			FROM unnest($1::uuid[], $2::timestamptz[]) AS m(id, seen)
			WHERE u.id = m.id AND u.last_seen_at < m.seen`, uids, useen); err != nil {
			return fmt.Errorf("identity: write user touches: %w", err)
		}
		return nil
	})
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

// permanentTouchError reports a data or integrity error (SQLSTATE class 22
// or 23), which a retry of the same touches would repeat.
func permanentTouchError(err error) bool {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || len(pe.Code) < 2 {
		return false
	}
	return pe.Code[:2] == "22" || pe.Code[:2] == "23"
}
