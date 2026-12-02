package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
)

// Outbox kinds (table identity_outbox, ADR-0018).
const (
	outboxAudit         = "audit"
	outboxRevokeSession = "revoke_session"
	outboxRevokeUser    = "revoke_user"
)

// Revocation reasons passed to GrantRevoker. They are the IF-8
// revocation_reason values, so WS3 can copy them into its access.revoke
// events unchanged.
const (
	revokeLogout            = "logout"
	revokeSessionTerminated = "session_terminated"
	revokeSessionExpired    = "session_expired"
	revokeUserChanged       = "user_changed"
)

type revokePayload struct {
	SessionID string `json:"session_id,omitempty"`
	UserID    string `json:"user_id,omitempty"`
	Reason    string `json:"reason"`
}

// txn is a database transaction that can queue outbox entries. They become
// visible to the dispatcher only when the transaction commits, together
// with the change that caused them.
type txn struct {
	pgx.Tx
	s      *Service
	queued bool
}

func (t *txn) enqueue(ctx context.Context, kind string, payload []byte) error {
	now := t.s.now()
	_, err := t.Exec(ctx,
		`INSERT INTO identity_outbox (id, kind, payload, created_at, next_at) VALUES ($1, $2, $3, $4, $4)`,
		newID(), kind, payload, now)
	if err != nil {
		return fmt.Errorf("identity: queue %s: %w", kind, err)
	}
	t.queued = true
	return nil
}

// event queues an audit event.
func (t *txn) event(ctx context.Context, ev *auditEvent) error {
	b, err := marshalEvent(ev)
	if err != nil {
		return err
	}
	return t.enqueue(ctx, outboxAudit, b)
}

// revokeSession queues the revocation of a session's grants.
func (t *txn) revokeSession(ctx context.Context, sessionID, reason string) error {
	b, _ := json.Marshal(revokePayload{SessionID: sessionID, Reason: reason})
	return t.enqueue(ctx, outboxRevokeSession, b)
}

// revokeUser queues the revocation of all grants of a user, for example
// after a change of group membership.
func (t *txn) revokeUser(ctx context.Context, userID, reason string) error {
	b, _ := json.Marshal(revokePayload{UserID: userID, Reason: reason})
	return t.enqueue(ctx, outboxRevokeUser, b)
}

// inTx runs fn in a transaction and wakes the dispatcher after a commit that
// queued outbox entries.
func (s *Service) inTx(ctx context.Context, fn func(*txn) error) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("identity: begin: %w", err)
	}
	t := &txn{Tx: tx, s: s}
	if err := fn(t); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("identity: commit: %w", err)
	}
	if t.queued {
		s.kick()
	}
	return nil
}

// kick wakes the dispatcher without blocking.
func (s *Service) kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// outboxBatch bounds one dispatcher round.
const outboxBatch = 200

// outboxLease is how long a claimed entry stays invisible to other
// dispatchers. A replica that dies while delivering leaves its entries to be
// retried after the lease.
const outboxLease = time.Minute

// deliveryTimeout bounds one call to AuditSink or GrantRevoker, so a hung
// consumer cannot stall delivery. A variable for tests.
var deliveryTimeout = 10 * time.Second

type outboxEntry struct {
	id       string
	kind     string
	payload  []byte
	attempts int
}

// dispatch delivers due outbox entries once and reports how many it
// delivered. Entries are claimed in a short transaction (SKIP LOCKED plus a
// lease), delivered outside any transaction, then deleted or rescheduled
// with backoff. Several replicas can run it concurrently.
func (s *Service) dispatch(ctx context.Context) (int, error) {
	entries, err := s.claimOutbox(ctx)
	if err != nil || len(entries) == 0 {
		return 0, err
	}
	var done []string
	failed := map[string]int{}
	// Revocations first: they stop access (NFR-SEC-03), so a slow audit
	// store must not delay them. After a timeout the remaining ones wait for
	// the next round instead of each waiting for its own timeout.
	revokerDown := false
	for _, e := range entries {
		if e.kind == outboxAudit {
			continue
		}
		if revokerDown {
			failed[e.id] = e.attempts
			continue
		}
		var p revokePayload
		if err := json.Unmarshal(e.payload, &p); err != nil {
			s.log.Error("identity: dropping malformed outbox revocation", slog.String("outbox_id", e.id))
			done = append(done, e.id)
			continue
		}
		if err := s.deliverRevocation(ctx, e.kind, p); err != nil {
			revokerDown = errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil
			s.log.Warn("identity: grant revocation failed; will retry", slog.Any("error", err),
				slog.String("session_id", p.SessionID), slog.String("user_id", p.UserID))
			failed[e.id] = e.attempts
			continue
		}
		done = append(done, e.id)
	}
	// Audit events in one batch: AuditSink.Append is idempotent per
	// event ID, so a retry after a partial failure is safe. When the batch
	// fails, the events are delivered one by one, so one rejected event does
	// not hold back the others.
	var records []*commonv1.AuditRecord
	var auditEntries []outboxEntry
	for _, e := range entries {
		if e.kind != outboxAudit {
			continue
		}
		var head struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(e.payload, &head); err != nil || head.ID == "" {
			s.log.Error("identity: dropping malformed outbox audit entry", slog.String("outbox_id", e.id))
			done = append(done, e.id)
			continue
		}
		records = append(records, &commonv1.AuditRecord{EventId: head.ID, EventJson: e.payload})
		auditEntries = append(auditEntries, e)
	}
	if len(records) > 0 {
		if err := s.appendAudit(ctx, records); err == nil {
			for _, e := range auditEntries {
				done = append(done, e.id)
			}
		} else if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			// The store is slow or unreachable, not rejecting an event:
			// retrying one by one would only multiply the wait.
			s.log.Warn("identity: audit delivery timed out; will retry", slog.Any("error", err), slog.Int("events", len(records)))
			for _, e := range auditEntries {
				failed[e.id] = e.attempts
			}
		} else {
			s.log.Warn("identity: audit batch delivery failed; delivering events one by one",
				slog.Any("error", err), slog.Int("events", len(records)))
			auditDown := false
			for i, e := range auditEntries {
				if auditDown {
					failed[e.id] = e.attempts
					continue
				}
				if err := s.appendAudit(ctx, records[i:i+1]); err != nil {
					auditDown = errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil
					s.log.Warn("identity: audit delivery failed; will retry", slog.Any("error", err),
						slog.String("event_id", records[i].EventId), slog.Int("attempts", e.attempts+1))
					failed[e.id] = e.attempts
					continue
				}
				done = append(done, e.id)
			}
		}
	}
	// Record the outcome even when ctx ended during delivery.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if len(done) > 0 {
		if _, err := s.db.Exec(wctx, `DELETE FROM identity_outbox WHERE id = ANY($1)`, done); err != nil {
			return 0, fmt.Errorf("identity: delete delivered outbox entries: %w", err)
		}
	}
	stopping := ctx.Err() != nil
	for id, attempts := range failed {
		next, inc := s.now().Add(outboxBackoff(attempts+1)), 1
		if stopping {
			// Delivery was cut short by shutdown, not refused: release the
			// lease so the final flush or another replica delivers it now.
			next, inc = s.now(), 0
		}
		if _, err := s.db.Exec(wctx, `UPDATE identity_outbox SET attempts = attempts + $3, next_at = $2 WHERE id = $1`, id, next, inc); err != nil {
			return len(done), fmt.Errorf("identity: reschedule outbox entry: %w", err)
		}
	}
	return len(done), nil
}

// claimOutbox locks due entries and moves them out of sight for the lease.
func (s *Service) claimOutbox(ctx context.Context) ([]outboxEntry, error) {
	var entries []outboxEntry
	err := s.inTx(ctx, func(tx *txn) error {
		now := s.now()
		rows, err := tx.Query(ctx, `
			SELECT id, kind, payload, attempts FROM identity_outbox
			WHERE next_at <= $1 ORDER BY created_at, id LIMIT $2
			FOR UPDATE SKIP LOCKED`, now, outboxBatch)
		if err != nil {
			return err
		}
		entries, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (outboxEntry, error) {
			var e outboxEntry
			return e, r.Scan(&e.id, &e.kind, &e.payload, &e.attempts)
		})
		if err != nil || len(entries) == 0 {
			return err
		}
		ids := make([]string, len(entries))
		for i, e := range entries {
			ids[i] = e.id
		}
		_, err = tx.Exec(ctx, `UPDATE identity_outbox SET next_at = $2 WHERE id = ANY($1)`, ids, now.Add(outboxLease))
		return err
	})
	return entries, err
}

func (s *Service) appendAudit(ctx context.Context, records []*commonv1.AuditRecord) error {
	cctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
	defer cancel()
	return asTimeout(cctx, s.audit.Append(cctx, records))
}

// asTimeout makes a failure after the call's deadline recognizable as a
// timeout, however the consumer reports it (a gRPC status, for example).
func asTimeout(cctx context.Context, err error) error {
	if err != nil && cctx.Err() != nil && !errors.Is(err, cctx.Err()) {
		return fmt.Errorf("%w: %w", cctx.Err(), err)
	}
	return err
}

func (s *Service) deliverRevocation(ctx context.Context, kind string, p revokePayload) error {
	cctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
	defer cancel()
	switch kind {
	case outboxRevokeSession:
		return asTimeout(cctx, s.revoker.RevokeSession(cctx, p.SessionID, p.Reason))
	case outboxRevokeUser:
		return asTimeout(cctx, s.revoker.RevokeUser(cctx, p.UserID, p.Reason))
	default:
		return errors.New("unknown outbox kind")
	}
}

// outboxBackoff grows from 1 second to at most 1 minute.
func outboxBackoff(attempt int) time.Duration {
	d := time.Second << min(attempt, 6)
	return min(d, time.Minute)
}

// Flush delivers every due outbox entry now. Tests and graceful shutdown use
// it; in normal operation Run delivers entries right after each commit.
func (s *Service) Flush(ctx context.Context) error {
	for {
		n, err := s.dispatch(ctx)
		if err != nil || n == 0 {
			return err
		}
	}
}
