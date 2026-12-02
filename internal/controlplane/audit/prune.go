package audit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
)

// Retention bounds in days (Admin API settings audit.retention_days,
// section 5.10). The minimum is also enforced by audit_prune() in the
// database (migration 0018).
const (
	DefaultRetentionDays = 400
	MinRetentionDays     = 30
	DefaultPruneInterval = 6 * time.Hour
)

// PruneActorID is the actor of system.prune events.
const PruneActorID = "audit-retention"

// ErrChainBroken is returned by Prune when the chain does not verify:
// pruning would destroy the evidence.
var ErrChainBroken = errors.New("audit: prune: the chain does not verify; nothing pruned")

// PruneResult reports one Prune run.
type PruneResult struct {
	RetentionDays int
	Deleted       int64
	// Checkpoint is the signed checkpoint the remaining chain now starts
	// from; empty when nothing was pruned.
	Checkpoint     string
	ThroughEventID string
}

// retentionDays reads the configured retention, falling back to the
// default, and clamps it to the allowed range.
func (s *Store) retentionDays(ctx context.Context) int {
	days := s.retention
	if s.settings != nil {
		if st, err := s.settings.GetSettings(ctx); err != nil {
			s.log.WarnContext(ctx, "audit retention: reading settings failed, using the default", "error", err)
		} else if st.Audit.RetentionDays != nil {
			days = *st.Audit.RetentionDays
		}
	}
	if days <= 0 {
		days = DefaultRetentionDays
	}
	return min(max(days, MinRetentionDays), 3650)
}

// Prune deletes the audit events stored longer ago than the retention
// period, checkpoint by checkpoint from the oldest, so that after every
// step the remaining chain starts at a signed checkpoint that proves the
// hash of the last deleted event (section 5.10,
// api/spec/audit-cef-mapping.md section 2, ADR-0040). Only checkpoints
// whose signature verifies are used, and nothing is pruned while the chain
// does not verify. A run that deleted events appends system.prune and a
// new checkpoint that covers it. The cutoff uses the database clock, the
// same clock that stamps stored_at.
func (s *Store) Prune(ctx context.Context) (PruneResult, error) {
	res := PruneResult{RetentionDays: s.retentionDays(ctx)}
	if s.trustAnchors == nil || s.signer == nil {
		// Without trust anchors no checkpoint can be proven, and without a
		// signer pruning could not write the signed checkpoint section
		// 5.10 requires after it (ADR-0040 item 4).
		return res, nil
	}
	ver, err := s.VerifyIncremental(ctx)
	if err != nil {
		return res, err
	}
	if !ver.Valid {
		return res, ErrChainBroken
	}
	roots, err := s.anchors(ctx)
	if err != nil {
		return res, fmt.Errorf("audit: prune: trust anchors: %w", err)
	}
	rows, err := s.pool.Query(ctx, `SELECT c.event_id::text, c.through_event_id::text, e.event
		FROM audit_checkpoints c JOIN audit_events e ON e.seq = c.event_seq
		WHERE e.stored_at < now() - make_interval(days => $1)
		  AND c.through_seq >= (SELECT min(seq) FROM audit_events)
		ORDER BY c.event_seq`, res.RetentionDays)
	if err != nil {
		return res, fmt.Errorf("audit: prune: %w", err)
	}
	type candidate struct{ id, through string }
	var cands []candidate
	for rows.Next() {
		var id, through, event string
		if err := rows.Scan(&id, &through, &event); err != nil {
			rows.Close()
			return res, fmt.Errorf("audit: prune: %w", err)
		}
		ev, err := decodeObject([]byte(event))
		if err == nil {
			err = VerifyCheckpointSignature(ev, roots)
		}
		if err != nil {
			// Stop at the first checkpoint that cannot be proven; the
			// verification job reports it.
			s.log.ErrorContext(ctx, "audit retention: checkpoint does not verify, pruning stops before it",
				"event_id", id, "error", err)
			break
		}
		cands = append(cands, candidate{id, through})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, fmt.Errorf("audit: prune: %w", err)
	}
	for _, c := range cands {
		if s.pruneStep != nil {
			s.pruneStep(ctx, c.id)
		}
		var n int64
		err := s.pool.QueryRow(ctx, `SELECT audit_prune($1)`, c.id).Scan(&n)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "P0002" {
			// Another replica pruned this checkpoint first.
			continue
		}
		if err != nil {
			if res.Deleted > 0 {
				break // keep what was pruned and report it
			}
			return res, fmt.Errorf("audit: prune: checkpoint %s: %w", c.id, err)
		}
		res.Deleted += n
		res.Checkpoint, res.ThroughEventID = c.id, c.through
	}
	if res.Deleted == 0 {
		return res, nil
	}
	ev := Event{
		ID: NewEventID(), Time: s.now(), Class: ClassSystem, Action: "prune", Outcome: OutcomeSuccess,
		Actor:     Actor{Type: "system", ID: PruneActorID},
		Component: ComponentControlPlane,
		Details: map[string]any{
			"checkpoint_id":    res.Checkpoint,
			"through_event_id": res.ThroughEventID,
			"deleted_events":   res.Deleted,
			"retention_days":   res.RetentionDays,
		},
	}
	rec, err := ev.Record()
	if err == nil {
		err = s.Append(ctx, []*commonv1.AuditRecord{rec})
	}
	if err != nil {
		return res, fmt.Errorf("audit: prune: system.prune event: %w", err)
	}
	if _, _, err := s.WriteCheckpoint(ctx); err != nil {
		return res, fmt.Errorf("audit: prune: checkpoint after pruning: %w", err)
	}
	return res, nil
}
