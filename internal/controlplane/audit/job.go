package audit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// Default intervals of the background jobs (ADR-0033).
const (
	DefaultCheckpointInterval = time.Hour
	DefaultVerifyInterval     = 15 * time.Minute
)

// Run runs the background jobs of the audit store until ctx ends: it
// writes a signed checkpoint every CheckpointInterval when a Signer is
// configured, and verifies the events appended since its previous run
// every VerifyInterval, and prunes events older than the retention period
// every PruneInterval (section 5.10, FR-AUD-03). The first verification
// after start checks the whole chain. A broken chain is logged at error
// level with the first broken event; verification then starts over from
// the beginning on the next run. Every replica may run the jobs: a second
// checkpoint right after another one is skipped.
func (s *Store) Run(ctx context.Context) error {
	verify := time.NewTicker(s.verifyInterval)
	defer verify.Stop()
	var cpC <-chan time.Time
	if s.signer != nil {
		cp := time.NewTicker(s.checkpointInterval)
		defer cp.Stop()
		cpC = cp.C
	}
	prune := time.NewTicker(s.pruneInterval)
	defer prune.Stop()
	s.runVerify(ctx)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-cpC:
			if id, ok, err := s.WriteCheckpoint(ctx); err != nil {
				s.log.ErrorContext(ctx, "audit checkpoint failed", "error", err)
			} else if ok {
				s.log.InfoContext(ctx, "audit checkpoint written", "event_id", id)
			}
		case <-verify.C:
			s.runVerify(ctx)
		case <-prune.C:
			s.runPrune(ctx)
		}
	}
}

func (s *Store) runPrune(ctx context.Context) {
	res, err := s.Prune(ctx)
	switch {
	case err != nil:
		if ctx.Err() == nil {
			s.log.ErrorContext(ctx, "audit retention pruning failed", "error", err)
		}
	case res.Deleted > 0:
		s.log.InfoContext(ctx, "audit events pruned", "deleted", res.Deleted,
			"retention_days", res.RetentionDays, "checkpoint", res.Checkpoint)
	}
}

func (s *Store) runVerify(ctx context.Context) {
	res, err := s.VerifyIncremental(ctx)
	switch {
	case err != nil:
		if ctx.Err() == nil {
			s.log.ErrorContext(ctx, "audit chain verification failed to run", "error", err)
		}
	case !res.Valid && res.BrokenAt != nil:
		s.log.ErrorContext(ctx, "audit chain broken",
			"event_id", res.BrokenAt.EventId.String(), "reason", string(res.BrokenAt.Reason))
	}
}

// VerifyIncremental verifies the events appended since its previous
// successful call, starting from the position that call reached; the first
// call verifies the whole chain with Verify. It also fails when the event
// at that position has disappeared or changed, which reveals removing the
// newest events. After a failure the next call starts from the beginning.
func (s *Store) VerifyIncremental(ctx context.Context) (adminapi.ChainVerification, error) {
	s.verifiedMu.Lock()
	defer s.verifiedMu.Unlock()
	if s.verified == nil {
		res, end, err := s.verify(ctx, nil, nil)
		if err != nil || !res.Valid {
			return res, err
		}
		s.verified = &end
		return res, nil
	}
	res := adminapi.ChainVerification{Valid: true}
	roots, err := s.anchors(ctx)
	if err != nil {
		return res, fmt.Errorf("audit: verify: trust anchors: %w", err)
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return res, fmt.Errorf("audit: verify: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	st := *s.verified
	var h string
	if st.seq > 0 {
		err = tx.QueryRow(ctx, `SELECT hash FROM audit_events WHERE seq = $1`, st.seq).Scan(&h)
	}
	if st.seq > 0 && errors.Is(err, pgx.ErrNoRows) {
		// Retention may have pruned the position: then a checkpoint covers
		// it and verification starts over from the pruned chain's base.
		var pruned bool
		if qerr := tx.QueryRow(ctx, `SELECT $1 < (SELECT min(seq) FROM audit_events)
			AND EXISTS (SELECT 1 FROM audit_checkpoints WHERE through_seq >= $1)`, st.seq).Scan(&pruned); qerr != nil {
			return res, fmt.Errorf("audit: verify: %w", qerr)
		}
		if pruned {
			_ = tx.Rollback(ctx)
			res, end, err := s.verify(ctx, nil, nil)
			s.verified = nil
			if err == nil && res.Valid {
				s.verified = &end
			}
			return res, err
		}
	}
	if st.seq > 0 && (errors.Is(err, pgx.ErrNoRows) || (err == nil && h != st.hash)) {
		s.verified = nil
		setBroken(&res, st.id, adminapi.MissingEvent)
		res.VerifiedAt = s.now().UTC()
		return res, nil
	}
	if err != nil {
		return res, fmt.Errorf("audit: verify: %w", err)
	}
	var hi *int64
	if err := tx.QueryRow(ctx, `SELECT max(seq) FROM audit_events`).Scan(&hi); err != nil {
		return res, fmt.Errorf("audit: verify: %w", err)
	}
	if hi != nil && *hi > st.seq {
		next, err := s.walk(ctx, tx, st, st.seq+1, *hi, roots, &res)
		if err != nil {
			return res, err
		}
		if res.Valid {
			s.verified = &next
		} else {
			s.verified = nil
		}
	}
	if res.Valid {
		if err := checkNewestCheckpoint(ctx, tx, &res); err != nil {
			return res, err
		}
		if !res.Valid {
			s.verified = nil
		}
	}
	res.VerifiedAt = s.now().UTC()
	return res, nil
}
