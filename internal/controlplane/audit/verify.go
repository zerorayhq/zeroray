package audit

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// chainState is a verified chain position: the last verified event and the
// number of chain events up to and including it, pruned events included.
// The zero position before the first event has hash ZeroHash and count 0.
type chainState struct {
	seq   int64
	id    string
	hash  string
	count int64
}

type brokenAt = struct {
	EventId adminapi.ResourceId                      `json:"event_id"`
	Reason  adminapi.ChainVerificationBrokenAtReason `json:"reason"`
}

type checkpointRef = struct {
	Id             adminapi.ResourceId `json:"id"`
	SignatureValid bool                `json:"signature_valid"`
	Time           time.Time           `json:"time"`
}

func setBroken(res *adminapi.ChainVerification, id string, reason adminapi.ChainVerificationBrokenAtReason) {
	res.Valid = false
	var rid adminapi.ResourceId
	_ = rid.UnmarshalText([]byte(id))
	res.BrokenAt = &brokenAt{EventId: rid, Reason: reason}
}

// Verify checks the chain over the events whose time is in [from, to)
// (either bound may be nil; ADR-0033). The checked range is contiguous in
// chain order: from the first event at or after from to the last event
// before to, including events in between whose emitter time lies outside
// the bounds. Without a lower bound it starts at the first stored event:
// when older events were pruned, the first event must follow a signed
// checkpoint whose through_hash is its prev_hash, and that checkpoint is
// reported in checkpoint. Every checkpoint passed on the way must directly
// follow the event it covers, carry the right event count and a valid
// signature. Without an upper bound, the newest checkpoint in the index
// must also still be in the chain unchanged.
func (s *Store) Verify(ctx context.Context, from, to *time.Time) (adminapi.ChainVerification, error) {
	res, _, err := s.verify(ctx, from, to)
	return res, err
}

// verify is Verify that also returns the last verified position.
func (s *Store) verify(ctx context.Context, from, to *time.Time) (adminapi.ChainVerification, chainState, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return adminapi.ChainVerification{Valid: true}, chainState{hash: ZeroHash}, fmt.Errorf("audit: verify: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	return s.verifyTx(ctx, tx, from, to)
}

// verifyTx is verify inside a read-only REPEATABLE READ transaction that
// the caller owns, so other checks can share its snapshot.
func (s *Store) verifyTx(ctx context.Context, tx pgx.Tx, from, to *time.Time) (adminapi.ChainVerification, chainState, error) {
	res := adminapi.ChainVerification{Valid: true}
	end := chainState{hash: ZeroHash}
	roots, err := s.anchors(ctx)
	if err != nil {
		return res, end, fmt.Errorf("audit: verify: trust anchors: %w", err)
	}

	var lo, hi *int64
	err = tx.QueryRow(ctx, `SELECT min(seq), max(seq) FROM audit_events
		WHERE ($1::timestamptz IS NULL OR time >= $1) AND ($2::timestamptz IS NULL OR time < $2)`, from, to).Scan(&lo, &hi)
	if err != nil {
		return res, end, fmt.Errorf("audit: verify: %w", err)
	}
	if lo != nil {
		start, ok, err := s.startState(ctx, tx, *lo, roots, &res)
		if err != nil {
			return res, end, err
		}
		if ok {
			if end, err = s.walk(ctx, tx, start, *lo, *hi, roots, &res); err != nil {
				return res, end, err
			}
		}
	}
	if res.Valid && to == nil {
		if err := checkNewestCheckpoint(ctx, tx, &res); err != nil {
			return res, end, err
		}
	}
	res.VerifiedAt = s.now().UTC()
	return res, end, nil
}

// startState returns the verified position just before seq lo. For the
// first stored event that is the chain start or the pruning checkpoint;
// otherwise it is the stored predecessor, counted from the chain start. ok
// is false when verification already failed.
func (s *Store) startState(ctx context.Context, tx pgx.Tx, lo int64, roots *x509.CertPool, res *adminapi.ChainVerification) (chainState, bool, error) {
	var firstSeq int64
	var firstID, firstPrev string
	if err := tx.QueryRow(ctx, `SELECT seq, id::text, prev_hash FROM audit_events ORDER BY seq LIMIT 1`).
		Scan(&firstSeq, &firstID, &firstPrev); err != nil {
		return chainState{}, false, fmt.Errorf("audit: verify: first event: %w", err)
	}
	base := chainState{hash: ZeroHash}
	if firstPrev != ZeroHash {
		// Older events were pruned: a signed checkpoint must cover them.
		var cpID, throughID, event string
		var count int64
		err := tx.QueryRow(ctx, `SELECT c.event_id::text, c.through_event_id::text, c.event_count, e.event
			FROM audit_checkpoints c JOIN audit_events e ON e.id = c.event_id
			WHERE c.through_hash = $1 ORDER BY c.event_seq LIMIT 1`, firstPrev).Scan(&cpID, &throughID, &count, &event)
		if errors.Is(err, pgx.ErrNoRows) {
			setBroken(res, firstID, adminapi.MissingEvent)
			return chainState{}, false, nil
		}
		if err != nil {
			return chainState{}, false, fmt.Errorf("audit: verify: pruning checkpoint: %w", err)
		}
		ev, err := decodeObject([]byte(event))
		if err != nil {
			setBroken(res, cpID, adminapi.HashMismatch)
			return chainState{}, false, nil
		}
		f, _ := parseCheckpoint(ev)
		sigOK := VerifyCheckpointSignature(ev, roots) == nil
		ref := checkpointRef{SignatureValid: sigOK}
		_ = ref.Id.UnmarshalText([]byte(cpID))
		ref.Time, _ = time.Parse(time.RFC3339Nano, f.time)
		res.Checkpoint = &ref
		if !sigOK {
			setBroken(res, cpID, adminapi.CheckpointSignature)
			return chainState{}, false, nil
		}
		if f.throughHash != firstPrev || f.throughID != throughID || f.count != count {
			setBroken(res, cpID, adminapi.HashMismatch)
			return chainState{}, false, nil
		}
		base = chainState{id: f.throughID, hash: f.throughHash, count: f.count}
	}
	if lo == firstSeq {
		return base, true, nil
	}
	var st chainState
	if err := tx.QueryRow(ctx, `SELECT seq, id::text, hash FROM audit_events WHERE seq < $1 ORDER BY seq DESC LIMIT 1`, lo).
		Scan(&st.seq, &st.id, &st.hash); err != nil {
		return chainState{}, false, fmt.Errorf("audit: verify: predecessor: %w", err)
	}
	var n int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE seq <= $1`, st.seq).Scan(&n); err != nil {
		return chainState{}, false, fmt.Errorf("audit: verify: count: %w", err)
	}
	st.count = base.count + n
	return st, true, nil
}

// walk verifies the events with seq in [lo, hi] in chain order, starting
// from the verified position st, and returns the last verified position.
func (s *Store) walk(ctx context.Context, tx pgx.Tx, st chainState, lo, hi int64, roots *x509.CertPool, res *adminapi.ChainVerification) (chainState, error) {
	rows, err := tx.Query(ctx, `SELECT seq, id::text, prev_hash, hash, event FROM audit_events
		WHERE seq BETWEEN $1 AND $2 ORDER BY seq`, lo, hi)
	if err != nil {
		return st, fmt.Errorf("audit: verify: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var seq int64
		var id, colPrev, colHash, event string
		if err := rows.Scan(&seq, &id, &colPrev, &colHash, &event); err != nil {
			return st, fmt.Errorf("audit: verify: %w", err)
		}
		var rid adminapi.ResourceId
		_ = rid.UnmarshalText([]byte(id))
		if res.FirstEventId == nil {
			res.FirstEventId = &rid
		}
		last := rid
		res.LastEventId = &last
		res.CheckedEvents++
		ev, reason, ok := checkLink(event, colPrev, colHash, st.hash)
		if !ok {
			setBroken(res, id, reason)
			return st, nil
		}
		if isCheckpoint(ev) {
			f, ok := parseCheckpoint(ev)
			// A checkpoint covers the whole chain before it (ADR-0033).
			if !ok || f.throughID != st.id || f.throughHash != st.hash || f.count != st.count {
				setBroken(res, id, adminapi.MissingEvent)
				return st, nil
			}
			if VerifyCheckpointSignature(ev, roots) != nil {
				setBroken(res, id, adminapi.CheckpointSignature)
				return st, nil
			}
		}
		st = chainState{seq: seq, id: id, hash: colHash, count: st.count + 1}
	}
	if err := rows.Err(); err != nil {
		return st, fmt.Errorf("audit: verify: %w", err)
	}
	return st, nil
}

// checkNewestCheckpoint fails verification when the newest indexed
// checkpoint is no longer in the chain with the hash it was written with,
// which reveals removing the newest events together with their checkpoint.
func checkNewestCheckpoint(ctx context.Context, tx pgx.Tx, res *adminapi.ChainVerification) error {
	var cpID, cpHash string
	err := tx.QueryRow(ctx, `SELECT event_id::text, hash FROM audit_checkpoints ORDER BY event_seq DESC LIMIT 1`).Scan(&cpID, &cpHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("audit: verify: newest checkpoint: %w", err)
	}
	var h string
	err = tx.QueryRow(ctx, `SELECT hash FROM audit_events WHERE id = $1`, cpID).Scan(&h)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && h != cpHash) {
		setBroken(res, cpID, adminapi.MissingEvent)
		return nil
	}
	if err != nil {
		return fmt.Errorf("audit: verify: newest checkpoint: %w", err)
	}
	return nil
}

// checkLink verifies one stored event against the hash of its predecessor
// and returns the decoded event.
func checkLink(event, colPrev, colHash, prev string) (map[string]any, adminapi.ChainVerificationBrokenAtReason, bool) {
	ev, err := decodeObject([]byte(event))
	if err != nil {
		return nil, adminapi.HashMismatch, false
	}
	if ev["prev_hash"] != prev || colPrev != prev {
		return nil, adminapi.PrevHashMismatch, false
	}
	stored, _ := ev["hash"].(string)
	got, err := chainHash(ev)
	if err != nil || got != stored || colHash != stored {
		return nil, adminapi.HashMismatch, false
	}
	// The stored text must be exactly the canonical form that was hashed.
	if canon, err := canonicalJSON(ev); err != nil || string(canon) != event {
		return nil, adminapi.HashMismatch, false
	}
	return ev, "", true
}
