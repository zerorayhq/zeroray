package recordings

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// KeyResealer re-seals a sealed value under a new master key with the same
// associated data; *envelope.Envelope implements it.
type KeyResealer interface {
	Reseal(ctx context.Context, sealed, associatedData []byte, target string) (out []byte, changed bool, err error)
}

// RewrapperName identifies the recording key rewrapper in logs and audit
// events.
const RewrapperName = "ws9/recordings"

// Rewrapper re-wraps the stored recording keys (recordings.wrapped_key)
// under a new master key during master key rotation (FR-CRT-04, #131,
// ADR-0046). It follows the contracts.SealedRewrapper rules.
type Rewrapper struct {
	s      *Service
	reseal KeyResealer
}

var _ contracts.SealedRewrapper = (*Rewrapper)(nil)

// Rewrapper returns the master key rotation hook for the recording keys.
// Deps.Keys must be an envelope that can re-seal (KeyResealer).
func (s *Service) Rewrapper() (*Rewrapper, error) {
	rs, ok := s.d.Keys.(KeyResealer)
	if !ok {
		return nil, errors.New("recordings: Deps.Keys cannot re-seal values (want *envelope.Envelope)")
	}
	return &Rewrapper{s: s, reseal: rs}, nil
}

// Name implements contracts.SealedRewrapper.
func (w *Rewrapper) Name() string { return RewrapperName }

// rewrapRowKey is the contracts.RewrapResult RowKey of a recording, also
// used as the pass cursor.
func rewrapRowKey(id string) string { return "recordings/" + id + "/wrapped_key" }

func parseRewrapRowKey(k string) (uuid.UUID, error) {
	id, ok := strings.CutPrefix(k, "recordings/")
	if ok {
		id, ok = strings.CutSuffix(id, "/wrapped_key")
	}
	u, err := uuid.Parse(id)
	if !ok || err != nil || u.String() != id {
		return uuid.UUID{}, fmt.Errorf("recordings: rewrap cursor %q is not a recordings row key", k)
	}
	return u, nil
}

// RewrapSealed implements contracts.SealedRewrapper. Rows are walked by
// recording ID; each update is its own statement and only replaces the
// value that was read, so chunk writes, replays and deletions continue
// during a pass.
func (w *Rewrapper) RewrapSealed(ctx context.Context, req contracts.RewrapRequest) (contracts.RewrapResult, error) {
	var res contracts.RewrapResult
	if req.Batch <= 0 || req.Target == "" {
		return res, errors.New("recordings: rewrap needs a target and a positive batch")
	}
	var after *uuid.UUID
	if req.After != "" {
		u, err := parseRewrapRowKey(req.After)
		if err != nil {
			return res, err
		}
		after = &u
	}
	type row struct {
		id  string
		key []byte
	}
	rows, err := w.s.d.Pool.Query(ctx, `SELECT id::text, wrapped_key FROM recordings
		WHERE $1::uuid IS NULL OR id > $1::uuid ORDER BY id LIMIT $2`, after, req.Batch)
	if err != nil {
		return res, fmt.Errorf("recordings: rewrap: %w", err)
	}
	var batch []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.key); err != nil {
			rows.Close()
			return res, fmt.Errorf("recordings: rewrap: %w", err)
		}
		batch = append(batch, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, fmt.Errorf("recordings: rewrap: %w", err)
	}
	for _, r := range batch {
		if k, err := envelope.KeyIDOf(r.key); err == nil && k == req.Target {
			continue
		}
		out, changed, err := w.reseal.Reseal(ctx, r.key, wrapAD(uuid.MustParse(r.id)), req.Target)
		switch {
		case errors.Is(err, envelope.ErrDecrypt) || errors.Is(err, envelope.ErrUnknownKey):
			// Malformed, tampered, bound to another row or under a master
			// key the provider does not have: left as it is.
			res.Failed = append(res.Failed, rewrapRowKey(r.id))
			continue
		case err != nil:
			// ErrNotTargetKey, the context, or the key provider (for example
			// an unreachable token) affect the whole call.
			return contracts.RewrapResult{}, fmt.Errorf("recordings: rewrap: %w", errors.Join(err, ctx.Err()))
		case !changed:
			continue
		}
		tag, err := w.s.d.Pool.Exec(ctx, `UPDATE recordings SET wrapped_key = $3 WHERE id = $1 AND wrapped_key = $2`,
			r.id, r.key, out)
		if err != nil {
			return contracts.RewrapResult{}, fmt.Errorf("recordings: rewrap: %w", err)
		}
		if tag.RowsAffected() == 1 {
			res.Rewrapped++
		}
	}
	if len(batch) == req.Batch {
		res.Next = rewrapRowKey(batch[len(batch)-1].id)
	}
	// Remaining counts every value that envelope.KeyIDOf would not report
	// as under Target, malformed and truncated values included, so it always
	// covers the rows reported in Failed. The CASE mirrors the parser of
	// envelope format version 1 (0x01 | key ID length | key ID | wrapped
	// length uint16 | wrapped | nonce 12 | ciphertext and tag 16 or more)
	// and guards every get_byte by the length checks before it.
	if err := w.s.d.Pool.QueryRow(ctx, `SELECT count(*) FROM recordings WHERE NOT (CASE
		WHEN octet_length(wrapped_key) < 4 THEN false
		WHEN get_byte(wrapped_key, 0) <> 1 THEN false
		WHEN octet_length(wrapped_key) < 4 + get_byte(wrapped_key, 1) THEN false
		WHEN octet_length(wrapped_key) < 4 + get_byte(wrapped_key, 1) + 28
			+ get_byte(wrapped_key, 2 + get_byte(wrapped_key, 1)) * 256
			+ get_byte(wrapped_key, 3 + get_byte(wrapped_key, 1)) THEN false
		ELSE substring(wrapped_key FROM 3 FOR get_byte(wrapped_key, 1)) = convert_to($1, 'UTF8')
		END)`, req.Target).Scan(&res.Remaining); err != nil {
		return contracts.RewrapResult{}, fmt.Errorf("recordings: rewrap: %w", err)
	}
	return res, nil
}
