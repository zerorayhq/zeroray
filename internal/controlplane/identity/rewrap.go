package identity

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// SealedRewrapper returns WS2's re-wrapper for master key rotation
// (FR-CRT-04, #131, ADR-0046): identity provider client secrets, refresh
// tokens of active sessions and PKCE verifiers of pending logins.
func (s *Service) SealedRewrapper() contracts.SealedRewrapper { return &rewrapper{s: s} }

type rewrapper struct{ s *Service }

var _ contracts.SealedRewrapper = (*rewrapper)(nil)

func (r *rewrapper) Name() string { return "ws2/identity" }

// rewrapValue is one sealed column value of a row.
type rewrapValue struct {
	column string
	sealed []byte
}

// rewrapRow is one row with sealed values.
type rewrapRow struct {
	key    string // RowKey suffix after "<table>/", in the table's sort order
	pk     any
	values []rewrapValue
}

// rewrapTable describes one table with sealed columns. Tables are walked in
// the lexical order of their names, so RowKeys ("<table>/<key>") sort the
// same way as the walk.
type rewrapTable struct {
	name    string
	pkCol   string
	columns []string
	// load returns up to limit rows with a sealed value whose key sorts
	// after after ("" for the start), in key order.
	load func(ctx context.Context, after string, limit int) ([]rewrapRow, error)
	// aad is the associated data a column value of the row was sealed with.
	aad func(row rewrapRow, column string) []byte
	// hexKey marks tables keyed by a SHA-256 shown as 64 hex digits; the
	// others are keyed by a UUID.
	hexKey bool
}

// validKey checks a cursor key before it reaches SQL.
func (t rewrapTable) validKey(k string) bool {
	if t.hexKey {
		b, err := hex.DecodeString(k)
		return err == nil && len(b) == 32 && k == hex.EncodeToString(b)
	}
	u, err := uuid.Parse(k)
	return err == nil && u.String() == k
}

func (r *rewrapper) tables() []rewrapTable {
	s := r.s
	return []rewrapTable{
		{
			name: "identity_providers", pkCol: "id",
			columns: []string{"client_secret_sealed", "admin_client_secret_sealed"},
			load: func(ctx context.Context, after string, limit int) ([]rewrapRow, error) {
				lower := "00000000-0000-0000-0000-000000000000"
				if after != "" {
					lower = after
				}
				rows, err := s.db.Query(ctx, `SELECT id::text, client_secret_sealed, admin_client_secret_sealed
					FROM identity_providers WHERE id > $1::uuid OR ($2 AND id = $1::uuid) ORDER BY id LIMIT $3`,
					lower, after == "", limit)
				if err != nil {
					return nil, err
				}
				defer rows.Close()
				var out []rewrapRow
				for rows.Next() {
					var id string
					var cs, acs []byte
					if err := rows.Scan(&id, &cs, &acs); err != nil {
						return nil, err
					}
					row := rewrapRow{key: id, pk: id, values: []rewrapValue{{"client_secret_sealed", cs}}}
					if acs != nil {
						row.values = append(row.values, rewrapValue{"admin_client_secret_sealed", acs})
					}
					out = append(out, row)
				}
				return out, rows.Err()
			},
			aad: func(row rewrapRow, column string) []byte {
				return secretAAD("identity_providers", row.pk.(string), strings.TrimSuffix(column, "_sealed"))
			},
		},
		{
			name: "login_transactions", pkCol: "state_sha256", hexKey: true,
			columns: []string{"code_verifier_sealed"},
			load: func(ctx context.Context, after string, limit int) ([]rewrapRow, error) {
				lower, err := hex.DecodeString(after) // validated by validKey
				if err != nil {
					return nil, errBadCursor
				}
				rows, err := s.db.Query(ctx, `SELECT state_sha256, code_verifier_sealed FROM login_transactions
					WHERE state_sha256 > $1 ORDER BY state_sha256 LIMIT $2`, lower, limit)
				if err != nil {
					return nil, err
				}
				defer rows.Close()
				var out []rewrapRow
				for rows.Next() {
					var st, v []byte
					if err := rows.Scan(&st, &v); err != nil {
						return nil, err
					}
					out = append(out, rewrapRow{key: hex.EncodeToString(st), pk: st, values: []rewrapValue{{"code_verifier_sealed", v}}})
				}
				return out, rows.Err()
			},
			aad: func(row rewrapRow, _ string) []byte { return loginAAD(row.pk.([]byte)) },
		},
		{
			name: "sessions", pkCol: "id",
			columns: []string{"refresh_token_sealed"},
			load: func(ctx context.Context, after string, limit int) ([]rewrapRow, error) {
				lower := "00000000-0000-0000-0000-000000000000"
				if after != "" {
					lower = after
				}
				rows, err := s.db.Query(ctx, `SELECT id::text, refresh_token_sealed FROM sessions
					WHERE refresh_token_sealed IS NOT NULL AND (id > $1::uuid OR ($2 AND id = $1::uuid))
					ORDER BY id LIMIT $3`, lower, after == "", limit)
				if err != nil {
					return nil, err
				}
				defer rows.Close()
				var out []rewrapRow
				for rows.Next() {
					var id string
					var v []byte
					if err := rows.Scan(&id, &v); err != nil {
						return nil, err
					}
					out = append(out, rewrapRow{key: id, pk: id, values: []rewrapValue{{"refresh_token_sealed", v}}})
				}
				return out, rows.Err()
			},
			aad: func(row rewrapRow, column string) []byte {
				return secretAAD("sessions", row.pk.(string), strings.TrimSuffix(column, "_sealed"))
			},
		},
	}
}

// errBadCursor rejects a cursor this re-wrapper did not return.
var errBadCursor = errors.New("identity: invalid re-wrap cursor")

// RewrapSealed implements contracts.SealedRewrapper.
func (r *rewrapper) RewrapSealed(ctx context.Context, req contracts.RewrapRequest) (contracts.RewrapResult, error) {
	var res contracts.RewrapResult
	if req.Batch <= 0 || req.Target == "" {
		return res, errors.New("identity: re-wrap needs a target and a positive batch")
	}
	tables := r.tables()
	start, after := 0, ""
	if req.After != "" {
		name, key, ok := strings.Cut(req.After, "/")
		start = -1
		for i, t := range tables {
			if t.name == name {
				start = i
			}
		}
		if !ok || start < 0 || !tables[start].validKey(key) {
			return res, errBadCursor
		}
		after = key
	}
	examined := 0
	for i := start; i < len(tables); i++ {
		t := tables[i]
		limit := req.Batch - examined
		if limit == 0 {
			break
		}
		lower := ""
		if i == start {
			lower = after
		}
		rows, err := t.load(ctx, lower, limit)
		if err != nil {
			return contracts.RewrapResult{}, err
		}
		for _, row := range rows {
			for _, v := range row.values {
				done, valueFailed, err := r.rewrapOne(ctx, t, row, v, req.Target)
				switch {
				case err != nil:
					// ErrNotTargetKey, provider or database outages and the
					// end of ctx fail the whole call; the job retries it.
					return contracts.RewrapResult{}, err
				case valueFailed:
					// Only the RowKey: never the value or the cause's text.
					res.Failed = append(res.Failed, t.name+"/"+row.key+"/"+strings.TrimSuffix(v.column, "_sealed"))
				case done:
					res.Rewrapped++
				}
			}
			res.Next = t.name + "/" + row.key
		}
		examined += len(rows)
		if len(rows) == limit {
			// The batch is full; the walk continues after Next.
			break
		}
		if i == len(tables)-1 {
			res.Next = ""
		}
	}
	if examined < req.Batch {
		res.Next = ""
	}
	n, err := r.remaining(ctx, req.Target)
	if err != nil {
		return contracts.RewrapResult{}, err
	}
	res.Remaining = n
	return res, nil
}

// rewrapOne moves one value to target and reports whether it wrote a new
// value. valueFailed means the value itself cannot be opened (ErrDecrypt,
// a malformed envelope, a master key the provider does not have); it is
// left as it is. Any other error concerns the whole call. A lost race
// (the row changed since it was read) is neither: the next pass checks the
// new value.
func (r *rewrapper) rewrapOne(ctx context.Context, t rewrapTable, row rewrapRow, v rewrapValue, target string) (done, valueFailed bool, err error) {
	out, changed, err := r.s.env.Reseal(ctx, v.sealed, t.aad(row, v.column), target)
	if err != nil {
		if ctx.Err() == nil && valueError(err) {
			return false, true, nil
		}
		return false, false, err
	}
	if !changed {
		return false, false, nil
	}
	// Optimistic: only if the row still holds the value read. Table and
	// column names are constants of tables().
	tag, err := r.s.db.Exec(ctx, `UPDATE `+t.name+` SET `+v.column+` = $1 WHERE `+t.pkCol+` = $2 AND `+v.column+` = $3`,
		out, row.pk, v.sealed)
	if err != nil {
		return false, false, fmt.Errorf("identity: store re-wrapped value: %w", err)
	}
	return tag.RowsAffected() == 1, false, nil
}

// valueError reports whether a Reseal error belongs to the value (#131
// note 2160): it cannot be opened (envelope.ErrDecrypt, which also covers a
// malformed envelope) or names a master key the provider does not have
// (envelope.ErrUnknownKey).
func valueError(err error) bool {
	if errors.Is(err, envelope.ErrNotTargetKey) {
		return false
	}
	return errors.Is(err, envelope.ErrDecrypt) || errors.Is(err, envelope.ErrUnknownKey)
}

// remaining counts sealed values that are not verifiably under target over
// all WS2 rows, including malformed or short values (they are in Failed).
// The envelope format is: version byte 0x01, key ID length kl, key ID,
// wrapped key length (2 bytes), wrapped key, 12-byte nonce, ciphertext with
// a 16-byte tag. Every byte access is guarded by the CASE order.
func (r *rewrapper) remaining(ctx context.Context, target string) (int, error) {
	notTarget := func(c string) string {
		return `(` + c + ` IS NOT NULL AND CASE
			WHEN octet_length(` + c + `) < 2 THEN true
			WHEN get_byte(` + c + `, 0) <> 1 THEN true
			WHEN octet_length(` + c + `) < 4 + get_byte(` + c + `, 1) THEN true
			WHEN octet_length(` + c + `) < 4 + get_byte(` + c + `, 1) + get_byte(` + c + `, 2 + get_byte(` + c + `, 1)) * 256
				+ get_byte(` + c + `, 3 + get_byte(` + c + `, 1)) + 28 THEN true
			ELSE substring(` + c + ` from 3 for get_byte(` + c + `, 1)) <> $1 END)`
	}
	var n int
	err := r.s.db.QueryRow(ctx, `SELECT
		(SELECT count(*) FILTER (WHERE `+notTarget("client_secret_sealed")+`)
			+ count(*) FILTER (WHERE `+notTarget("admin_client_secret_sealed")+`) FROM identity_providers)
		+ (SELECT count(*) FROM login_transactions WHERE `+notTarget("code_verifier_sealed")+`)
		+ (SELECT count(*) FROM sessions WHERE `+notTarget("refresh_token_sealed")+`)`,
		[]byte(target)).Scan(&n)
	return n, err
}
