package pki

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// Master key rotation without downtime (FR-CRT-04, section 5.14, #131,
// ADR-0046):
//
//  1. RotateMasterKey creates a new sensitive, non-extractable AES-256 key in
//     the token, records it as the current key in master_keys and switches
//     this replica to it.
//  2. Every replica calls SyncMasterKey periodically (WS1, every
//     MasterKeyPoll) and switches its provider. Older keys stay usable for
//     unwrapping, so values sealed under them remain readable.
//  3. After MasterKeySwitchGrace, RewrapMasterKeyIfDue drives every
//     registered contracts.SealedRewrapper through complete passes until no
//     value is left under an older key except rows that cannot be opened.
//  4. RetireMasterKey destroys an older key in the token, an explicit
//     operator step refused while any value is still under an older key.
//
// Reads and writes continue throughout: rewrappers work in small batches
// with optimistic locking, and a value sealed by a replica that has not
// switched yet is picked up by the next pass.

// MasterKeyRing is the master key provider seen by rotation:
// envelope.PKCS11Provider implements it.
type MasterKeyRing interface {
	// KeyID is the label of the key this replica seals under.
	KeyID() string
	// GenerateMasterKey creates a persistent, sensitive, non-extractable
	// AES-256 key labeled label in the token.
	GenerateMasterKey(label string) error
	// Rotate makes the existing key labeled label the key this replica seals
	// under; older keys stay usable for unwrapping.
	Rotate(label string) error
}

// MasterKeyDestroyer deletes a retired master key from the token:
// PKCS11KeyStore implements it.
type MasterKeyDestroyer interface {
	DestroyMasterKey(ctx context.Context, label string) error
}

const (
	// DefaultMasterKeyPoll is how often replicas call SyncMasterKey.
	DefaultMasterKeyPoll = 30 * time.Second
	// DefaultMasterKeySwitchGrace is how long after a rotation starts the
	// re-wrap waits, so that every replica has switched (two poll intervals).
	DefaultMasterKeySwitchGrace = 2 * DefaultMasterKeyPoll
	// DefaultRewrapBatch is the number of rows a rewrapper examines per call.
	DefaultRewrapBatch = 100
	// masterKeyLabelPrefix names master keys created by rotation.
	masterKeyLabelPrefix = "zeroray-master-"
)

// MasterKey describes one master key of the installation.
type MasterKey struct {
	Label            string
	Current          bool
	ActivatedAt      time.Time
	DeactivatedAt    *time.Time
	SwitchAfter      *time.Time
	RewrapFinishedAt *time.Time
	// RewrapRemaining counts values under older keys after the last pass
	// (current key only; nil before the first pass).
	RewrapRemaining *int
	// RewrapFailed lists the row keys a finished pass could not re-wrap.
	RewrapFailed []string
	// RewrapFailedDigest is UnreadableDigest(RewrapFailed), the value an
	// operator passes to accept these rows when retiring.
	RewrapFailedDigest string
	RetiredAt          *time.Time
}

// RewrapReport is the outcome of one RewrapMasterKeyIfDue call.
type RewrapReport struct {
	// Ran is false when nothing was due: no rotation in progress, the switch
	// grace has not passed, or another replica is running the pass.
	Ran bool
	// Finished is true when the pass ended the rotation.
	Finished  bool
	Target    string
	Rewrapped int
	Remaining int
	Failed    []string
}

func errNoMasterKeyRing() error {
	return &problem.Error{Kind: problem.KindPreconditionFailed, Type: "precondition-failed", Code: "master_key_rotation_unavailable",
		Detail: "This control plane has no rotatable master key provider."}
}

func errRotationInProgress(label string) error {
	return &problem.Error{Kind: problem.KindConflict, Type: "conflict", Code: "master_key_rotation_in_progress",
		Detail: fmt.Sprintf("Values are still being re-wrapped under master key %q.", label)}
}

func errRetireRefused(code, detail string) error {
	return &problem.Error{Kind: problem.KindPreconditionFailed, Type: "precondition-failed", Code: code, Detail: detail}
}

// CurrentMasterKeyLabel returns the label of the installation's current
// master key, or "" when no rotation ever ran (the configured label is
// current) or the WS11 migrations have not run yet. The control plane opens
// its provider with this label in place of key_provider.pkcs11.key_label, so
// a restart after a rotation, or after the configured key was retired, seals
// under the current key.
func CurrentMasterKeyLabel(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}) (string, error) {
	var exists bool
	if err := q.QueryRow(ctx, `SELECT to_regclass('master_keys') IS NOT NULL`).Scan(&exists); err != nil || !exists {
		return "", err
	}
	var label string
	err := q.QueryRow(ctx, `SELECT label FROM master_keys WHERE deactivated_at IS NULL`).Scan(&label)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return label, err
}

// RegisterRewrapper adds a SealedRewrapper of another workstream to the
// master key rotation job. WS11's own rewrappers are always included. A nil
// rewrapper, including a nil pointer in the interface, is rejected: the
// rotation job would panic on it.
func (s *Service) RegisterRewrapper(r contracts.SealedRewrapper) error {
	if isNilRewrapper(r) {
		return errNilRewrapper
	}
	s.rewrapMu.Lock()
	defer s.rewrapMu.Unlock()
	s.rewrappers = append(s.rewrappers, r)
	return nil
}

var errNilRewrapper = errors.New("pki: nil SealedRewrapper")

// isNilRewrapper reports whether r is nil or holds a nil pointer, map,
// slice, function, channel or interface value.
func isNilRewrapper(r contracts.SealedRewrapper) bool {
	if r == nil {
		return true
	}
	switch v := reflect.ValueOf(r); v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		return v.IsNil()
	default:
		return false
	}
}

func (s *Service) allRewrappers() []contracts.SealedRewrapper {
	s.rewrapMu.Lock()
	defer s.rewrapMu.Unlock()
	return append(s.ownRewrappers(), s.rewrappers...)
}

// RotateMasterKey starts a master key rotation and returns the new key's
// label. It is refused while the previous rotation is still re-wrapping.
func (s *Service) RotateMasterKey(ctx context.Context) (string, error) {
	if s.ring == nil || s.env == nil {
		return "", errNoMasterKeyRing()
	}
	id, err := newID()
	if err != nil {
		return "", err
	}
	label := masterKeyLabelPrefix + id.String()
	now := s.now()
	var previous string
	generated := false
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockMasterKey); err != nil {
			return err
		}
		cur, err := s.ensureMasterKeyRow(ctx, tx, now)
		if err != nil {
			return err
		}
		if cur.RewrapFinishedAt == nil {
			return errRotationInProgress(cur.Label)
		}
		previous = cur.Label
		if err := s.ring.GenerateMasterKey(label); err != nil {
			return fmt.Errorf("pki: generate master key: %w", err)
		}
		generated = true
		if _, err := tx.Exec(ctx, `UPDATE master_keys SET deactivated_at = $2 WHERE label = $1`, previous, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO master_keys (label, created_at, activated_at, switch_after) VALUES ($1, $2, $2, $3)`,
			label, now, now.Add(s.cfg.MasterKeySwitchGrace))
		return err
	})
	if err != nil {
		if generated {
			s.discardMasterKey(ctx, label)
		}
		reason := "master key rotation could not start"
		if code := problemCodeOfErr(err); code != "" {
			reason = code
		}
		// Refusals are audited too, so a rotation attempt is never silent.
		s.auditSystem(ctx, auditEvent{action: "key_rotate", outcome: "failure", actor: systemActor(),
			details: map[string]any{"key": "master_key", "phase": "start", "reason": reason}})
		return "", err
	}
	if err := s.ring.Rotate(label); err != nil {
		// Committed: SyncMasterKey on the next poll retries the switch.
		s.log.WarnContext(ctx, "switch to the new master key", "label", label, "error", err)
	}
	s.auditSystem(ctx, auditEvent{action: "key_rotate", outcome: "success", actor: systemActor(),
		details: map[string]any{"key": "master_key", "label": label, "phase": "start", "previous_label": previous}})
	return label, nil
}

// discardMasterKey removes a key generated for a rotation whose transaction
// did not commit, so the token keeps no unrecorded key; without a destroyer
// it logs the label for the operator.
func (s *Service) discardMasterKey(ctx context.Context, label string) {
	err := errors.New("no master key destroyer configured")
	if s.destroyer != nil {
		if err = s.destroyer.DestroyMasterKey(ctx, label); err == nil {
			return
		}
	}
	s.log.WarnContext(ctx, "unrecorded master key left in the token; delete it manually", "label", label, "error", err)
}

// ensureMasterKeyRow returns the current key's row, first recording this
// replica's key as the installation's initial current key when no rotation
// ever ran.
func (s *Service) ensureMasterKeyRow(ctx context.Context, tx pgx.Tx, now time.Time) (MasterKey, error) {
	if _, err := tx.Exec(ctx, `INSERT INTO master_keys (label, created_at, activated_at, rewrap_finished_at, rewrap_remaining)
		SELECT $1, $2, $2, $2, 0 WHERE NOT EXISTS (SELECT 1 FROM master_keys WHERE deactivated_at IS NULL)`, s.ring.KeyID(), now); err != nil {
		return MasterKey{}, err
	}
	keys, err := queryMasterKeys(ctx, tx, `WHERE deactivated_at IS NULL`)
	if err != nil {
		return MasterKey{}, err
	}
	if len(keys) != 1 {
		return MasterKey{}, errors.New("pki: no current master key")
	}
	return keys[0], nil
}

const masterKeyColumns = `label, deactivated_at IS NULL, activated_at, deactivated_at, switch_after, rewrap_finished_at, rewrap_remaining, rewrap_failed, retired_at`

func queryMasterKeys(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}, where string, args ...any) ([]MasterKey, error) {
	rows, err := q.Query(ctx, `SELECT `+masterKeyColumns+` FROM master_keys `+where+` ORDER BY deactivated_at NULLS LAST, activated_at, label`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MasterKey
	for rows.Next() {
		var k MasterKey
		if err := rows.Scan(&k.Label, &k.Current, &k.ActivatedAt, &k.DeactivatedAt, &k.SwitchAfter, &k.RewrapFinishedAt,
			&k.RewrapRemaining, &k.RewrapFailed, &k.RetiredAt); err != nil {
			return nil, err
		}
		if len(k.RewrapFailed) > 0 {
			k.RewrapFailedDigest = UnreadableDigest(k.RewrapFailed)
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// MasterKeys lists the installation's master keys, oldest first, for the
// operator's status command. It is empty when no rotation ever ran.
func (s *Service) MasterKeys(ctx context.Context) ([]MasterKey, error) {
	return queryMasterKeys(ctx, s.db, ``)
}

// SyncMasterKey switches this replica's provider to the installation's
// current master key. WS1 calls it every DefaultMasterKeyPoll on every
// replica. It reports whether it switched.
func (s *Service) SyncMasterKey(ctx context.Context) (bool, error) {
	if s.ring == nil {
		return false, nil
	}
	label, err := CurrentMasterKeyLabel(ctx, s.db)
	if err != nil || label == "" || label == s.ring.KeyID() {
		return false, err
	}
	if err := s.ring.Rotate(label); err != nil {
		return false, fmt.Errorf("pki: switch to master key %q: %w", label, err)
	}
	s.log.InfoContext(ctx, "switched to the current master key", "label", label)
	return true, nil
}

// RewrapMasterKeyIfDue runs one complete re-wrap pass over every rewrapper
// when a rotation is in progress and its switch grace has passed. Every
// replica may call it periodically (with SyncMasterKey); one replica at a
// time runs the pass. The rotation finishes when a pass leaves only rows
// that cannot be opened under older keys; until then the next call runs
// another pass. Errors that affect a whole rewrapper (database, context,
// envelope.ErrNotTargetKey) end the call and the pass is retried later.
func (s *Service) RewrapMasterKeyIfDue(ctx context.Context) (RewrapReport, error) {
	if s.ring == nil || s.env == nil {
		return RewrapReport{}, nil
	}
	keys, err := queryMasterKeys(ctx, s.db, `WHERE deactivated_at IS NULL`)
	if err != nil || len(keys) != 1 {
		return RewrapReport{}, err
	}
	cur := keys[0]
	if cur.RewrapFinishedAt != nil || cur.SwitchAfter == nil || s.now().Before(*cur.SwitchAfter) {
		return RewrapReport{}, nil
	}
	if _, err := s.SyncMasterKey(ctx); err != nil {
		return RewrapReport{}, err
	}
	// The pass holds one pool connection for the advisory lock while WS11's
	// rewrappers use others, so the pool needs at least two connections
	// (pgxpool's default is max(4, NumCPU)).
	if s.db.Config().MaxConns < 2 {
		return RewrapReport{}, errors.New("pki: master key re-wrap needs a database pool of at least 2 connections")
	}
	conn, err := s.db.Acquire(ctx)
	if err != nil {
		return RewrapReport{}, err
	}
	defer conn.Release()
	var locked bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, lockMasterKeyRewrap).Scan(&locked); err != nil || !locked {
		return RewrapReport{}, err
	}
	defer func() {
		_, _ = conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, lockMasterKeyRewrap)
	}()

	rep, settled, err := s.rewrapPass(ctx, cur.Label)
	if err != nil {
		return rep, err
	}
	if !settled {
		_, err := s.db.Exec(ctx, `UPDATE master_keys SET rewrap_remaining = $2 WHERE label = $1 AND rewrap_finished_at IS NULL`, cur.Label, rep.Remaining)
		return rep, err
	}
	tag, err := s.db.Exec(ctx, `UPDATE master_keys SET rewrap_finished_at = $2, rewrap_remaining = $3, rewrap_failed = $4
		WHERE label = $1 AND rewrap_finished_at IS NULL`, cur.Label, s.now(), rep.Remaining, rep.Failed)
	if err != nil {
		return rep, err
	}
	rep.Finished = tag.RowsAffected() == 1
	if rep.Finished {
		outcome := "success"
		if rep.Remaining > 0 {
			outcome = "failure"
		}
		s.auditSystem(ctx, auditEvent{action: "key_rotate", outcome: outcome, actor: systemActor(),
			details: map[string]any{"key": "master_key", "label": cur.Label, "phase": "rewrap", "rewrapped": rep.Rewrapped,
				"remaining": rep.Remaining, "failed": rep.Failed}})
	}
	return rep, nil
}

// rewrapPass runs one complete pass of every rewrapper towards target. It
// reports settled when every rewrapper ended its pass with only its failed
// rows remaining.
func (s *Service) rewrapPass(ctx context.Context, target string) (RewrapReport, bool, error) {
	rep := RewrapReport{Ran: true, Target: target, Failed: []string{}}
	settled := true
	for _, r := range s.allRewrappers() {
		req := contracts.RewrapRequest{Target: target, Batch: s.cfg.RewrapBatch}
		failed := 0
		for {
			res, err := r.RewrapSealed(ctx, req)
			if err != nil {
				return rep, false, fmt.Errorf("pki: re-wrap %s: %w", r.Name(), err)
			}
			rep.Rewrapped += res.Rewrapped
			rep.Failed = append(rep.Failed, res.Failed...)
			failed += len(res.Failed)
			if res.Next == "" {
				rep.Remaining += res.Remaining
				settled = settled && res.Remaining <= failed
				break
			}
			if res.Next <= req.After {
				return rep, false, fmt.Errorf("pki: re-wrap %s: cursor did not advance past %q", r.Name(), req.After)
			}
			req.After = res.Next
		}
	}
	return rep, settled, nil
}

// RetireMasterKeyOptions identifies the operator retiring a master key and
// the unreadable rows they accept.
type RetireMasterKeyOptions struct {
	// Operator names the person (required); the audit entry records them.
	Operator string
	// Reason is recorded in the audit entry.
	Reason string
	// AcceptUnreadableDigest accepts exactly the unreadable rows the
	// operator reviewed: UnreadableDigest of the row keys reported by
	// MasterKeys (RewrapFailedDigest) or by the master_key_unreadable_rows
	// refusal. Retiring is refused if the set has changed since.
	AcceptUnreadableDigest string
}

// UnreadableDigest is the hex SHA-256 of the sorted row keys, one per line:
// the confirmation an operator passes to accept exactly those rows.
func UnreadableDigest(rows []string) string {
	sorted := slices.Sorted(slices.Values(rows))
	sum := sha256.Sum256([]byte(strings.Join(sorted, "\n")))
	return hex.EncodeToString(sum[:])
}

// RetireMasterKey destroys an older master key in the token. It is the
// explicit operator step after a rotation: backups taken before the
// rotation need the old key, so it is never destroyed automatically. It is
// refused for the current key, while the re-wrap runs, and when a fresh pass
// of every rewrapper leaves values under an older key:
//
//   - a rewrapper whose pass left values it did not report as failed (for
//     example lost to a concurrent edit) refuses with master_key_in_use;
//     retry later. Each rewrapper is evaluated on its own;
//   - rows a rewrapper reported as unreadable (a definitive decrypt failure,
//     or a key retired earlier) are listed with master_key_unreadable_rows
//     and their digest. The contract does not say which older key such a
//     row names, and a row that cannot be opened stays unreadable whether or
//     not this key exists, so the operator may retire anyway by passing the
//     digest of the rows they reviewed. The audit event names the operator
//     and the accepted rows.
func (s *Service) RetireMasterKey(ctx context.Context, label string, opts RetireMasterKeyOptions) error {
	if s.ring == nil || s.env == nil {
		return errNoMasterKeyRing()
	}
	if s.destroyer == nil {
		return errRetireRefused("master_key_rotation_unavailable", "This control plane cannot destroy token keys.")
	}
	if opts.Operator == "" {
		return errBadRequest("operator_required", "Retiring a master key needs the operator.")
	}
	actor := auditRef{Type: "admin", ID: truncate(opts.Operator, 256)}
	keys, err := queryMasterKeys(ctx, s.db, ``)
	if err != nil {
		return err
	}
	var key, cur *MasterKey
	for i := range keys {
		if keys[i].Label == label {
			key = &keys[i]
		}
		if keys[i].Current {
			cur = &keys[i]
		}
	}
	switch {
	case key == nil:
		return &problem.Error{Kind: problem.KindNotFound, Type: "not-found", Code: "master_key_not_found",
			Detail: fmt.Sprintf("No master key %q is recorded.", label)}
	case key.RetiredAt != nil:
		return nil
	case key.Current:
		return errRetireRefused("master_key_current", "The current master key cannot be retired; rotate first.")
	case cur == nil || cur.RewrapFinishedAt == nil:
		return errRetireRefused("master_key_rotation_in_progress", "Values are still being re-wrapped; retire after the rotation finished.")
	}
	if _, err := s.SyncMasterKey(ctx); err != nil {
		return err
	}
	rep, settled, err := s.rewrapPass(ctx, cur.Label)
	if err != nil {
		return err
	}
	if rep.Remaining > 0 {
		_, _ = s.db.Exec(ctx, `UPDATE master_keys SET rewrap_remaining = $2, rewrap_failed = $3 WHERE label = $1`, cur.Label, rep.Remaining, rep.Failed)
	}
	digest := UnreadableDigest(rep.Failed)
	var refused error
	switch {
	case !settled:
		refused = errRetireRefused("master_key_in_use", "Values are still sealed under an older master key; retry after the next re-wrap pass.")
	case len(rep.Failed) > 0 && opts.AcceptUnreadableDigest == "":
		refused = errRetireRefused("master_key_unreadable_rows", fmt.Sprintf("%d values cannot be opened with any master key: %s. Repair or delete them, or accept exactly these rows with digest %s.",
			len(rep.Failed), strings.Join(rep.Failed, ", "), digest))
	case len(rep.Failed) > 0 && !strings.EqualFold(opts.AcceptUnreadableDigest, digest):
		refused = errRetireRefused("master_key_unreadable_rows_changed", fmt.Sprintf("The unreadable rows changed since they were reviewed; they are now %s (digest %s).",
			strings.Join(rep.Failed, ", "), digest))
	}
	if refused != nil {
		s.auditSystem(ctx, auditEvent{action: "key_rotate", outcome: "failure", actor: actor,
			details: map[string]any{"key": "master_key", "label": label, "phase": "retire", "reason": problemCodeOfErr(refused),
				"remaining": rep.Remaining, "failed": rep.Failed}})
		return refused
	}
	if err := s.destroyer.DestroyMasterKey(ctx, label); err != nil {
		return fmt.Errorf("pki: destroy master key %q: %w", label, err)
	}
	if _, err := s.db.Exec(ctx, `UPDATE master_keys SET retired_at = $2 WHERE label = $1 AND retired_at IS NULL`, label, s.now()); err != nil {
		return err
	}
	details := map[string]any{"key": "master_key", "label": label, "phase": "retire"}
	if len(rep.Failed) > 0 {
		details["accepted_unreadable"] = rep.Failed
		details["accepted_digest"] = digest
	}
	if opts.Reason != "" {
		details["reason"] = truncate(opts.Reason, 500)
	}
	s.auditSystem(ctx, auditEvent{action: "key_rotate", outcome: "success", actor: actor, details: details})
	return nil
}

func problemCodeOfErr(err error) string {
	if pe := (*problem.Error)(nil); errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// ownRewrappers are WS11's sealed columns: server certificate private keys
// and ACME account keys.
func (s *Service) ownRewrappers() []contracts.SealedRewrapper {
	return []contracts.SealedRewrapper{
		&columnRewrapper{s: s, name: "ws11/certificates", table: "certificates", column: "private_key_sealed",
			suffix: "/private_key", aad: keyAAD},
		&columnRewrapper{s: s, name: "ws11/acme_accounts", table: "acme_accounts", column: "key_sealed",
			suffix: "/key", aad: accountKeyAAD},
	}
}

// columnRewrapper re-wraps one sealed bytea column of a WS11 table keyed by
// a uuid id. Row keys are "<table>/<id><suffix>".
type columnRewrapper struct {
	s      *Service
	name   string
	table  string
	column string
	suffix string
	aad    func(uuid.UUID) []byte
}

func (c *columnRewrapper) Name() string { return c.name }

func (c *columnRewrapper) rowKey(id uuid.UUID) string { return c.table + "/" + id.String() + c.suffix }

// offTarget selects sealed values whose key ID (sealed format version 1:
// 0x01 | len uint8 | key ID | ...) is not the target.
func (c *columnRewrapper) offTarget(arg string) string {
	col := c.column
	return col + ` IS NOT NULL AND (length(` + col + `) < 2 OR substring(` + col + ` from 3 for get_byte(` + col + `, 1)) <> convert_to(` + arg + `, 'UTF8'))`
}

// retiredLabels returns the master keys destroyed by RetireMasterKey.
func (c *columnRewrapper) retiredLabels(ctx context.Context) (map[string]bool, error) {
	rows, err := c.s.db.Query(ctx, `SELECT label FROM master_keys WHERE retired_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	labels, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(labels))
	for _, l := range labels {
		out[l] = true
	}
	return out, nil
}

// RewrapSealed implements contracts.SealedRewrapper.
func (c *columnRewrapper) RewrapSealed(ctx context.Context, req contracts.RewrapRequest) (contracts.RewrapResult, error) {
	var res contracts.RewrapResult
	if req.Batch <= 0 || req.Target == "" {
		return res, errors.New("pki: re-wrap needs a target and a positive batch")
	}
	after := uuid.Nil
	if req.After != "" {
		id, ok := strings.CutPrefix(req.After, c.table+"/")
		if ok {
			id, ok = strings.CutSuffix(id, c.suffix)
		}
		var err error
		if after, err = uuid.Parse(id); !ok || err != nil {
			return res, fmt.Errorf("pki: re-wrap %s: invalid cursor %q", c.name, req.After)
		}
	}
	type row struct {
		id     uuid.UUID
		sealed []byte
	}
	rows, err := c.s.db.Query(ctx, `SELECT id, `+c.column+` FROM `+c.table+` WHERE id > $1 AND `+c.offTarget("$2")+
		` ORDER BY id LIMIT $3`, after, req.Target, req.Batch)
	if err != nil {
		return res, err
	}
	batch, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		var x row
		return x, r.Scan(&x.id, &x.sealed)
	})
	if err != nil {
		return res, err
	}
	var retired map[string]bool
	for _, r := range batch {
		out, changed, err := c.s.env.Reseal(ctx, r.sealed, c.aad(r.id), req.Target)
		switch {
		case err == nil && !changed:
			continue
		case err == nil:
		case errors.Is(err, envelope.ErrDecrypt):
			// Definitive: malformed, tampered or bound to other data.
			res.Failed = append(res.Failed, c.rowKey(r.id))
			continue
		default:
			// Only a key that was retired earlier is definitively gone;
			// any other error (token unavailable, ErrNotTargetKey, the
			// context) fails the whole call, which the job retries.
			if retired == nil {
				if retired, err = c.retiredLabels(ctx); err != nil {
					return contracts.RewrapResult{}, err
				}
			}
			if k, kerr := envelope.KeyIDOf(r.sealed); kerr == nil && retired[k] {
				res.Failed = append(res.Failed, c.rowKey(r.id))
				continue
			}
			return contracts.RewrapResult{}, fmt.Errorf("pki: re-wrap %s: %w", c.rowKey(r.id), errors.Join(err, ctx.Err()))
		}
		tag, err := c.s.db.Exec(ctx, `UPDATE `+c.table+` SET `+c.column+` = $3 WHERE id = $1 AND `+c.column+` = $2`, r.id, r.sealed, out)
		if err != nil {
			return contracts.RewrapResult{}, err
		}
		if tag.RowsAffected() == 1 {
			res.Rewrapped++
		}
	}
	if len(batch) == req.Batch {
		res.Next = c.rowKey(batch[len(batch)-1].id)
	}
	// A full count per batch is cheap at WS11's table sizes (certificates and
	// ACME accounts number in the hundreds); revisit if that changes.
	err = c.s.db.QueryRow(ctx, `SELECT count(*) FROM `+c.table+` WHERE `+c.offTarget("$1"), req.Target).Scan(&res.Remaining)
	return res, err
}
