// Package store is the PostgreSQL access layer of the WS1 tables
// (db/migrations/ws1, section 7.1): applications, ray groups,
// rays, settings, configuration revisions, the admin audit outbox and
// the data plane tunnel reports.
//
// Every change runs in a transaction (Store.Tx) that also bumps the
// configuration revision when the change affects distributed configuration
// and appends the admin audit event to the outbox, so the change, its
// revision and its audit entry commit or fail together (FR-AUD-02,
// section 5.1, ADR-0016).
package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zerorayhq/zeroray/internal/contracts"
)

// Errors returned by the store.
var (
	// ErrNotFound is contracts.ErrNotFound, so readers satisfy the contract.
	ErrNotFound = contracts.ErrNotFound
	// ErrConflict reports a unique constraint violation (name, slug).
	ErrConflict = errors.New("store: conflict")
	// ErrInUse reports a row that other rows still reference.
	ErrInUse = errors.New("store: in use")
)

// ConfigChannel is the PostgreSQL NOTIFY channel announcing a new
// configuration revision (section 5.1).
const ConfigChannel = "zeroray_config"

// TunnelChannel is the NOTIFY channel announcing a changed tunnel report.
const TunnelChannel = "zeroray_tunnels"

// Querier is the subset of pgx used by the store; a pool or a transaction.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Store accesses the WS1 tables.
type Store struct {
	Pool *pgxpool.Pool
	// BeforeCommit, when set, runs inside every Tx after the callback and
	// before COMMIT. Tests use it to inject failures (FR-AUD-02).
	BeforeCommit func(ctx context.Context, tx pgx.Tx) error
}

// New returns a store on pool.
func New(pool *pgxpool.Pool) *Store { return &Store{Pool: pool} }

// Tx runs fn in a transaction and commits when fn returns nil.
func (s *Store) Tx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if err := fn(tx); err != nil {
		return err
	}
	if s.BeforeCommit != nil {
		if err := s.BeforeCommit(ctx, tx); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// NewID returns a new UUIDv7 resource ID (ADR-0005 decision 8).
func NewID() string { return uuid.Must(uuid.NewV7()).String() }

// ValidID reports whether s is a canonical UUIDv7.
func ValidID(s string) bool {
	u, err := uuid.Parse(s)
	return err == nil && u.Version() == 7 && u.String() == s
}

// Page bounds a list query.
type Page struct {
	// After is the last ID of the previous page, decoded from the cursor.
	After string
	Limit int
}

// DefaultLimit and MaxLimit follow the Limit parameter of admin.yaml.
const (
	DefaultLimit = 50
	MaxLimit     = 200
)

type cursor struct {
	After string `json:"a"`
}

// ParsePage decodes an opaque cursor and a limit. An undecodable cursor is
// an error the caller reports as 400.
func ParsePage(c *string, limit *int) (Page, error) {
	p := Page{Limit: DefaultLimit}
	if limit != nil {
		if *limit < 1 || *limit > MaxLimit {
			return p, fmt.Errorf("limit must be between 1 and %d", MaxLimit)
		}
		p.Limit = *limit
	}
	if c != nil && *c != "" {
		raw, err := base64.RawURLEncoding.DecodeString(*c)
		if err != nil {
			return p, errors.New("cursor is not valid")
		}
		var cur cursor
		if err := json.Unmarshal(raw, &cur); err != nil || !ValidID(cur.After) {
			return p, errors.New("cursor is not valid")
		}
		p.After = cur.After
	}
	return p, nil
}

// NextCursor encodes the cursor after lastID; empty when the page was not
// full.
func NextCursor(lastID string, n, limit int) string {
	if n < limit || lastID == "" {
		return ""
	}
	raw, _ := json.Marshal(cursor{After: lastID})
	return base64.RawURLEncoding.EncodeToString(raw)
}

// afterID is the lower bound for keyset pagination; UUIDv7 sort by time.
func afterID(p Page) string {
	if p.After == "" {
		return "00000000-0000-0000-0000-000000000000"
	}
	return p.After
}

// BumpRevision records a new configuration revision in tx and announces it
// at commit (NOTIFY is delivered only when the transaction commits).
func BumpRevision(ctx context.Context, tx Querier, reason string) (uint64, error) {
	// Revisions are taken one transaction at a time, so that commit order
	// equals revision order and a reader never sees a gap that later fills.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, revisionLockKey); err != nil {
		return 0, fmt.Errorf("store: lock revision: %w", err)
	}
	var rev int64
	if err := tx.QueryRow(ctx, `INSERT INTO config_revisions (reason) VALUES ($1) RETURNING revision`, reason).Scan(&rev); err != nil {
		return 0, fmt.Errorf("store: bump revision: %w", err)
	}
	if _, err := tx.Exec(ctx, `SELECT pg_notify($1, $2)`, ConfigChannel, strconv.FormatInt(rev, 10)); err != nil {
		return 0, fmt.Errorf("store: notify revision: %w", err)
	}
	return nonNegative(rev), nil
}

// ResignReason is the reason of a revision taken only so that the signed
// ray configurations get a fresh issued_at (ADR-0042).
const ResignReason = "periodic re-sign"

// resignRetention is how long revisions taken for re-signing are kept; they
// carry no change, so only the latest one matters.
const resignRetention = 24 * time.Hour

// BumpRevisionIfOlder takes a new revision with reason ResignReason when
// the latest revision was taken more than age ago, by the database clock,
// and reports whether it did. Without any revision, since (when the caller
// started distributing) stands in for it. Revisions are serialized by the same lock as
// BumpRevision, so several control plane replicas calling it at once take
// one revision between them. Older re-sign revisions are pruned.
func BumpRevisionIfOlder(ctx context.Context, pool *pgxpool.Pool, age time.Duration, since time.Time) (uint64, bool, error) {
	var (
		rev    uint64
		bumped bool
	)
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, revisionLockKey); err != nil {
			return fmt.Errorf("store: lock revision: %w", err)
		}
		var stale bool
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(created_at), $2::timestamptz) < now() - make_interval(secs => $1::double precision)
			FROM config_revisions`, age.Seconds(), since).Scan(&stale); err != nil {
			return fmt.Errorf("store: revision age: %w", err)
		}
		if !stale {
			return nil
		}
		// The latest revision is never pruned, so the identity column, and
		// with it the revision, keeps increasing.
		if _, err := tx.Exec(ctx, `DELETE FROM config_revisions WHERE reason = $1
			AND created_at < now() - make_interval(secs => $2::double precision)
			AND revision < (SELECT max(revision) FROM config_revisions)`, ResignReason, resignRetention.Seconds()); err != nil {
			return fmt.Errorf("store: prune revisions: %w", err)
		}
		var err error
		rev, err = BumpRevision(ctx, tx, ResignReason)
		bumped = err == nil
		return err
	})
	return rev, bumped, err
}

// revisionLockKey is the transaction advisory lock that serializes
// revision bumps ("zeroray/ws1/revision" in ASCII, truncated).
const revisionLockKey int64 = 0x6f70616c72657631

// CurrentRevision returns the latest configuration revision, 0 when none.
func CurrentRevision(ctx context.Context, q Querier) (uint64, error) {
	var rev int64
	if err := q.QueryRow(ctx, `SELECT coalesce(max(revision), 0) FROM config_revisions`).Scan(&rev); err != nil {
		return 0, err
	}
	return nonNegative(rev), nil
}

// IssueTime returns the issued_at for the signed ray configurations of
// revision rev and records it on rev, so that issued_at never decreases as
// the revision grows, even on a replica whose clock lags
// (api/spec/access-grant.md section 2.3, ADR-0042). The result is the
// later of now (truncated to microseconds) and the latest issued_at
// recorded on rev or an earlier revision. A build that read rev from its
// snapshot before a newer revision was taken can arrive here after a
// build of that newer revision; its issued_at is then capped at the
// earliest one recorded on a newer revision, so the order holds then too.
//
// It takes the revision lock, so concurrent calls see each other's
// results. Every build that signs ray configurations therefore takes the
// lock once and writes one row; at about one build per minute per replica
// (plus one per change) the contention with BumpRevision is acceptable.
func IssueTime(ctx context.Context, pool *pgxpool.Pool, rev uint64, now time.Time) (time.Time, error) {
	issued := now.UTC().Truncate(time.Microsecond)
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, revisionLockKey); err != nil {
			return fmt.Errorf("store: lock revision: %w", err)
		}
		var lower, upper *time.Time
		if err := tx.QueryRow(ctx, `SELECT
				max(issued_at) FILTER (WHERE revision <= $1),
				min(issued_at) FILTER (WHERE revision > $1)
			FROM config_revisions`, rev).Scan(&lower, &upper); err != nil {
			return fmt.Errorf("store: recorded issued_at: %w", err)
		}
		if lower != nil && lower.After(issued) {
			issued = lower.UTC()
		}
		// Recorded values never decrease with the revision, so the cap is
		// never below lower.
		if upper != nil && upper.Before(issued) {
			issued = upper.UTC()
		}
		// Without any revision (rev 0) there is no row to record on.
		if _, err := tx.Exec(ctx, `UPDATE config_revisions SET issued_at = $2 WHERE revision = $1`, rev, issued); err != nil {
			return fmt.Errorf("store: record issued_at: %w", err)
		}
		return nil
	})
	return issued, err
}

// AppendAudit writes an admin audit event (IF-8 JSON, without prev_hash and
// hash) to the outbox in tx (FR-AUD-02, ADR-0016).
func AppendAudit(ctx context.Context, tx Querier, eventID string, eventJSON []byte) error {
	if _, err := tx.Exec(ctx, `INSERT INTO audit_outbox (event_id, event_json) VALUES ($1, $2) ON CONFLICT (event_id) DO NOTHING`, eventID, eventJSON); err != nil {
		return fmt.Errorf("store: append audit event: %w", err)
	}
	return nil
}

// OutboxEvent is one pending audit event.
type OutboxEvent struct {
	Seq       int64
	EventID   string
	EventJSON []byte
}

// PendingAudit returns up to limit outbox events in commit order.
func PendingAudit(ctx context.Context, q Querier, limit int) ([]OutboxEvent, error) {
	rows, err := q.Query(ctx, `SELECT seq, event_id::text, event_json FROM audit_outbox WHERE rejected_at IS NULL ORDER BY seq LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (OutboxEvent, error) {
		var e OutboxEvent
		err := r.Scan(&e.Seq, &e.EventID, &e.EventJSON)
		return e, err
	})
}

// DeleteAudit removes exactly the forwarded outbox events. Sequence values
// are assigned at insert, not at commit, so a range delete could remove an
// event whose transaction committed after the read (FR-AUD-02).
func DeleteAudit(ctx context.Context, q Querier, seqs []int64) error {
	_, err := q.Exec(ctx, `DELETE FROM audit_outbox WHERE seq = ANY($1)`, seqs)
	return err
}

// RejectAudit keeps outbox events the audit store refused, with the
// reason, and stops forwarding them (ADR-0016).
func RejectAudit(ctx context.Context, q Querier, rejected map[string]string) error {
	for id, reason := range rejected {
		if _, err := q.Exec(ctx, `UPDATE audit_outbox SET rejected_at = now(), rejection = $2 WHERE event_id = $1`, id, reason); err != nil {
			return err
		}
	}
	return nil
}

// mapErr turns PostgreSQL errors into store errors.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505": // unique_violation
			return fmt.Errorf("%w: %s", ErrConflict, pg.ConstraintName)
		case "23503": // foreign_key_violation
			return fmt.Errorf("%w: %s", ErrInUse, pg.ConstraintName)
		}
	}
	return err
}

// nonNegative converts a PostgreSQL bigint counter, which is never
// negative, to uint64.
func nonNegative(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}
