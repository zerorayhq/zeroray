package migrate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// LockKey is the pg_advisory_lock key that serializes migration runs
// ("opalmigr" in ASCII).
const LockKey int64 = 0x6f70616c6d696772

const createTable = `CREATE TABLE IF NOT EXISTS schema_migrations (
	version     integer     PRIMARY KEY,
	workstream  text        NOT NULL,
	name        text        NOT NULL,
	checksum    text        NOT NULL,
	applied_at  timestamptz NOT NULL DEFAULT now(),
	duration_ms bigint      NOT NULL
)`

// Runner applies migrations to one database.
type Runner struct {
	Pool   *pgxpool.Pool
	Logger *slog.Logger
	// PollInterval is how often a waiting replica retries the lock
	// (default 250ms).
	PollInterval time.Duration
	// LockLogInterval is how often a waiting replica logs "waiting for
	// migration lock" (default 30s; the first time right away).
	LockLogInterval time.Duration
}

type applied struct {
	workstream, name, checksum string
}

// Up applies all pending migrations in sequence order and returns the
// sequence numbers it applied. It is idempotent: a second call applies
// nothing. Concurrent callers on other replicas block on the advisory lock
// until the first finishes, then apply nothing. Applied versions newer than
// the newest known migration are tolerated, so an older replica can restart
// during a rolling upgrade.
func (r *Runner) Up(ctx context.Context, migs []Migration) ([]int, error) {
	if r.Pool == nil {
		return nil, errors.New("migrate: no database pool")
	}
	log := r.logger()
	conn, err := r.Pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("migrate: acquire connection: %w", err)
	}
	defer conn.Release()

	start := time.Now()
	if err := r.lock(ctx, conn.Conn()); err != nil {
		return nil, err
	}
	log.InfoContext(ctx, "migration lock acquired", "wait_ms", time.Since(start).Milliseconds())
	defer func() {
		// Unlock on a fresh context so a cancelled ctx still releases the
		// lock; a closed connection releases it anyway.
		uctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(uctx, "SELECT pg_advisory_unlock($1)", LockKey); err != nil {
			log.Warn("migration unlock failed; closing connection", "error", err)
			_ = conn.Conn().Close(uctx)
		}
	}()

	if _, err := conn.Exec(ctx, createTable); err != nil {
		return nil, fmt.Errorf("migrate: create schema_migrations: %w", err)
	}
	done, maxApplied, err := loadApplied(ctx, conn.Conn())
	if err != nil {
		return nil, err
	}
	known := 0
	for _, m := range migs {
		known = max(known, m.Seq)
	}
	if maxApplied > known {
		log.WarnContext(ctx, "database has migrations newer than this binary", "applied", maxApplied, "known", known)
	}

	var appliedNow []int
	for _, m := range migs {
		if a, ok := done[m.Seq]; ok {
			if a.checksum != m.Checksum {
				return appliedNow, fmt.Errorf("%w: %04d %s", ErrChecksum, m.Seq, m.Path())
			}
			continue
		}
		if m.Seq < maxApplied {
			return appliedNow, fmt.Errorf("%w: %04d %s is pending but %04d is applied", ErrOutOfOrder, m.Seq, m.Path(), maxApplied)
		}
		if err := r.apply(ctx, conn.Conn(), m); err != nil {
			return appliedNow, err
		}
		log.InfoContext(ctx, "migration applied", "seq", m.Seq, "workstream", m.Workstream, "file", m.File)
		appliedNow = append(appliedNow, m.Seq)
		maxApplied = m.Seq
	}
	return appliedNow, nil
}

func (r *Runner) logger() *slog.Logger {
	if r.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return r.Logger
}

// lock polls pg_try_advisory_lock instead of blocking in pg_advisory_lock: a
// blocked statement keeps a transaction open, and CREATE INDEX CONCURRENTLY
// in the lock holder would wait for it, which PostgreSQL reports as deadlock.
func (r *Runner) lock(ctx context.Context, conn *pgx.Conn) error {
	interval := r.PollInterval
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	logEvery := r.LockLogInterval
	if logEvery <= 0 {
		logEvery = 30 * time.Second
	}
	start := time.Now()
	var lastLog time.Time
	for {
		var ok bool
		if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", LockKey).Scan(&ok); err != nil {
			return fmt.Errorf("migrate: advisory lock: %w", err)
		}
		if ok {
			return nil
		}
		// Another session holds the lock: another replica migrating, or the
		// orphaned session of a killed pod whose index build still runs on
		// the server. Say so, so a long wait is not mistaken for a hang.
		if time.Since(lastLog) >= logEvery {
			lastLog = time.Now()
			r.logger().InfoContext(ctx, "waiting for migration lock", "lock_key", LockKey,
				"waited_s", int(time.Since(start).Seconds()), "holder_pids", lockHolders(ctx, conn))
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("migrate: waiting for advisory lock: %w", ctx.Err())
		case <-time.After(interval):
		}
	}
}

// lockHolders returns the backend PIDs that hold the migration lock, for
// the log; errors yield nil (the role may not see other sessions).
func lockHolders(ctx context.Context, conn *pgx.Conn) []int32 {
	rows, err := conn.Query(ctx, `SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND granted
AND objsubid = 1 AND ((classid::int8 << 32) | objid::int8) = $1 AND pid <> pg_backend_pid()`, LockKey)
	if err != nil {
		return nil
	}
	pids, _ := pgx.CollectRows(rows, pgx.RowTo[int32])
	return pids
}

func loadApplied(ctx context.Context, conn *pgx.Conn) (map[int]applied, int, error) {
	rows, err := conn.Query(ctx, "SELECT version, workstream, name, checksum FROM schema_migrations")
	if err != nil {
		return nil, 0, fmt.Errorf("migrate: read schema_migrations: %w", err)
	}
	defer rows.Close()
	done := map[int]applied{}
	maxV := 0
	for rows.Next() {
		var v int
		var a applied
		if err := rows.Scan(&v, &a.workstream, &a.name, &a.checksum); err != nil {
			return nil, 0, fmt.Errorf("migrate: read schema_migrations: %w", err)
		}
		done[v] = a
		maxV = max(maxV, v)
	}
	return done, maxV, rows.Err()
}

func (r *Runner) apply(ctx context.Context, conn *pgx.Conn, m Migration) error {
	start := time.Now()
	insert := `INSERT INTO schema_migrations (version, workstream, name, checksum, duration_ms) VALUES ($1, $2, $3, $4, $5)`
	if m.NoTx {
		if stmts := indexStatements(m.SQL); stmts != nil {
			if err := r.applyIndexes(ctx, conn, m, stmts); err != nil {
				return err
			}
		} else if _, err := conn.Exec(ctx, m.SQL); err != nil {
			return fmt.Errorf("migrate: %04d %s: %w (the migration ran outside a transaction, so statements before the failing one may be applied; see docs/operations/upgrade.md, \"Interrupted migrations\")", m.Seq, m.Path(), err)
		}
		if _, err := conn.Exec(ctx, insert, m.Seq, m.Workstream, m.File, m.Checksum, time.Since(start).Milliseconds()); err != nil {
			return fmt.Errorf("migrate: record %04d: %w", m.Seq, err)
		}
		return nil
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("migrate: begin %04d: %w", m.Seq, err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, m.SQL); err != nil {
		return fmt.Errorf("migrate: %04d %s: %w", m.Seq, m.Path(), err)
	}
	if _, err := tx.Exec(ctx, insert, m.Seq, m.Workstream, m.File, m.Checksum, time.Since(start).Milliseconds()); err != nil {
		return fmt.Errorf("migrate: record %04d: %w", m.Seq, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("migrate: commit %04d: %w", m.Seq, err)
	}
	return nil
}
