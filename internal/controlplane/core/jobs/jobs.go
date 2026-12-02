// Package jobs runs the control plane's singleton jobs (audit outbox
// forwarding, tunnel report expiry) safely across replicas (section 5.1,
// NFR-HA-02): every control plane replica runs the same jobs, and a
// PostgreSQL session-level advisory lock per job makes sure only one replica
// executes a job at a time. A replica that dies releases its locks with its
// connection.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Job is a periodic singleton job.
type Job struct {
	// Name identifies the job and derives its advisory lock key.
	Name string
	// Interval between runs on this replica.
	Interval time.Duration
	// Run does one unit of work. It runs only while this replica holds the
	// job's lock.
	Run func(ctx context.Context) error
	// Wake, when set, runs the job early.
	Wake <-chan struct{}
}

// Runner runs jobs until its context ends.
type Runner struct {
	Pool   *pgxpool.Pool
	Logger *slog.Logger
	Jobs   []Job

	started atomic.Bool
	loops   atomic.Int64 // job loops currently running
}

// LockKey returns the advisory lock key of a job name. The keyspace is
// prefixed so it cannot collide with the migration runner's lock.
func LockKey(name string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("zeroray/ws1/job/" + name))
	return int64(h.Sum64() & 0x7fffffffffffffff)
}

// Run starts every job and blocks until ctx is done.
func (r *Runner) Run(ctx context.Context) {
	done := make(chan struct{})
	r.loops.Add(int64(len(r.Jobs)))
	r.started.Store(true)
	for _, j := range r.Jobs {
		go func() {
			defer func() { r.loops.Add(-1); done <- struct{}{} }()
			r.loop(ctx, j)
		}()
	}
	for range r.Jobs {
		<-done
	}
}

// Ready is the readiness check "jobs" (api/spec/observability.md section
// 2.2): it passes while Run is running every job's loop on this replica.
// Holding a job's lock (leadership) is not required, and a failed run does
// not fail it, because the next run retries.
func (r *Runner) Ready(context.Context) error {
	if !r.started.Load() {
		return errors.New("job runner not started")
	}
	if n, want := r.loops.Load(), len(r.Jobs); n != int64(want) {
		return fmt.Errorf("job runner: %d of %d jobs running", n, want)
	}
	return nil
}

func (r *Runner) loop(ctx context.Context, j Job) {
	t := time.NewTicker(j.Interval)
	defer t.Stop()
	for {
		if _, err := r.RunOnce(ctx, j); err != nil && ctx.Err() == nil && r.Logger != nil {
			r.Logger.WarnContext(ctx, "job failed", "job", j.Name, "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-j.Wake:
		}
	}
}

// RunOnce runs j once if this replica gets its lock and reports whether it
// ran.
func (r *Runner) RunOnce(ctx context.Context, j Job) (bool, error) {
	conn, err := r.Pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Release()
	key := LockKey(j.Name)
	var got bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&got); err != nil {
		return false, err
	}
	if !got {
		return false, nil
	}
	defer func() {
		if _, err := conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, key); err != nil {
			// The lock dies with the connection; drop it from the pool.
			_ = conn.Conn().Close(context.WithoutCancel(ctx))
		}
	}()
	return true, j.Run(ctx)
}
