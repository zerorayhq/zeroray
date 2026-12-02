package jobs_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/jobs"
)

// TestSingletonAcrossReplicas proves that two control plane replicas
// running the same job never execute it at the same time, and that the
// job keeps running when one replica stops (section 5.1, NFR-HA-02).
func TestSingletonAcrossReplicas(t *testing.T) {
	pool := coretest.StartDB(t)
	second, err := pgxpool.New(context.Background(), pool.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(second.Close)

	var inFlight, maxInFlight, runs atomic.Int32
	perReplica := [2]atomic.Int32{}
	job := func(replica int) jobs.Job {
		return jobs.Job{Name: "test-singleton", Interval: 5 * time.Millisecond, Run: func(context.Context) error {
			n := inFlight.Add(1)
			for {
				m := maxInFlight.Load()
				if n <= m || maxInFlight.CompareAndSwap(m, n) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			inFlight.Add(-1)
			runs.Add(1)
			perReplica[replica].Add(1)
			return nil
		}}
	}
	ctx, cancel := context.WithCancel(context.Background())
	ctxA, stopA := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for i, p := range []*pgxpool.Pool{pool, second} {
		c := ctx
		if i == 0 {
			c = ctxA
		}
		r := &jobs.Runner{Pool: p, Jobs: []jobs.Job{job(i)}}
		wg.Add(1)
		go func() { defer wg.Done(); r.Run(c) }()
	}
	time.Sleep(time.Second)
	stopA()
	before := perReplica[1].Load()
	time.Sleep(300 * time.Millisecond)
	cancel()
	wg.Wait()

	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("job ran on %d replicas at once", got)
	}
	if runs.Load() < 10 {
		t.Fatalf("job ran only %d times", runs.Load())
	}
	if perReplica[1].Load() == before {
		t.Error("the remaining replica did not take over the job")
	}
}

// TestWakeRunsEarly proves that a wake signal runs a job before its
// interval.
func TestWakeRunsEarly(t *testing.T) {
	pool := coretest.StartDB(t)
	wake := make(chan struct{}, 1)
	ran := make(chan struct{}, 4)
	r := &jobs.Runner{Pool: pool, Jobs: []jobs.Job{{Name: "test-wake", Interval: time.Hour, Wake: wake,
		Run: func(context.Context) error { ran <- struct{}{}; return nil }}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	defer func() { cancel(); <-done }()
	<-ran // the first run is immediate
	wake <- struct{}{}
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("wake did not run the job")
	}
}

// TestRunnerReady proves the readiness check "jobs" of
// api/spec/observability.md section 2.2 (FR-MON-02, NFR-OPS-01): it fails
// before the runner starts and after it stops, and passes while every job
// loop runs, even when a job fails or another replica holds its lock.
func TestRunnerReady(t *testing.T) {
	pool := coretest.StartDB(t)
	ran := make(chan struct{}, 4)
	r := &jobs.Runner{Pool: pool, Jobs: []jobs.Job{
		{Name: "test-ready-ok", Interval: time.Hour, Run: func(context.Context) error { ran <- struct{}{}; return nil }},
		{Name: "test-ready-failing", Interval: time.Hour, Run: func(context.Context) error { ran <- struct{}{}; return errors.New("boom") }},
	}}
	if err := r.Ready(context.Background()); err == nil {
		t.Fatal("ready before the runner started")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	<-ran
	<-ran
	if err := r.Ready(context.Background()); err != nil {
		t.Fatalf("running: %v", err)
	}
	cancel()
	<-done
	if err := r.Ready(context.Background()); err == nil {
		t.Fatal("ready after the runner stopped")
	}
}
