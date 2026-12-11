package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// closeRecorder is a LinkCloser that records when the links were first
// closed and releases a component waiting for that.
type closeRecorder struct {
	once   sync.Once
	at     time.Time
	closed chan struct{}
}

func (c *closeRecorder) CloseAll() {
	c.once.Do(func() {
		c.at = time.Now()
		close(c.closed)
	})
}

// TestShutdownGraceCountsFromSignal covers FR-AUD-01 and the pod
// termination grace: with a component that hangs until the links close and
// an observability server still busy with a connection, the forced link
// close happens within the grace measured from the signal, not after the
// observability server's shutdown. With the old ordering (shutdown after
// runApp returned) the close would come only after the busy period.
func TestShutdownGraceCountsFromSignal(t *testing.T) {
	const (
		grace = 200 * time.Millisecond
		busy  = 2 * time.Second // the observability server drains a slow connection
	)
	ctx, cancel := context.WithCancel(context.Background())
	compCtx, compCancel := context.WithCancel(context.Background())
	defer compCancel()
	links := &closeRecorder{closed: make(chan struct{})}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); <-compCtx.Done() }() // a well-behaved component
	go func() { defer wg.Done(); <-links.closed }()   // ignores its context until the links close

	runApp := func() error {
		<-ctx.Done()
		time.Sleep(busy)
		return nil
	}
	signal := time.Now()
	cancel()
	done := make(chan error, 1)
	go func() {
		done <- runWithShutdown(ctx, cancel, runApp, func() { edge.Shutdown(compCancel, wg.Wait, links, grace) })
	}()
	select {
	case <-links.closed:
	case <-time.After(busy):
		t.Fatal("links not closed before the observability server finished: the grace does not count from the signal")
	}
	if d := links.at.Sub(signal); d < grace || d > grace+500*time.Millisecond {
		t.Fatalf("links closed %v after the signal, want about the %v grace", d, grace)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestShutdownAfterRunAppReturns covers a runApp that returns on its own
// (a listen error) before any signal: the components are still stopped.
func TestShutdownAfterRunAppReturns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := false
	err := runWithShutdown(ctx, cancel, func() error { return context.Canceled }, func() { stopped = true })
	if !errors.Is(err, context.Canceled) || !stopped {
		t.Fatalf("err %v, stopped %v", err, stopped)
	}
}

// TestDelayStop_NFR_OPS_01 covers server.shutdown_delay: at the signal the
// replica turns not ready at once, and its components stop only after the
// delay, while Kubernetes takes it out of the Service endpoints.
func TestDelayStop_NFR_OPS_01(t *testing.T) {
	const delay = 300 * time.Millisecond
	type key struct{}
	parent, signal := context.WithCancel(context.WithValue(context.Background(), key{}, "v"))
	defer signal()
	drained := make(chan time.Time, 1)
	ctx, release := delayStop(parent, delay, func() { drained <- time.Now() }, slog.New(slog.DiscardHandler))
	defer release()
	if ctx.Value(key{}) != "v" {
		t.Error("delayStop dropped the context's values")
	}
	start := time.Now()
	signal()
	select {
	case at := <-drained:
		if d := at.Sub(start); d > 100*time.Millisecond {
			t.Errorf("not ready %s after the signal, want at once", d)
		}
	case <-time.After(time.Second):
		t.Fatal("draining not called")
	}
	if ctx.Err() != nil {
		t.Fatal("components stopped before the delay")
	}
	<-ctx.Done()
	if d := time.Since(start); d < delay || d > delay+500*time.Millisecond {
		t.Errorf("components stopped %s after the signal, want about the %s delay", d, delay)
	}

	// Without a delay the context is the parent itself.
	p2, c2 := context.WithCancel(context.Background())
	defer c2()
	if got, _ := delayStop(p2, 0, func() { t.Error("draining called without a delay") }, nil); got != p2 {
		t.Error("delay 0 should return the parent context")
	}
}
