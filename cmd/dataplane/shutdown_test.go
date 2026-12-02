package main

import (
	"context"
	"errors"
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
