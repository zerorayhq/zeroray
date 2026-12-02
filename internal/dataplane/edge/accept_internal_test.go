package edge

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
)

// flakyListener fails Accept with EMFILE a few times, then reports closed.
type flakyListener struct {
	fails atomic.Int32
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.fails.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", syscall.EMFILE)}
	}
	return nil, net.ErrClosed
}
func (l *flakyListener) Close() error   { return nil }
func (l *flakyListener) Addr() net.Addr { return &net.TCPAddr{} }

// TestListenersRetryTemporaryAcceptErrors covers NFR-HA-01 (#110
// follow-up from the !129 review): running out of file descriptors makes
// the peer and edge listeners back off and accept again instead of
// returning, which cmd/dataplane would treat as fatal.
func TestListenersRetryTemporaryAcceptErrors(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Run("peer", func(t *testing.T) {
		ln := &flakyListener{}
		ln.fails.Store(3)
		pl := &PeerListener{Logger: log}
		if err := pl.Serve(context.Background(), ln); err != nil {
			t.Fatalf("Serve returned %v after temporary errors, want nil at close", err)
		}
		if n := ln.fails.Load(); n >= 0 {
			t.Fatalf("Accept not retried: %d failures left", n)
		}
	})
	t.Run("edge", func(t *testing.T) {
		ln := &flakyListener{}
		ln.fails.Store(3)
		s := &LinkListener{Logger: log}
		if err := s.Serve(context.Background(), ln); err != nil {
			t.Fatalf("Serve returned %v after temporary errors, want nil at close", err)
		}
	})
	if temporaryAcceptError(net.ErrClosed) || !temporaryAcceptError(syscall.ECONNABORTED) || temporaryAcceptError(io.EOF) {
		t.Fatal("temporaryAcceptError misclassifies")
	}
}
