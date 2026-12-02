package edge

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"syscall"
	"time"
)

// acceptBackoff tells temporary Accept errors (out of file descriptors,
// an aborted connection) from fatal ones, and sleeps before the next
// Accept with a growing delay, like net/http. A listener that returned on
// EMFILE would stop the process, since cmd/dataplane treats a failing
// listener as fatal.
type acceptBackoff struct {
	delay time.Duration
}

const (
	acceptBackoffMin = 5 * time.Millisecond
	acceptBackoffMax = time.Second
)

// retry reports whether err is temporary; it then waits (or returns
// false when ctx ends while waiting). ok resets the delay after a
// successful Accept.
func (b *acceptBackoff) retry(ctx context.Context, err error, log *slog.Logger, listener string) bool {
	if !temporaryAcceptError(err) {
		return false
	}
	if b.delay == 0 {
		b.delay = acceptBackoffMin
	} else {
		b.delay = min(2*b.delay, acceptBackoffMax)
	}
	if log != nil {
		log.Warn("accept failed; retrying", "listener", listener, "delay", b.delay.String(), "error", err)
	}
	t := time.NewTimer(b.delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (b *acceptBackoff) ok() { b.delay = 0 }

func temporaryAcceptError(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.ENOMEM) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	var ne interface{ Timeout() bool }
	return errors.As(err, &ne) && ne.Timeout()
}
