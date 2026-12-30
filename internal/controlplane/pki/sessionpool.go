package pki

import (
	"errors"
	"runtime"
	"slices"
	"sync"
	"time"
)

// Bounds of the default PKCS#11 session pool size (ADR-0092).
const (
	minPKCS11Sessions = 2
	maxPKCS11Sessions = 8
)

// Waits after a failed session open (ADR-0092 decision 3, like the envelope
// provider's reopen backoff of #145): while the wait runs, get lends only
// sessions that are already open and, with none open, fails at once with
// the last error instead of asking the token again.
const (
	minOpenRetryWait = time.Second
	maxOpenRetryWait = time.Minute
)

// errPoolClosed is returned by a session pool after Close.
var errPoolClosed = errors.New("pki: key store closed")

// DefaultPKCS11Sessions is the number of PKCS#11 sessions a token key store
// signs over when no size is configured: GOMAXPROCS, bounded to 2..8
// (ADR-0092). Signing in SoftHSM2 is CPU bound, so more sessions than CPUs
// add nothing; the upper bound keeps the share of a network HSM partition's
// session limit small per control plane replica.
func DefaultPKCS11Sessions() int {
	return clampSessions(runtime.GOMAXPROCS(0))
}

func clampSessions(n int) int {
	return min(max(n, minPKCS11Sessions), maxPKCS11Sessions)
}

// sessionPool lends at most size sessions at a time. Sessions are opened on
// demand, kept idle after use and closed by Close. It is generic so its
// logic is tested without a PKCS#11 module.
type sessionPool[H comparable] struct {
	openFn  func() (H, error)
	closeFn func(H)
	size    int
	now     func() time.Time

	mu     sync.Mutex
	cond   *sync.Cond
	idle   []H
	open   int // sessions opened and not yet closed, idle or lent
	closed bool
	// After a failed open no further session is opened before retryAt;
	// openErr is that failure and retryWait the current backoff.
	openErr   error
	retryAt   time.Time
	retryWait time.Duration
}

func newSessionPool[H comparable](size int, open func() (H, error), closeFn func(H)) *sessionPool[H] {
	if size < 1 {
		size = 1
	}
	p := &sessionPool[H]{openFn: open, closeFn: closeFn, size: size, now: time.Now}
	p.cond = sync.NewCond(&p.mu)
	return p
}

// get lends an idle session, opens a new one while fewer than size are
// open, or waits for one to be returned. A failed open (for example the
// token's session limit was reached, or the token is unreachable) starts a
// backoff of 1 s, doubling up to 1 min: until it ends, get opens nothing,
// waits for a lent session if one is open and otherwise returns the failure
// at once. So a burst never hammers a token that refuses sessions, and only
// one caller at a time asks it again once the backoff ends.
func (p *sessionPool[H]) get() (H, error) {
	var zero H
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		if p.closed {
			return zero, errPoolClosed
		}
		if n := len(p.idle); n > 0 {
			h := p.idle[n-1]
			p.idle = p.idle[:n-1]
			return h, nil
		}
		backingOff := p.openErr != nil && p.now().Before(p.retryAt)
		if p.open < p.size && !backingOff {
			p.open++
			// Hold off other openers until this attempt is known.
			p.retryAt = p.now().Add(maxOpenRetryWait)
			if p.openErr == nil {
				p.openErr = errOpenPending
			}
			p.mu.Unlock()
			h, err := p.openFn()
			p.mu.Lock()
			if err == nil {
				p.openErr, p.retryAt, p.retryWait = nil, time.Time{}, 0
				p.cond.Broadcast()
				if p.closed {
					p.open--
					p.closeFn(h)
					return zero, errPoolClosed
				}
				return h, nil
			}
			p.open--
			p.retryWait = min(max(2*p.retryWait, minOpenRetryWait), maxOpenRetryWait)
			p.openErr, p.retryAt = err, p.now().Add(p.retryWait)
			p.cond.Broadcast()
			if p.open == 0 {
				return zero, err
			}
		} else if p.open == 0 {
			// Backing off with nothing open: fail fast. An open in
			// flight (errOpenPending) counts as open, so this is a
			// failure reported by the token.
			return zero, p.openErr
		}
		p.cond.Wait()
	}
}

// errOpenPending marks a session open in progress; it is never returned
// (an open in flight keeps p.open above zero).
var errOpenPending = errors.New("pki: PKCS#11 session open in progress")

// put returns a healthy session. A handle that is already idle is not
// added again, so a stale holder can never make the pool lend one session
// twice.
func (p *sessionPool[H]) put(h H) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.closed:
		p.open--
		p.closeFn(h)
	case slices.Contains(p.idle, h):
	default:
		p.idle = append(p.idle, h)
	}
	p.cond.Broadcast()
}

// discard closes a session that failed and every idle one, which a token
// reset or removal has invalidated as well, so the next get opens a fresh
// session.
func (p *sessionPool[H]) discard(h H) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closeFn(h)
	p.open--
	for _, i := range p.idle {
		p.closeFn(i)
		p.open--
	}
	p.idle = nil
	p.cond.Broadcast()
}

// close closes the idle sessions, refuses new loans and waits until every
// lent session is back, so the caller may finalize the module afterwards.
func (p *sessionPool[H]) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, h := range p.idle {
		p.closeFn(h)
		p.open--
	}
	p.idle = nil
	p.cond.Broadcast()
	for p.open > 0 {
		p.cond.Wait()
	}
}
