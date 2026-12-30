package pki

import (
	"errors"
	"runtime"
	"sync"
)

// Bounds of the default PKCS#11 session pool size (ADR-0092).
const (
	minPKCS11Sessions = 2
	maxPKCS11Sessions = 8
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

	mu     sync.Mutex
	cond   *sync.Cond
	idle   []H
	open   int // sessions opened and not yet closed, idle or lent
	closed bool
}

func newSessionPool[H comparable](size int, open func() (H, error), closeFn func(H)) *sessionPool[H] {
	if size < 1 {
		size = 1
	}
	p := &sessionPool[H]{openFn: open, closeFn: closeFn, size: size}
	p.cond = sync.NewCond(&p.mu)
	return p
}

// get lends an idle session, opens a new one while fewer than size are
// open, or waits for one to be returned. When opening fails it waits for a
// lent session if there is one (for example a token's session limit was
// reached) and returns the error only when no session is open at all.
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
		if p.open < p.size {
			p.open++
			p.mu.Unlock()
			h, err := p.openFn()
			p.mu.Lock()
			if err == nil {
				if p.closed {
					p.open--
					p.closeFn(h)
					p.cond.Broadcast()
					return zero, errPoolClosed
				}
				return h, nil
			}
			p.open--
			p.cond.Broadcast()
			if p.open == 0 {
				return zero, err
			}
		}
		p.cond.Wait()
	}
}

// put returns a healthy session.
func (p *sessionPool[H]) put(h H) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		p.open--
		p.closeFn(h)
	} else {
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
