package pki

import (
	"math"
	"sync"
	"time"
)

// lockoutWindow is the shortest interval between two system.lockout events
// of one key, and the window in which failed attempts are counted for the
// attempts detail (audit-cef-mapping.md section 3). It matches the data
// plane's window for /enroll and /renew.
const lockoutWindow = time.Minute

// ipLimiter is a token bucket per client IP for enroll and join attempts
// (section 8.3). It is per control plane replica; with N replicas an
// attacker gets at most N times the rate, which the data plane's own limit
// bounds further.
type ipLimiter struct {
	mu      sync.Mutex
	every   time.Duration
	burst   int
	now     func() time.Time
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
	// windowStart and failures count the failed attempts of the key in the
	// current lockoutWindow, refusals of the limiter included.
	windowStart time.Time
	failures    int
	// lockedUntil is when the next refusal may start a new lockout
	// (lockoutWindow after the last one).
	lockedUntil time.Time
}

// refusal describes a request the limiter refused.
type refusal struct {
	// lockStart is set on the first refusal of a lockout window: the one
	// to audit as system.lockout.
	lockStart bool
	// retryAfter is the whole seconds until a token is available, at
	// least 1.
	retryAfter int
	// failures is the failed attempts of the key in the current window,
	// this refusal included.
	failures int
}

func newIPLimiter(every time.Duration, burst int, now func() time.Time) *ipLimiter {
	return &ipLimiter{every: every, burst: burst, now: now, buckets: map[string]*bucket{}}
}

// allow takes one token for key. An empty key shares one bucket.
func (l *ipLimiter) allow(key string) bool {
	ok, _ := l.take(key)
	return ok
}

// take takes one token for key. When none is available it counts the
// refusal as a failed attempt and describes it.
func (l *ipLimiter) take(key string) (bool, refusal) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.bucketLocked(key, now)
	b.tokens += float64(now.Sub(b.last)) / float64(l.every)
	if b.tokens > float64(l.burst) {
		b.tokens = float64(l.burst)
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, refusal{}
	}
	b.failures++
	r := refusal{
		retryAfter: max(1, int(math.Ceil((1-b.tokens)*l.every.Seconds()))),
		failures:   b.failures,
	}
	if !now.Before(b.lockedUntil) {
		b.lockedUntil = now.Add(lockoutWindow)
		r.lockStart = true
	}
	return false, r
}

// fail counts a failed attempt of key that the limiter allowed.
func (l *ipLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.bucketLocked(key, l.now()).failures++
}

// bucketLocked returns the bucket of key with its failure window current,
// creating it full. l.mu is held.
func (l *ipLimiter) bucketLocked(key string, now time.Time) *bucket {
	if len(l.buckets) > 10000 {
		for k, b := range l.buckets {
			if now.Sub(b.last) > time.Duration(l.burst)*l.every && !now.Before(b.lockedUntil) {
				delete(l.buckets, k)
			}
		}
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: float64(l.burst), last: now, windowStart: now}
		l.buckets[key] = b
	}
	if now.Sub(b.windowStart) >= lockoutWindow {
		b.windowStart, b.failures = now, 0
	}
	return b
}
