package identity

import (
	"sync"
	"time"
)

// rateLimiter is a fixed-window counter per key (client IP), per replica
// (section 8.3: rate limits on login start and callback). It keeps at most
// maxKeys windows so a flood of source addresses cannot exhaust memory.
type rateLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	now    func() time.Time
	counts map[string]*rateWindow
}

type rateWindow struct {
	start time.Time
	n     int
}

const maxRateKeys = 100_000

func newRateLimiter(limit int, window time.Duration, now func() time.Time) *rateLimiter {
	return &rateLimiter{limit: limit, window: window, now: now, counts: map[string]*rateWindow{}}
}

// limited reports whether key has used up its window, without counting.
func (l *rateLimiter) limited(key string) bool {
	if l.limit <= 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.counts[key]
	return ok && l.now().Sub(w.start) < l.window && w.n >= l.limit
}

// allow counts one event for key and reports whether it is within the limit.
func (l *rateLimiter) allow(key string) bool {
	if l.limit <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	w, ok := l.counts[key]
	if !ok || now.Sub(w.start) >= l.window {
		if !ok && len(l.counts) >= maxRateKeys {
			for k, v := range l.counts {
				if now.Sub(v.start) >= l.window {
					delete(l.counts, k)
				}
			}
			if len(l.counts) >= maxRateKeys {
				return false
			}
		}
		l.counts[key] = &rateWindow{start: now, n: 1}
		return true
	}
	w.n++
	return w.n <= l.limit
}
