package edge

import (
	"context"
	"net"
	"time"
)

// SetClock freezes the edge's rate limiter clock in tests, so rate limit
// tests do not depend on how fast the runner is.
func (e *Edge) SetClock(now func() time.Time) { e.now = now }

// Dial opens one stream with the grant, as a proxied request does when it
// needs a new connection.
func (g *Grant) Dial(ctx context.Context) (net.Conn, error) { return g.e.dial(ctx) }

// SetProxyHeaderTimeout shortens the PROXY header deadline in tests.
func (e *Edge) SetProxyHeaderTimeout(d time.Duration) { e.proxyTimeout.Store(int64(d)) }
