package edge

import (
	"context"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
)

// waitingTunnels is a tunnel server whose tunnel arrives after a while
// (a ray moving its tunnel during a rolling update).
type waitingTunnels struct {
	NoTunnels
	ready    atomic.Bool
	expected bool
	stopping atomic.Bool
	opens    atomic.Int32
}

func (w *waitingTunnels) OpenStream(context.Context, string, *tunnelv1.StreamOpen) (net.Conn, *tunnelv1.StreamOpenResult, error) {
	w.opens.Add(1)
	if !w.ready.Load() {
		return nil, nil, ErrNoTunnel
	}
	c, s := net.Pipe()
	_ = s.Close()
	return c, &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Accept{Accept: &tunnelv1.StreamAccept{RayId: "ray"}}}, nil
}
func (w *waitingTunnels) TunnelExpected(string) bool { return w.expected }
func (w *waitingTunnels) TunnelWait() time.Duration  { return 400 * time.Millisecond }
func (w *waitingTunnels) Stopping() bool             { return w.stopping.Load() }

func openWait(t *testing.T, w *waitingTunnels) (bool, time.Duration) {
	t.Helper()
	e := New(Options{Logger: slog.New(slog.DiscardHandler), Conn: fakes.StartEdgeAPI(t).Conn(), Tunnels: w})
	start := time.Now()
	c, res, err := e.tunnels.OpenStream(t.Context(), "group", &tunnelv1.StreamOpen{RequestId: "req"})
	if c != nil {
		_ = c.Close()
	}
	return err == nil && res.GetAccept() != nil, time.Since(start)
}

// TestOpenStreamWaitsForExpectedTunnel_NFR_OPS_01: a request that finds
// no tunnel while one is expected waits for it instead of failing.
func TestOpenStreamWaitsForExpectedTunnel_NFR_OPS_01(t *testing.T) {
	w := &waitingTunnels{expected: true}
	time.AfterFunc(150*time.Millisecond, func() { w.ready.Store(true) })
	ok, d := openWait(t, w)
	if !ok || d < 100*time.Millisecond {
		t.Fatalf("accepted %v after %s, want a stream once the tunnel arrived", ok, d)
	}
}

// TestOpenStreamGivesUpAfterTunnelWait_NFR_OPS_01: the wait is bounded.
func TestOpenStreamGivesUpAfterTunnelWait_NFR_OPS_01(t *testing.T) {
	ok, d := openWait(t, &waitingTunnels{expected: true})
	if ok || d < 350*time.Millisecond || d > 2*time.Second {
		t.Fatalf("accepted %v after %s, want a failure after about the 400 ms TunnelWait", ok, d)
	}
}

// TestOpenStreamNoWaitWithoutExpectedTunnel_NFR_OPS_01: an application
// whose ray group had no tunnel recently, on no replica, fails at once,
// and so does every request on a stopping replica.
func TestOpenStreamNoWaitWithoutExpectedTunnel_NFR_OPS_01(t *testing.T) {
	w := &waitingTunnels{}
	if ok, d := openWait(t, w); ok || d > 100*time.Millisecond || w.opens.Load() != 1 {
		t.Fatalf("offline group: accepted %v after %s, %d opens; want one failed open at once", ok, d, w.opens.Load())
	}
	s := &waitingTunnels{expected: true}
	s.stopping.Store(true)
	if ok, d := openWait(t, s); ok || d > 100*time.Millisecond {
		t.Fatalf("stopping replica: accepted %v after %s, want a failure at once", ok, d)
	}
}
