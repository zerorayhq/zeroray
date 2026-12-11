package edge

import (
	"context"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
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
	draining bool // before the tunnel arrives, the ray answers DRAINING instead of no tunnel
}

func (w *waitingTunnels) OpenStream(context.Context, string, *tunnelv1.StreamOpen) (net.Conn, *tunnelv1.StreamOpenResult, error) {
	w.opens.Add(1)
	if !w.ready.Load() {
		if w.draining {
			return nil, &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Reject{Reject: &tunnelv1.StreamReject{Code: tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_DRAINING}}}, nil
		}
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
	return openWaitWith(t, w, nil)
}

func openWaitWith(t *testing.T, w *waitingTunnels, cfg *Config) (bool, time.Duration) {
	t.Helper()
	e := New(Options{Logger: slog.New(slog.DiscardHandler), Conn: fakes.StartEdgeAPI(t).Conn(), Tunnels: w})
	if cfg != nil {
		e.store.cur.Store(cfg)
	}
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
	for _, draining := range []bool{false, true} {
		w := &waitingTunnels{expected: true, draining: draining}
		time.AfterFunc(150*time.Millisecond, func() { w.ready.Store(true) })
		ok, d := openWait(t, w)
		if !ok || d < 100*time.Millisecond {
			t.Fatalf("draining reject %v: accepted %v after %s, want a stream once the tunnel arrived", draining, ok, d)
		}
	}
}

// TestOpenStreamGivesUpAfterTunnelWait_NFR_OPS_01: the wait is bounded.
func TestOpenStreamGivesUpAfterTunnelWait_NFR_OPS_01(t *testing.T) {
	ok, d := openWait(t, &waitingTunnels{expected: true})
	if ok || d < 350*time.Millisecond || d > 600*time.Millisecond {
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

// TestOpenStreamWaitsForMappedTunnel_NFR_OPS_01: a tunnel of the group in
// the tunnel map (another replica, or a ray moving its tunnel) is waited
// for when its ray is active and ready, degraded or draining; a disabled
// or unhealthy ray, which stays connected but takes no stream, is not.
func TestOpenStreamWaitsForMappedTunnel_NFR_OPS_01(t *testing.T) {
	mapped := func(rayState edgev1.RayState, status commonv1.ComponentStatus) *Config {
		return &Config{
			Snapshot: &edgev1.ConfigSnapshot{TunnelMap: &edgev1.TunnelMap{Entries: []*edgev1.TunnelMapEntry{{
				ReplicaId: "other", RayId: "ray", RayGroupId: "group", TunnelCount: 1, Status: status,
			}}}},
			rays: map[string]*edgev1.Ray{"ray": {RayId: "ray", State: rayState}},
		}
	}
	for _, tc := range []struct {
		name   string
		cfg    *Config
		waited bool
	}{
		{"active and draining", mapped(edgev1.RayState_RAY_STATE_ACTIVE, commonv1.ComponentStatus_COMPONENT_STATUS_DRAINING), true},
		{"active and ready", mapped(edgev1.RayState_RAY_STATE_ACTIVE, commonv1.ComponentStatus_COMPONENT_STATUS_READY), true},
		{"disabled", mapped(edgev1.RayState_RAY_STATE_DISABLED, commonv1.ComponentStatus_COMPONENT_STATUS_READY), false},
		{"unhealthy", mapped(edgev1.RayState_RAY_STATE_ACTIVE, commonv1.ComponentStatus_COMPONENT_STATUS_UNHEALTHY), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok, d := openWaitWith(t, &waitingTunnels{}, tc.cfg)
			if ok {
				t.Fatal("no tunnel ever came, yet the open succeeded")
			}
			if waited := d >= 350*time.Millisecond; waited != tc.waited {
				t.Errorf("failed after %s; waited %v, want %v", d, waited, tc.waited)
			}
		})
	}
}
