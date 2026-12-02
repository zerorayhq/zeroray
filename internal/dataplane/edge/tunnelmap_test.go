package edge_test

import (
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestTunnelMapUpdateDoesNotReapplyConfiguration covers section 6.2 and
// issue #64: a delta that only replaces the tunnel map keeps the revision
// and must not hand the snapshot to the tunnel server again (which would
// report its tunnels, bump the map generation and start the next delta);
// the new map is still visible for peer relay, and a new revision is
// applied once.
func TestTunnelMapUpdateDoesNotReapplyConfiguration(t *testing.T) {
	h := newHarness(t)
	waitFor(t, 5*time.Second, func() bool { return h.tunnels.applies.Load() == 1 })
	rev := h.edge.Store().Revision()
	for gen := uint64(2); gen <= 4; gen++ {
		h.config <- &edgev1.WatchConfigResponse{Revision: rev, Update: &edgev1.WatchConfigResponse_Delta{Delta: &edgev1.ConfigDelta{
			Changes: []*edgev1.ConfigChange{{Change: &edgev1.ConfigChange_ReplaceTunnelMap{ReplaceTunnelMap: &edgev1.TunnelMap{Generation: gen}}}},
		}}}
	}
	waitFor(t, 5*time.Second, func() bool {
		return h.edge.Store().Load().Snapshot.GetTunnelMap().GetGeneration() == 4
	})
	if n := h.tunnels.applies.Load(); n != 1 {
		t.Fatalf("tunnel server got %d configurations after tunnel map updates, want 1", n)
	}
	h.config <- &edgev1.WatchConfigResponse{Revision: rev + 1, Update: &edgev1.WatchConfigResponse_Delta{Delta: &edgev1.ConfigDelta{}}}
	waitFor(t, 5*time.Second, func() bool { return h.tunnels.applies.Load() == 2 })
	time.Sleep(50 * time.Millisecond)
	if n := h.tunnels.applies.Load(); n != 2 {
		t.Fatalf("tunnel server got %d configurations after a new revision, want 2", n)
	}
}
