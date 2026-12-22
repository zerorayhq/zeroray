package observability

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestConcurrentTunnelReports_FR_ADM_04 sends the tunnel reports of several
// data plane replicas at once, each listing the same rays in its own order,
// together with component state reports of those rays. Rows written in
// report order deadlocked (40P01, #289); every report must succeed.
func TestConcurrentTunnelReports_FR_ADM_04(t *testing.T) {
	c := startCluster(t)
	e := c.newEnv(t)
	ctx := t.Context()

	const replicas, rays, rounds = 4, 12, 15
	group := uuid.NewString()
	rayIDs := make([]string, rays)
	for i := range rayIDs {
		rayIDs[i] = uuid.NewString()
	}
	report := func(replica string, round int, rng *rand.Rand) *edgev1.ReportTunnelsRequest {
		req := &edgev1.ReportTunnelsRequest{ObservedAt: timestamppb.New(e.clock.Now()), Full: true, ConfigRevision: 1}
		for _, i := range rng.Perm(rays) {
			req.Tunnels = append(req.Tunnels, &edgev1.TunnelStatus{
				TunnelId: fmt.Sprintf("%s-%d-%d", replica, i, round), RayId: rayIDs[i], RayGroupId: group,
				State: edgev1.TunnelState_TUNNEL_STATE_CONNECTED, RayVersion: "1.0.0",
				Status: commonv1.ComponentStatus_COMPONENT_STATUS_READY, RayConfigRevision: uint64(round + 1),
				ConnectedAt: timestamppb.New(start),
			})
		}
		return req
	}
	states := func(rng *rand.Rand) []*edgev1.ComponentState {
		var out []*edgev1.ComponentState
		for _, i := range rng.Perm(rays) {
			out = append(out, &edgev1.ComponentState{Kind: edgev1.ComponentKind_COMPONENT_KIND_RAY, ComponentId: rayIDs[i],
				Version: "1.0.0", Status: commonv1.ComponentStatus_COMPONENT_STATUS_READY})
		}
		return out
	}

	var wg sync.WaitGroup
	errs := make(chan error, replicas*rounds*2)
	for r := range replicas {
		wg.Add(2)
		go func() {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(uint64(r), 1))
			replica := fmt.Sprintf("dataplane-%d", r)
			for round := range rounds {
				if err := e.svc.ReportTunnels(ctx, replica, report(replica, round, rng)); err != nil {
					errs <- fmt.Errorf("%s round %d: %w", replica, round, err)
				}
			}
		}()
		go func() {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(uint64(r), 2))
			for round := range rounds {
				if err := e.svc.ReportComponentState(ctx, states(rng)); err != nil {
					errs <- fmt.Errorf("component states %d/%d: %w", r, round, err)
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	var n int
	if err := e.owner.QueryRow(context.Background(), `SELECT count(*) FROM components WHERE kind = 'ray' AND config_revision = $1`, rounds).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != rays {
		t.Errorf("%d of %d rays carry the last reported revision %d", n, rays, rounds)
	}
}
