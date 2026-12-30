package edgeapi_test

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// TestTunnelReportsSkipUnchanged_FR_CON_03_NFR_PERF_03 proves that a
// report which changes nothing in the tunnel map (only the observation time
// and the tunnels' health times, as after every ray health message) is not
// stored again and bumps no map generation, while every report still
// reaches the component registry; a changed stream count is stored at once
// (#409, ADR-0091).
func TestTunnelReportsSkipUnchanged_FR_CON_03_NFR_PERF_03(t *testing.T) {
	ca := newCA(t)
	dp := startDataPlane(t, ca, mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}, edgelink.ALPN)
	cp := startControlPlane(t, ca, dp.addr())
	conn, _ := dp.link(t)
	<-cp.dist.Ready()
	connected := timestamppb.New(time.Now().Add(-time.Minute))
	report := func(streams uint32) *edgev1.ReportTunnelsRequest {
		return &edgev1.ReportTunnelsRequest{ObservedAt: timestamppb.Now(), Full: true, ConfigRevision: 4, Tunnels: []*edgev1.TunnelStatus{{
			TunnelId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7b", RayId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75",
			RayGroupId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74", State: edgev1.TunnelState_TUNNEL_STATE_CONNECTED,
			Status: commonv1.ComponentStatus_COMPONENT_STATUS_READY, ConnectedAt: connected,
			OpenStreams: streams, LastHealthAt: timestamppb.Now(),
		}}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	generation := func() uint64 {
		t.Helper()
		_, gen, err := store.TunnelReports(ctx, cp.pool.Pool)
		if err != nil {
			t.Fatal(err)
		}
		return gen
	}
	before := generation()
	s, err := edgev1.NewTunnelRegistryServiceClient(conn).ReportTunnels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []*edgev1.ReportTunnelsRequest{report(1), report(1), report(1), report(1), report(2)} {
		if err := s.Send(r); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond) // distinct health times
	}
	// The stream is still open: its end backdates the stored report and
	// bumps nothing, but check before it anyway.
	deadline := time.Now().Add(5 * time.Second)
	for {
		cp.states.mu.Lock()
		n := len(cp.states.reports)
		cp.states.mu.Unlock()
		if n == 5 || time.Now().After(deadline) {
			if n != 5 {
				t.Fatalf("%d of 5 reports reached the component registry", n)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := generation() - before; got != 2 {
		t.Errorf("tunnel map generation advanced by %d for 5 reports with 2 distinct maps, want 2", got)
	}
	resp, err := s.CloseAndRecv()
	if err != nil {
		t.Fatal(err)
	}
	if resp.ReportsProcessed != 5 {
		t.Errorf("reports processed %d, want 5", resp.ReportsProcessed)
	}
}
