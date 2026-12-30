package edgeapi_test

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgeapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// TestTunnelReportsSkipUnchanged_FR_CON_03_NFR_PERF_03 proves that a
// report which changes nothing in the tunnel map (only the observation time
// and the tunnels' health times, as after every ray health message) is not
// stored again and bumps no map generation, while every report still
// reaches the component registry. A change of the open stream count alone
// also waits for the refresh (#409, ADR-0091 amendment of 2026-12-30).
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
	if got := generation() - before; got != 1 {
		t.Errorf("tunnel map generation advanced by %d for 5 reports that differ only in health times and stream counts, want 1", got)
	}
	resp, err := s.CloseAndRecv()
	if err != nil {
		t.Fatal(err)
	}
	if resp.ReportsProcessed != 5 {
		t.Errorf("reports processed %d, want 5", resp.ReportsProcessed)
	}
}

// tunnelReport is a full report with one tunnel in the given state.
func tunnelReport(state edgev1.TunnelState, streams uint32) *edgev1.ReportTunnelsRequest {
	return &edgev1.ReportTunnelsRequest{ObservedAt: timestamppb.Now(), Full: true, ConfigRevision: 4, Tunnels: []*edgev1.TunnelStatus{{
		TunnelId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7b", RayId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75",
		RayGroupId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74", State: state,
		Status: commonv1.ComponentStatus_COMPONENT_STATUS_READY, ConnectedAt: timestamppb.New(time.Unix(1_800_000_000, 0)),
		OpenStreams: streams, LastHealthAt: timestamppb.Now(),
	}}}
}

// storedReport returns the generation, the stored report of dataplane-0
// and its age by the database clock.
func storedReport(t *testing.T, ctx context.Context, cp *controlPlane) (uint64, *edgev1.ReportTunnelsRequest, time.Duration) {
	t.Helper()
	reports, gen, err := store.TunnelReports(ctx, cp.pool.Pool)
	if err != nil {
		t.Fatal(err)
	}
	var age float64
	if err := cp.pool.Pool.QueryRow(ctx, `SELECT extract(epoch FROM now() - updated_at)::float8 FROM dataplane_tunnel_reports WHERE replica_id = 'dataplane-0'`).Scan(&age); err != nil {
		return gen, nil, 0
	}
	var rep edgev1.ReportTunnelsRequest
	for _, r := range reports {
		if r.ReplicaID == "dataplane-0" {
			if err := proto.Unmarshal(r.Report, &rep); err != nil {
				t.Fatal(err)
			}
		}
	}
	return gen, &rep, time.Duration(age * float64(time.Second))
}

// TestTunnelReportStreamCountsOnRefresh_FR_CON_03_NFR_PERF_03 proves that
// a report whose only change is the open stream count is not stored within
// the refresh, and that the next store after the refresh carries the
// current count, so peer relay's load hint is at most one refresh plus one
// report interval old (ADR-0091 amendment of 2026-12-30).
func TestTunnelReportStreamCountsOnRefresh_FR_CON_03_NFR_PERF_03(t *testing.T) {
	const refresh = time.Second
	ca := newCA(t)
	dp := startDataPlane(t, ca, mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}, edgelink.ALPN)
	cp := startControlPlaneRefresh(t, ca, refresh, dp.addr())
	conn, _ := dp.link(t)
	<-cp.dist.Ready()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	before, _, _ := storedReport(t, ctx, cp)
	s, err := edgev1.NewTunnelRegistryServiceClient(conn).ReportTunnels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	waitRegistry := func(n int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			cp.states.mu.Lock()
			got := len(cp.states.reports)
			cp.states.mu.Unlock()
			if got == n {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d of %d reports reached the component registry", got, n)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	// start is before the first store and firstSeen after it, so the
	// service's refresh clock (taken at the store) lies between them.
	start := time.Now()
	var firstSeen time.Time
	for i, streams := range []uint32{1, 2, 3} {
		if err := s.Send(tunnelReport(edgev1.TunnelState_TUNNEL_STATE_CONNECTED, streams)); err != nil {
			t.Fatal(err)
		}
		waitRegistry(i + 1)
		if i == 0 {
			firstSeen = time.Now()
		}
	}
	if time.Since(start) >= refresh {
		t.Fatalf("3 reports took %s, longer than the %s refresh", time.Since(start), refresh)
	}
	gen, rep, _ := storedReport(t, ctx, cp)
	if got := gen - before; got != 1 {
		t.Errorf("3 reports differing only in stream counts within the refresh stored %d times, want 1", got)
	}
	if got := rep.GetTunnels()[0].GetOpenStreams(); got != 1 {
		t.Errorf("stored open streams %d within the refresh, want 1 (the first report)", got)
	}
	time.Sleep(refresh - time.Since(firstSeen) + 250*time.Millisecond)
	if err := s.Send(tunnelReport(edgev1.TunnelState_TUNNEL_STATE_CONNECTED, 4)); err != nil {
		t.Fatal(err)
	}
	waitRegistry(4)
	gen, rep, _ = storedReport(t, ctx, cp)
	if got := gen - before; got != 2 {
		t.Errorf("report after the refresh: %d stores in all, want 2", got)
	}
	if got := rep.GetTunnels()[0].GetOpenStreams(); got != 4 {
		t.Errorf("stored open streams %d after the refresh, want the current 4", got)
	}
	if _, err := s.CloseAndRecv(); err != nil {
		t.Fatal(err)
	}
}

// TestTunnelReportRefreshKeepsGrace_FR_CON_03_NFR_HA_02 proves that an
// unchanged report is stored again once the refresh has passed, so the
// stored row stays at most one refresh plus one report interval old, and
// that the end of the stream then backdates the row to leave the full 30 s
// grace of section 6.2 (ADR-0017 decision 4, ADR-0091). The default refresh
// keeps that worst-case age below TunnelReportMaxAge - StreamEndGrace.
func TestTunnelReportRefreshKeepsGrace_FR_CON_03_NFR_HA_02(t *testing.T) {
	const reportInterval = 10 * time.Second // section 5.5
	if worst := edgeapi.DefaultTunnelReportRefresh + reportInterval; worst >= configdist.TunnelReportMaxAge-edgeapi.StreamEndGrace {
		t.Fatalf("worst-case row age %s at stream end leaves less than the %s grace", worst, edgeapi.StreamEndGrace)
	}
	const refresh, every = 300 * time.Millisecond, 50 * time.Millisecond
	ca := newCA(t)
	dp := startDataPlane(t, ca, mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}, edgelink.ALPN)
	cp := startControlPlaneRefresh(t, ca, refresh, dp.addr())
	conn, _ := dp.link(t)
	<-cp.dist.Ready()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	before, _, _ := storedReport(t, ctx, cp)
	s, err := edgev1.NewTunnelRegistryServiceClient(conn).ReportTunnels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	sent := 0
	for time.Since(start) < 4*refresh {
		if err := s.Send(tunnelReport(edgev1.TunnelState_TUNNEL_STATE_CONNECTED, 1)); err != nil {
			t.Fatal(err)
		}
		sent++
		time.Sleep(every)
	}
	// Every report reached the registry; wait for the last one, then
	// check the stored row while the stream is open.
	deadline := time.Now().Add(5 * time.Second)
	for {
		cp.states.mu.Lock()
		n := len(cp.states.reports)
		cp.states.mu.Unlock()
		if n == sent {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d reports reached the component registry", n, sent)
		}
		time.Sleep(10 * time.Millisecond)
	}
	gen, _, age := storedReport(t, ctx, cp)
	if stores := gen - before; stores < 3 || stores > 6 {
		t.Errorf("%d identical reports over %s stored %d times, want one per %s refresh (3 to 6)", sent, 4*refresh, stores, refresh)
	}
	if limit := refresh + every + 200*time.Millisecond; age > limit {
		t.Errorf("stored row is %s old with the stream open, want at most %s", age, limit)
	}
	if _, err := s.CloseAndRecv(); err != nil {
		t.Fatal(err)
	}
	// The expiry runs after the response: wait for the backdated row.
	backdated := configdist.TunnelReportMaxAge - edgeapi.StreamEndGrace
	deadline = time.Now().Add(5 * time.Second)
	for {
		_, _, age = storedReport(t, ctx, cp)
		if age >= backdated-time.Second {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("row %s old after the stream ended, want backdated to %s", age, backdated)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if left := configdist.TunnelReportMaxAge - age; left < edgeapi.StreamEndGrace-time.Second {
		t.Errorf("tunnels stay %s after the stream ended, want the %s grace", left, edgeapi.StreamEndGrace)
	}
}

// TestTunnelReportDrainingStoredAtOnce_FR_CON_03 proves that a tunnel that
// starts draining is stored at once, within the refresh, so the tunnel map
// stops routing new streams to it without waiting for a refresh (section
// 5.4, ADR-0091); the component registry receives every report.
func TestTunnelReportDrainingStoredAtOnce_FR_CON_03(t *testing.T) {
	ca := newCA(t)
	dp := startDataPlane(t, ca, mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}, edgelink.ALPN)
	cp := startControlPlaneRefresh(t, ca, time.Hour, dp.addr())
	conn, _ := dp.link(t)
	<-cp.dist.Ready()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	before, _, _ := storedReport(t, ctx, cp)
	s, err := edgev1.NewTunnelRegistryServiceClient(conn).ReportTunnels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []*edgev1.ReportTunnelsRequest{
		tunnelReport(edgev1.TunnelState_TUNNEL_STATE_CONNECTED, 1),
		tunnelReport(edgev1.TunnelState_TUNNEL_STATE_CONNECTED, 1),
		tunnelReport(edgev1.TunnelState_TUNNEL_STATE_DRAINING, 1),
	} {
		if err := s.Send(r); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		gen, rep, _ := storedReport(t, ctx, cp)
		if gen-before == 2 && rep != nil && len(rep.Tunnels) == 1 && rep.Tunnels[0].State == edgev1.TunnelState_TUNNEL_STATE_DRAINING {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("generation advanced by %d, stored report %v; want 2 and the tunnel draining", gen-before, rep)
		}
		time.Sleep(20 * time.Millisecond)
	}
	resp, err := s.CloseAndRecv()
	if err != nil {
		t.Fatal(err)
	}
	if resp.ReportsProcessed != 3 {
		t.Errorf("reports processed %d, want 3", resp.ReportsProcessed)
	}
	cp.states.mu.Lock()
	defer cp.states.mu.Unlock()
	if n := len(cp.states.reports); n != 3 {
		t.Errorf("%d of 3 reports reached the component registry", n)
	}
}
