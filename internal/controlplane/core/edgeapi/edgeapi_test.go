package edgeapi_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/contracts/contracttest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgeapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/hostkeys"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// dataPlane is a fake data plane replica: the TLS server of the edge link
// and the gRPC client over each accepted link (ADR-0003 decision 2).
type dataPlane struct {
	t     *testing.T
	lis   net.Listener
	links chan *grpc.ClientConn
	raw   chan net.Conn
	fails chan error
}

func startDataPlane(t *testing.T, ca *mtlstest.CA, id mtls.ID, alpn string) *dataPlane {
	t.Helper()
	cert := ca.Issue(t, mtlstest.Options{URIs: []*url.URL{id.URL()}, Server: true, Client: true})
	cfg, err := mtls.MutualServerConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil },
		ca.Pool, mtls.AllowRoles(mtls.RoleControlPlane))
	if err != nil {
		t.Fatal(err)
	}
	cfg.NextProtos = []string{alpn}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dp := &dataPlane{t: t, lis: lis, links: make(chan *grpc.ClientConn, 8), raw: make(chan net.Conn, 8), fails: make(chan error, 8)}
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			tc := tls.Server(c, cfg)
			if err := tc.Handshake(); err != nil {
				dp.fails <- err
				_ = c.Close()
				continue
			}
			var once sync.Once
			cc, err := grpc.NewClient("passthrough:///edge-link",
				grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
					var out net.Conn
					once.Do(func() { out = tc })
					if out == nil {
						return nil, errors.New("link used")
					}
					return out, nil
				}),
				grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				dp.fails <- err
				continue
			}
			t.Cleanup(func() { _ = cc.Close() })
			dp.raw <- tc
			dp.links <- cc
		}
	}()
	t.Cleanup(func() { _ = lis.Close() })
	return dp
}

func (dp *dataPlane) addr() string { return dp.lis.Addr().String() }

func (dp *dataPlane) link(t *testing.T) (*grpc.ClientConn, net.Conn) {
	t.Helper()
	select {
	case cc := <-dp.links:
		return cc, <-dp.raw
	case err := <-dp.fails:
		t.Fatalf("link failed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no edge link within 5 seconds")
	}
	return nil, nil
}

type controlPlane struct {
	pool   *store.Store
	dialer *edgelink.Dialer
	dist   *configdist.Distributor
	states *recordingStates
	audit  chan struct{}
	keys   *recordingHostKeys
}

// recordingHostKeys records the host key reports handed to it.
type recordingHostKeys struct {
	mu      sync.Mutex
	rays    []string
	reports []*edgev1.SshHostKeyReport
}

func (r *recordingHostKeys) Report(_ context.Context, rayID string, rep *edgev1.SshHostKeyReport) hostkeys.Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rays = append(r.rays, rayID)
	r.reports = append(r.reports, rep)
	return hostkeys.Dropped
}

type recordingStates struct {
	mu      sync.Mutex
	states  []*edgev1.ComponentState
	reports []*edgev1.ReportTunnelsRequest
}

func (r *recordingStates) ReportComponentState(_ context.Context, s []*edgev1.ComponentState) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states = append(r.states, s...)
	return nil
}

func (r *recordingStates) ReportTunnels(_ context.Context, _ string, rep *edgev1.ReportTunnelsRequest) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reports = append(r.reports, rep)
	return nil
}

var _ contracts.ComponentStateSink = (*recordingStates)(nil)

// startControlPlane runs the edge link dialer and the Edge API server of
// one control plane replica against targets.
func startControlPlane(t *testing.T, ca *mtlstest.CA, targets ...string) *controlPlane {
	t.Helper()
	return startControlPlaneRefresh(t, ca, 0, targets...)
}

// startControlPlaneRefresh starts a control plane whose tunnel registry
// stores unchanged reports again after refresh (0: the default).
func startControlPlaneRefresh(t *testing.T, ca *mtlstest.CA, refresh time.Duration, targets ...string) *controlPlane {
	t.Helper()
	pool := coretest.StartDB(t)
	st := store.New(pool)
	srv := &adminapi.Server{Store: st, BaseDomain: "access.example.com"}
	d := configdist.NewDistributor(&configdist.Builder{Store: st, BaseDomain: "access.example.com", Settings: srv.GetSettingsValue}, pool, nil)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	wg.Add(1)
	go func() { defer wg.Done(); _ = d.Run(ctx) }()

	cert := ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}.URL()}, Client: true, Server: true})
	cfg, err := mtls.MutualClientConfig(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil },
		ca.Pool, mtls.AllowRoles(mtls.RoleDataPlane))
	if err != nil {
		t.Fatal(err)
	}
	cp := &controlPlane{pool: st, dist: d, states: &recordingStates{}, audit: make(chan struct{}, 16), keys: &recordingHostKeys{}}
	lis := edgelink.NewListener()
	gs := grpc.NewServer(edgelink.ServerOptions()...)
	edgeapi.Register(gs, &configdist.ConfigService{D: d},
		&edgeapi.TelemetryService{Store: st, States: cp.states, Persisted: func() { cp.audit <- struct{}{} }, HostKeys: cp.keys},
		&edgeapi.TunnelRegistryService{Store: st, Replica: "cp-0", States: cp.states, Changed: func() { d.Trigger(false) }, ReportRefresh: refresh},
		contracts.EdgeImplementations{AccessRequests: stubAccessRequests{}})
	wg.Add(1)
	go func() { defer wg.Done(); _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	cp.dialer = &edgelink.Dialer{Targets: targets, TLS: cfg, Listener: lis, ResolveInterval: 200 * time.Millisecond}
	wg.Add(1)
	go func() { defer wg.Done(); _ = cp.dialer.Run(ctx) }()
	return cp
}

func newCA(t *testing.T) *mtlstest.CA { return mtlstest.NewCA(t, "zeroray test CA") }

// TestEdgeAPIContractOverLink runs the Edge API contract suite over the
// reversed edge link for the WS1 services (WS1 acceptance criterion,
// section 6.2, ADR-0003). The services of WS2, WS3, WS9 and WS11 run their
// own suites.
func TestEdgeAPIContractOverLink(t *testing.T) {
	ca := newCA(t)
	dp := startDataPlane(t, ca, mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}, edgelink.ALPN)
	cp := startControlPlane(t, ca, dp.addr())
	conn, _ := dp.link(t)
	<-cp.dist.Ready()
	contracttest.RunEdge(t, contracttest.EdgeTarget{
		Conn: conn,
		Skip: hostedMethods(),
		RequireOK: []string{
			edgev1.ConfigService_WatchConfig_FullMethodName,
			edgev1.TelemetryService_ReportEvents_FullMethodName,
			edgev1.TunnelRegistryService_ReportTunnels_FullMethodName,
		},
	})
	if len(cp.audit) == 0 {
		t.Error("no audit events persisted")
	}
	// WS3's AccessRequestService is served over the edge link when plugged
	// in (priority L, FR-POL-09, ADR-0069).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := edgev1.NewAccessRequestServiceClient(conn).ListRequestableApplications(ctx,
		&edgev1.ListRequestableApplicationsRequest{SessionToken: "token"}); err != nil {
		t.Errorf("AccessRequestService over the edge link: %v", err)
	}
	cp.states.mu.Lock()
	defer cp.states.mu.Unlock()
	if len(cp.states.states) == 0 || len(cp.states.reports) == 0 {
		t.Errorf("component state %d, tunnel reports %d forwarded", len(cp.states.states), len(cp.states.reports))
	}
}

func hostedMethods() []string {
	return []string{
		edgev1.AuthService_StartLogin_FullMethodName,
		edgev1.AuthService_CompleteLogin_FullMethodName,
		edgev1.AuthService_GetSession_FullMethodName,
		edgev1.AuthService_Logout_FullMethodName,
		edgev1.AccessService_Authorize_FullMethodName,
		edgev1.AccessService_RenewGrant_FullMethodName,
		edgev1.AccessService_ListApplications_FullMethodName,
		edgev1.AccessService_WatchRevocations_FullMethodName,
		edgev1.EnrollmentService_Enroll_FullMethodName,
		edgev1.EnrollmentService_RenewCertificate_FullMethodName,
		edgev1.EnrollmentService_RenewDataplaneCertificate_FullMethodName,
		edgev1.RecordingService_OpenRecording_FullMethodName,
		edgev1.RecordingService_WriteChunks_FullMethodName,
		edgev1.RecordingService_CloseRecording_FullMethodName,
		// WS3, priority L (ADR-0069).
		edgev1.AccessRequestService_ListRequestableApplications_FullMethodName,
		edgev1.AccessRequestService_CreateAccessRequest_FullMethodName,
		edgev1.AccessRequestService_ListAccessRequests_FullMethodName,
		edgev1.AccessRequestService_CancelAccessRequest_FullMethodName,
	}
}

// TestEdgeLinkRefusesUnpinnedPeer proves that the control plane refuses a
// peer that does not present a data plane identity, or does not speak the
// edge link protocol (section 6.2, NFR-SEC-05, ADR-0003).
func TestEdgeLinkRefusesUnpinnedPeer(t *testing.T) {
	ca := newCA(t)
	impostor := startDataPlane(t, ca, mtls.ID{Role: mtls.RoleRay, Name: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75"}, edgelink.ALPN)
	wrongALPN := startDataPlane(t, ca, mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-1"}, "h2")
	otherCA := newCA(t)
	foreign := startDataPlane(t, otherCA, mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-2"}, edgelink.ALPN)
	cp := startControlPlane(t, ca, impostor.addr(), wrongALPN.addr(), foreign.addr())
	for _, dp := range []*dataPlane{impostor, wrongALPN, foreign} {
		select {
		case <-dp.links:
			t.Fatal("handshake with an unpinned peer completed")
		case err := <-dp.fails:
			t.Logf("refused: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("no connection attempt within 5 seconds")
		}
	}
	time.Sleep(300 * time.Millisecond)
	if up := cp.dialer.Up(); len(up) != 0 {
		t.Fatalf("links established to %v", up)
	}
}

// TestEdgeLinkReconnects proves that the control plane redials a data
// plane after the link drops and serves the Edge API on the new link
// (section 5.4, ADR-0003).
func TestEdgeLinkReconnects(t *testing.T) {
	ca := newCA(t)
	dp := startDataPlane(t, ca, mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}, edgelink.ALPN)
	cp := startControlPlane(t, ca, dp.addr())
	conn, raw := dp.link(t)
	<-cp.dist.Ready()
	watch := func(cc *grpc.ClientConn) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s, err := edgev1.NewConfigServiceClient(cc).WatchConfig(ctx, &edgev1.WatchConfigRequest{})
		if err != nil {
			return err
		}
		_, err = s.Recv()
		return err
	}
	if err := watch(conn); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()
	conn2, _ := dp.link(t)
	if err := watch(conn2); err != nil {
		t.Fatalf("after reconnect: %v", err)
	}
}

// TestTunnelReportsMerge proves that incremental reports are merged into
// the replica's full state, that closed tunnels leave the map, and that the
// replica's peer relay address is taken from the link (sections 5.4, 6.2,
// FR-CON-03, ADR-0017).
func TestTunnelReportsMerge(t *testing.T) {
	ca := newCA(t)
	dp := startDataPlane(t, ca, mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}, edgelink.ALPN)
	cp := startControlPlane(t, ca, dp.addr())
	conn, _ := dp.link(t)
	<-cp.dist.Ready()
	const c1, c2, g = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75", "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a76", "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74"
	tun := func(id, ray string, st edgev1.TunnelState) *edgev1.TunnelStatus {
		return &edgev1.TunnelStatus{TunnelId: id, RayId: ray, RayGroupId: g, State: st, ConnectedAt: timestamppb.Now()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := edgev1.NewTunnelRegistryServiceClient(conn).ReportTunnels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(&edgev1.ReportTunnelsRequest{ObservedAt: timestamppb.Now(), Tunnels: []*edgev1.TunnelStatus{tun("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7b", c1, edgev1.TunnelState_TUNNEL_STATE_CONNECTED)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CloseAndRecv(); err == nil {
		t.Fatal("an incremental first report was accepted")
	}

	s, err = edgev1.NewTunnelRegistryServiceClient(conn).ReportTunnels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []*edgev1.ReportTunnelsRequest{
		{ObservedAt: timestamppb.Now(), Full: true, Tunnels: []*edgev1.TunnelStatus{
			tun("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7b", c1, edgev1.TunnelState_TUNNEL_STATE_CONNECTED),
		}},
		{ObservedAt: timestamppb.Now(), Tunnels: []*edgev1.TunnelStatus{
			tun("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7c", c2, edgev1.TunnelState_TUNNEL_STATE_DRAINING),
		}},
		{ObservedAt: timestamppb.Now(), Tunnels: []*edgev1.TunnelStatus{
			tun("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7b", c1, edgev1.TunnelState_TUNNEL_STATE_CLOSED),
		}},
	} {
		if err := s.Send(r); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := s.CloseAndRecv()
	if err != nil {
		t.Fatal(err)
	}
	if resp.ReportsProcessed != 3 {
		t.Errorf("reports processed %d", resp.ReportsProcessed)
	}
	tm, _, err := configdist.BuildTunnelMap(ctx, cp.pool.Pool)
	if err != nil {
		t.Fatal(err)
	}
	if len(tm.Entries) != 1 || tm.Entries[0].RayId != c2 || tm.Entries[0].ReplicaId != "dataplane-0" {
		t.Fatalf("entries %v", tm.Entries)
	}
	if len(tm.Replicas) != 1 {
		t.Fatalf("replicas %v", tm.Replicas)
	}
	host, _, _ := net.SplitHostPort(dp.addr())
	if want := net.JoinHostPort(host, "8444"); tm.Replicas[0].PeerAddress != want {
		t.Errorf("peer address %q, want %q", tm.Replicas[0].PeerAddress, want)
	}
}

// TestTelemetryRejectsForgedAudit proves that a data plane cannot inject
// control plane or admin audit events, nor events that violate IF-8
// (section 8.1, FR-AUD-02).
func TestTelemetryRejectsForgedAudit(t *testing.T) {
	ca := newCA(t)
	dp := startDataPlane(t, ca, mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}, edgelink.ALPN)
	cp := startControlPlane(t, ca, dp.addr())
	conn, _ := dp.link(t)
	const id = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b10"
	base := `"id":"` + id + `","time":"2026-11-23T10:00:00.000Z","outcome":"success","actor":{"type":"system"},"details":{}`
	for name, ev := range map[string]string{
		"control plane component": `{` + base + `,"class":"admin","action":"update","component":"controlplane"}`,
		"admin class":             `{` + base + `,"class":"admin","action":"update","component":"dataplane"}`,
		"not IF-8":                `{"id":"` + id + `"}`,
		"admin actor":             `{"id":"` + id + `","time":"2026-11-23T10:00:00.000Z","outcome":"success","actor":{"type":"admin","id":"x"},"details":{},"class":"access","action":"x","component":"dataplane"}`,
		"other id":                `{` + base + `,"class":"access","action":"x","component":"dataplane"}`,
	} {
		raw := ev
		eventID := id
		if name == "other id" {
			eventID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b11"
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		s, err := edgev1.NewTelemetryServiceClient(conn).ReportEvents(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Send(&edgev1.ReportEventsRequest{Events: []*edgev1.TelemetryEvent{{Event: &edgev1.TelemetryEvent_Audit{Audit: &commonv1.AuditRecord{EventId: eventID, EventJson: []byte(raw)}}}}})
		_, err = s.CloseAndRecv()
		cancel()
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: %v, want InvalidArgument", name, err)
		}
	}
	if n := len(cp.audit); n != 0 {
		t.Errorf("%d forged batches persisted", n)
	}
}

// TestTelemetryHandsHostKeyReports covers ADR-0050 decisions 4 to 6: a
// relayed SshHostKeyReport reaches the host key handler with the relaying
// ray, and a dropped report does not fail the batch (FR-ACC-06).
func TestTelemetryHandsHostKeyReports(t *testing.T) {
	ca := newCA(t)
	dp := startDataPlane(t, ca, mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}, edgelink.ALPN)
	cp := startControlPlane(t, ca, dp.addr())
	conn, _ := dp.link(t)
	const ray = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6c01"
	rep := &edgev1.SshHostKeyReport{ApplicationId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6c02", GrantJti: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6c03",
		HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl", ObservedAt: timestamppb.Now(),
		CertificateSerial: "0a1b", Signature: []byte{1, 2, 3}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := edgev1.NewTelemetryServiceClient(conn).ReportEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(&edgev1.ReportEventsRequest{Events: []*edgev1.TelemetryEvent{{RelayedFromRayId: ray,
		Event: &edgev1.TelemetryEvent_SshHostKeyReport{SshHostKeyReport: rep}}}}); err != nil {
		t.Fatal(err)
	}
	resp, err := s.CloseAndRecv()
	if err != nil || resp.GetBatchesPersisted() != 1 {
		t.Fatalf("batch: %v %v", resp, err)
	}
	cp.keys.mu.Lock()
	defer cp.keys.mu.Unlock()
	if len(cp.keys.reports) != 1 || cp.keys.rays[0] != ray || cp.keys.reports[0].GetGrantJti() != rep.GrantJti {
		t.Fatalf("reports %v from %v", cp.keys.reports, cp.keys.rays)
	}
}

// TestTunnelReportsUpdateLastSeen proves that a tunnel report records when
// a ray was last connected, so a ray that has connected can no
// longer be deleted without an explicit revocation (IF-1 Ray
// last_seen_at, FR-CON-05).
func TestTunnelReportsUpdateLastSeen(t *testing.T) {
	ca := newCA(t)
	dp := startDataPlane(t, ca, mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}, edgelink.ALPN)
	cp := startControlPlane(t, ca, dp.addr())
	conn, _ := dp.link(t)
	<-cp.dist.Ready()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const g, c, other = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a84", "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a85", "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a86"
	if _, err := store.InsertRayGroup(ctx, cp.pool.Pool, store.RayGroup{ID: g, Name: "last-seen"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{c, other} {
		if _, err := store.InsertRay(ctx, cp.pool.Pool, store.Ray{ID: id, RayGroupID: g, Name: "conn-" + id[len(id)-2:], AdminState: store.RayActive}); err != nil {
			t.Fatal(err)
		}
	}
	before := time.Now().Add(-time.Second)
	s, err := edgev1.NewTunnelRegistryServiceClient(conn).ReportTunnels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(&edgev1.ReportTunnelsRequest{ObservedAt: timestamppb.Now(), Full: true, Tunnels: []*edgev1.TunnelStatus{{
		TunnelId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a87", RayId: c, RayGroupId: g,
		State: edgev1.TunnelState_TUNNEL_STATE_CONNECTED, ConnectedAt: timestamppb.Now(),
	}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CloseAndRecv(); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetRay(ctx, cp.pool.Pool, c, false)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastSeenAt == nil || got.LastSeenAt.Before(before) {
		t.Fatalf("last_seen_at %v after a tunnel report", got.LastSeenAt)
	}
	if o, err := store.GetRay(ctx, cp.pool.Pool, other, false); err != nil || o.LastSeenAt != nil {
		t.Fatalf("unreported ray: last_seen_at %v, err %v", o.LastSeenAt, err)
	}
}

// TestEdgeLinkAcceptsRecordingChunk proves that the edge link server, built
// with the production options, receives a message the size of a full
// recording chunk with its encryption overhead, and still refuses one
// above edgelink.MaxRecvMsgSize (api/spec/recording.md section 3, FR-REC-01).
func TestEdgeLinkAcceptsRecordingChunk(t *testing.T) {
	ca := newCA(t)
	dp := startDataPlane(t, ca, mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}, edgelink.ALPN)
	cp := startControlPlane(t, ca, dp.addr())
	conn, _ := dp.link(t)
	<-cp.dist.Ready()
	send := func(size int) codes.Code {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		s, err := edgev1.NewTunnelRegistryServiceClient(conn).ReportTunnels(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// An invalid tunnel ID of the given size: refused after it was
		// received, unless it is too large to be received at all.
		if err := s.Send(&edgev1.ReportTunnelsRequest{ObservedAt: timestamppb.Now(), Full: true,
			Tunnels: []*edgev1.TunnelStatus{{TunnelId: strings.Repeat("x", size)}}}); err != nil && !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		_, err = s.CloseAndRecv()
		return status.Code(err)
	}
	// 4 MiB of plaintext plus the GCM tag and message fields.
	if code := send(4<<20 + 1024); code == codes.ResourceExhausted || code == codes.OK {
		t.Fatalf("full-size chunk: %v, want it received and refused as invalid", code)
	}
	if code := send(edgelink.MaxRecvMsgSize + 1); code != codes.ResourceExhausted {
		t.Fatalf("message above the limit: %v, want ResourceExhausted", code)
	}
}

// stubAccessRequests stands in for WS3's AccessRequestService.
type stubAccessRequests struct {
	edgev1.UnimplementedAccessRequestServiceServer
}

func (stubAccessRequests) ListRequestableApplications(context.Context, *edgev1.ListRequestableApplicationsRequest) (*edgev1.ListRequestableApplicationsResponse, error) {
	return &edgev1.ListRequestableApplicationsResponse{}, nil
}

// TestRegisterAccessRequestService proves that WS3's AccessRequestService
// is served on the Edge API when it is plugged in, and absent otherwise
// (priority L, FR-POL-09, ADR-0069).
func TestRegisterAccessRequestService(t *testing.T) {
	type impl struct {
		edgev1.UnimplementedAccessRequestServiceServer
	}
	for _, plugged := range []bool{true, false} {
		s := grpc.NewServer()
		var others contracts.EdgeImplementations
		if plugged {
			others.AccessRequests = impl{}
		}
		edgeapi.Register(s, &configdist.ConfigService{}, &edgeapi.TelemetryService{}, &edgeapi.TunnelRegistryService{}, others)
		_, ok := s.GetServiceInfo()[edgev1.AccessRequestService_ServiceDesc.ServiceName]
		if ok != plugged {
			t.Errorf("plugged %v: service registered %v", plugged, ok)
		}
		s.Stop()
	}
}

// eventStream is a TelemetryService.ReportEvents server stream fed from a
// slice.
type eventStream struct {
	grpc.ServerStream
	ctx  context.Context
	reqs []*edgev1.ReportEventsRequest
	resp *edgev1.ReportEventsResponse
}

func (s *eventStream) Context() context.Context { return s.ctx }

func (s *eventStream) Recv() (*edgev1.ReportEventsRequest, error) {
	if len(s.reqs) == 0 {
		return nil, io.EOF
	}
	r := s.reqs[0]
	s.reqs = s.reqs[1:]
	return r, nil
}

func (s *eventStream) SendAndClose(r *edgev1.ReportEventsResponse) error {
	s.resp = r
	return nil
}

// TestDataPlaneStateNamesTheCaller: a data plane's own ComponentState is
// recorded under the replica named by its certificate, whatever ID the
// event carries, so one replica cannot report for another; relayed ray
// state keeps its ID (FR-ADM-04, #171).
func TestDataPlaneStateNamesTheCaller(t *testing.T) {
	states := &recordingStates{}
	svc := &edgeapi.TelemetryService{States: states}
	ray := "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75"
	stream := &eventStream{
		ctx: edgelink.WithReplica(t.Context(), "dataplane-7"),
		reqs: []*edgev1.ReportEventsRequest{{BatchSequence: 0, Events: []*edgev1.TelemetryEvent{
			{Event: &edgev1.TelemetryEvent_ComponentState{ComponentState: &edgev1.ComponentState{
				Kind: edgev1.ComponentKind_COMPONENT_KIND_DATA_PLANE, ComponentId: "dataplane-0", Version: "1.2.3",
			}}},
			{RelayedFromRayId: ray, Event: &edgev1.TelemetryEvent_ComponentState{ComponentState: &edgev1.ComponentState{
				Kind: edgev1.ComponentKind_COMPONENT_KIND_RAY, ComponentId: ray, Version: "1.0.0",
			}}},
			// Data plane state relayed from a ray is dropped.
			{RelayedFromRayId: ray, Event: &edgev1.TelemetryEvent_ComponentState{ComponentState: &edgev1.ComponentState{
				Kind: edgev1.ComponentKind_COMPONENT_KIND_DATA_PLANE, ComponentId: "dataplane-7", Version: "6.6.6",
			}}},
		}}},
	}
	if err := svc.ReportEvents(stream); err != nil {
		t.Fatal(err)
	}
	if stream.resp.GetBatchesPersisted() != 1 {
		t.Fatalf("batches persisted = %d", stream.resp.GetBatchesPersisted())
	}
	states.mu.Lock()
	defer states.mu.Unlock()
	if len(states.states) != 2 || states.states[0].GetComponentId() != "dataplane-7" || states.states[0].GetVersion() != "1.2.3" ||
		states.states[1].GetComponentId() != ray {
		t.Fatalf("recorded states %v", states.states)
	}
}
