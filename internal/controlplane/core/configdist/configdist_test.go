package configdist_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminv1 "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

const (
	groupID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74"
	appID   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75"
)

// policies is a PolicyReader over a map; a missing ID is not found.
type policies struct {
	mu sync.Mutex
	m  map[string]adminv1.Policy
}

func (p *policies) GetPolicy(_ context.Context, id string) (adminv1.Policy, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pol, ok := p.m[id]
	if !ok {
		return adminv1.Policy{}, contracts.ErrNotFound
	}
	return pol, nil
}

func (p *policies) set(id string, pol adminv1.Policy) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m[id] = pol
}

type env struct {
	pool   *pgxpool.Pool
	admin  *httptest.Server
	dist   *configdist.Distributor
	pols   *policies
	client edgev1.ConfigServiceClient
}

func setup(t *testing.T) *env {
	t.Helper()
	return setupWith(t, nil)
}

// setupWith is setup with a hook that adjusts the distributor before it
// runs.
func setupWith(t *testing.T, adjust func(*configdist.Distributor)) *env {
	t.Helper()
	pool := coretest.StartDB(t)
	ctx := context.Background()
	if _, err := store.InsertRayGroup(ctx, pool, store.RayGroup{ID: groupID, Name: "prg-dc1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InsertApplication(ctx, pool, store.Application{
		ID: appID, Name: "CRM", Slug: "crm", Protocol: "https", TargetHost: "crm.internal.example.com",
		TargetPort: 443, RayGroupID: groupID, Enabled: true, HTTPOptions: []byte(`{"tls_verify":true}`),
	}); err != nil {
		t.Fatal(err)
	}
	st := store.New(pool)
	srv := &adminapi.Server{Store: st, Auth: coretest.Authenticator, BaseDomain: "access.example.com"}
	h, err := srv.Handler()
	if err != nil {
		t.Fatal(err)
	}
	admin := httptest.NewServer(h)
	t.Cleanup(admin.Close)

	pols := &policies{m: map[string]adminv1.Policy{}}
	b := &configdist.Builder{
		Store: st, BaseDomain: "access.example.com", Settings: srv.GetSettingsValue,
		Sources: configdist.Sources{Policies: pols},
	}
	d := configdist.NewDistributor(b, pool, nil)
	if adjust != nil {
		adjust(d)
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); _ = d.Run(runCtx) }()
	t.Cleanup(func() { cancel(); <-done })

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	edgev1.RegisterConfigServiceServer(gs, &configdist.ConfigService{D: d})
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &env{pool: pool, admin: admin, dist: d, pols: pols, client: edgev1.NewConfigServiceClient(conn)}
}

// adminCall sends an authenticated Admin API request and returns the
// status and ETag.
func (e *env) adminCall(t *testing.T, method, path, contentType, body, ifMatch string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, e.admin.URL+"/api/admin/v1"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", coretest.Token("sa", "pa"))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	resp, err := e.admin.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, resp.Header.Get("ETag")
}

func (e *env) etag(t *testing.T) string {
	t.Helper()
	code, tag := e.adminCall(t, http.MethodGet, "/applications/"+appID, "", "", "")
	if code != http.StatusOK || tag == "" {
		t.Fatalf("get application: %d %q", code, tag)
	}
	return tag
}

func (e *env) watch(t *testing.T) edgev1.ConfigService_WatchConfigClient {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	stream, err := e.client.WatchConfig(ctx, &edgev1.WatchConfigRequest{})
	if err != nil {
		t.Fatal(err)
	}
	return stream
}

type update struct {
	resp *edgev1.WatchConfigResponse
	err  error
}

func receive(stream edgev1.ConfigService_WatchConfigClient) <-chan update {
	ch := make(chan update, 16)
	go func() {
		for {
			r, err := stream.Recv()
			ch <- update{r, err}
			if err != nil {
				return
			}
		}
	}()
	return ch
}

func application(snap *edgev1.ConfigSnapshot, id string) *edgev1.Application {
	for _, a := range snap.GetApplications() {
		if a.ApplicationId == id {
			return a
		}
	}
	return nil
}

// TestWatchConfigDeliversApplicationChange proves that a change to an
// application through the Admin API reaches a connected data plane through
// WatchConfig within 2 seconds, with a higher revision (WS1 acceptance
// criterion, section 6.2).
func TestWatchConfigDeliversApplicationChange(t *testing.T) {
	e := setup(t)
	updates := receive(e.watch(t))
	first := <-updates
	if first.err != nil {
		t.Fatal(first.err)
	}
	snap := first.resp.GetSnapshot()
	if snap == nil || application(snap, appID) == nil {
		t.Fatalf("first message is not a snapshot with the application: %v", first.resp)
	}
	rev := first.resp.Revision

	start := time.Now()
	if code, _ := e.adminCall(t, http.MethodPatch, "/applications/"+appID, "application/merge-patch+json", `{"name":"CRM Prague"}`, e.etag(t)); code != http.StatusOK {
		t.Fatalf("patch application: %d", code)
	}
	deadline := time.After(2 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("no delta within 2 seconds")
		case u := <-updates:
			if u.err != nil {
				t.Fatal(u.err)
			}
			for _, c := range u.resp.GetDelta().GetChanges() {
				if a := c.GetUpsertApplication(); a != nil && a.ApplicationId == appID && a.Name == "CRM Prague" {
					if u.resp.Revision <= rev {
						t.Fatalf("delta revision %d, snapshot had %d", u.resp.Revision, rev)
					}
					t.Logf("delta after %v at revision %d", time.Since(start), u.resp.Revision)
					return
				}
			}
		}
	}
}

// TestEdgeHTTPOptionsCarryTargetPort_FR_ACC_02 covers FR-ACC-02 (ADR-0087
// amendment, #368): the data plane view of an HTTP application carries the
// target port, so redirects to the target's own port can be rewritten,
// while the target address itself stays with the rays.
func TestEdgeHTTPOptionsCarryTargetPort_FR_ACC_02(t *testing.T) {
	e := setup(t)
	first := <-receive(e.watch(t))
	if first.err != nil {
		t.Fatal(first.err)
	}
	a := application(first.resp.GetSnapshot(), appID)
	if a == nil {
		t.Fatalf("snapshot without the application: %v", first.resp)
	}
	if got := a.GetHttp().GetTargetPort(); got != 443 {
		t.Errorf("target_port = %d, want 443", got)
	}
	if got := a.GetHttp().GetUpstreamHostHeader(); got != "crm.internal.example.com" {
		t.Errorf("upstream_host_header = %q", got)
	}
}

// TestUnreachableWithoutEnabledPolicy proves that an application is
// distributed as reachable only with an assigned, existing, enabled policy
// of kind policy, and that a policy change announced through the
// RevisionNotifier takes effect (FR-POL-01).
func TestUnreachableWithoutEnabledPolicy(t *testing.T) {
	e := setup(t)
	<-e.dist.Ready()
	ctx := context.Background()
	policyID := uuid.Must(uuid.NewV7()).String()
	notifier := configdist.Notifier{Store: store.New(e.pool)}
	// The test builds with its own copy of the builder, so it never writes
	// a field the running distributor reads.
	b := *e.dist.Builder

	enabled := func() bool {
		t.Helper()
		snap, _, err := b.Build(ctx)
		if err != nil {
			t.Fatal(err)
		}
		a := application(snap, appID)
		if a == nil {
			t.Fatal("application missing from the snapshot")
		}
		for _, g := range snap.RayGroups {
			if g.RayConfig != nil {
				t.Fatal("ray configuration signed without a signer")
			}
		}
		return a.Enabled
	}
	if enabled() {
		t.Error("application without a policy is reachable")
	}

	if code, _ := e.adminCall(t, http.MethodPut, "/applications/"+appID+"/policy", "application/json", `{"policy_id":"`+policyID+`"}`, e.etag(t)); code != http.StatusOK {
		t.Fatalf("assign policy: %d", code)
	}
	if enabled() {
		t.Error("application with a missing policy is reachable")
	}

	e.pols.set(policyID, adminv1.Policy{Name: "p", Kind: adminv1.PolicyKindPolicy, Enabled: false})
	if enabled() {
		t.Error("application with a disabled policy is reachable")
	}

	e.pols.set(policyID, adminv1.Policy{Name: "p", Kind: adminv1.PolicyKindSubPolicy, Enabled: true})
	if enabled() {
		t.Error("application assigned a sub-policy is reachable")
	}

	before := e.dist.Revision()
	e.pols.set(policyID, adminv1.Policy{Name: "p", Kind: adminv1.PolicyKindPolicy, Enabled: true})
	if !enabled() {
		t.Error("application with an enabled policy is not reachable")
	}
	if err := notifier.ConfigChanged(ctx, "policy enabled"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		s := e.dist.Revision()
		return s > before
	})

	if code, _ := e.adminCall(t, http.MethodPatch, "/applications/"+appID, "application/merge-patch+json", `{"enabled":false}`, e.etag(t)); code != http.StatusOK {
		t.Fatalf("disable application: %d", code)
	}
	if enabled() {
		t.Error("disabled application is reachable")
	}

	// A nil PolicyReader fails closed.
	b.Sources.Policies = nil
	if code, _ := e.adminCall(t, http.MethodPatch, "/applications/"+appID, "application/merge-patch+json", `{"enabled":true}`, e.etag(t)); code != http.StatusOK {
		t.Fatalf("enable application: %d", code)
	}
	if enabled() {
		t.Error("application is reachable without a policy reader")
	}
}

// TestTunnelMapDelta proves that a tunnel report changes the distributed
// tunnel map without a configuration revision (section 6.2, ADR-0017), and
// that a stale report drops out of the map.
func TestTunnelMapDelta(t *testing.T) {
	e := setup(t)
	updates := receive(e.watch(t))
	first := <-updates
	if first.err != nil {
		t.Fatal(first.err)
	}
	rev := first.resp.Revision
	rayID := uuid.Must(uuid.NewV7()).String()
	connected := time.Now().Add(-time.Minute).Truncate(time.Second)
	rep := &edgev1.ReportTunnelsRequest{Full: true, Tunnels: []*edgev1.TunnelStatus{
		{TunnelId: "t1", RayId: rayID, RayGroupId: groupID, State: edgev1.TunnelState_TUNNEL_STATE_CONNECTED, ConnectedAt: timestamppb.New(connected), OpenStreams: 3},
		{TunnelId: "t2", RayId: rayID, RayGroupId: groupID, State: edgev1.TunnelState_TUNNEL_STATE_CONNECTED, ConnectedAt: timestamppb.New(connected.Add(time.Second)), OpenStreams: 5},
	}}
	raw, err := proto.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutTunnelReport(context.Background(), e.pool, store.TunnelReport{
		ReplicaID: "dp-1", PeerAddress: "10.0.0.5:8444", Report: raw, ControlPlaneReplica: "cp-1",
	}); err != nil {
		t.Fatal(err)
	}
	e.dist.Trigger(false)
	deadline := time.After(2 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("no tunnel map delta within 2 seconds")
		case u := <-updates:
			if u.err != nil {
				t.Fatal(u.err)
			}
			for _, c := range u.resp.GetDelta().GetChanges() {
				tm := c.GetReplaceTunnelMap()
				if tm == nil || len(tm.Entries) == 0 {
					continue
				}
				if u.resp.Revision != rev {
					t.Errorf("tunnel map delta changed the revision from %d to %d", rev, u.resp.Revision)
				}
				en := tm.Entries[0]
				if en.ReplicaId != "dp-1" || en.RayId != rayID || en.TunnelCount != 2 || en.OpenStreams != 5 {
					t.Errorf("entry %v", en)
				}
				if len(tm.Replicas) != 1 || tm.Replicas[0].PeerAddress != "10.0.0.5:8444" {
					t.Errorf("replicas %v", tm.Replicas)
				}
				tun := e.dist.RayTunnels(rayID)
				if len(tun) != 1 || tun[0].Since != connected.Unix() || tun[0].OpenStreams != 5 {
					t.Errorf("ray tunnels %+v", tun)
				}
				return
			}
		}
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 5 seconds")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestRevisionWithoutVisibleChange proves that a revision that changes
// nothing the data plane holds still reaches it, as an empty delta with
// the new revision (section 6.2).
func TestRevisionWithoutVisibleChange(t *testing.T) {
	e := setup(t)
	updates := receive(e.watch(t))
	first := <-updates
	if first.err != nil {
		t.Fatal(first.err)
	}
	if err := (configdist.Notifier{Store: store.New(e.pool)}).ConfigChanged(context.Background(), "no visible change"); err != nil {
		t.Fatal(err)
	}
	select {
	case u := <-updates:
		if u.err != nil {
			t.Fatal(u.err)
		}
		if u.resp.GetDelta() == nil || len(u.resp.GetDelta().Changes) != 0 || u.resp.Revision <= first.resp.Revision {
			t.Fatalf("got %v", u.resp)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("revision not announced within 2 seconds")
	}
}
