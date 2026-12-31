package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	coreadmin "github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// linkFixture is WS11's CA with two joined data plane replicas and an
// edge link dialer of control plane replica cp-0 with WS1's link check.
type linkFixture struct {
	pool           *pgxpool.Pool
	svc            *pki.Service
	keys           *pki.MemoryKeyStore
	d              *edgelink.Dialer
	dp0, dp1       *edge.Identity
	links0, links1 *edge.Links
	ll0, ll1       *edge.LinkListener
	// accepted0 counts the connections replica 0 accepted.
	accepted0 *atomic.Int64
	// closer is WS11's LinkCloser, set to the dialer, as plugPKI wires it.
	closer *edgeLinkCloser
}

// checkWrapper wraps the dialer's link check, for example to record the
// chains it judges.
type checkWrapper func(func(context.Context, [][]byte) (edgelink.LinkAction, error)) func(context.Context, [][]byte) (edgelink.LinkAction, error)

func newLinkFixture(t *testing.T, revokedSerials func() []string) *linkFixture {
	t.Helper()
	return newLinkFixtureConfig(t, pki.Config{AllowSoftwareKeys: true}, revokedSerials, nil)
}

// newLinkFixtureConfig is newLinkFixture with WS11's configuration cfg and
// the link check wrapped by wrap when set; the edge link serves WS11's
// EnrollmentService, as in production.
func newLinkFixtureConfig(t *testing.T, cfg pki.Config, revokedSerials func() []string, wrap checkWrapper) *linkFixture {
	t.Helper()
	pool := coretest.StartDB(t)
	ctx := context.Background()
	sink, err := audit.New(pool, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// Renewals and revocations publish a revision, as in production.
	closer := &edgeLinkCloser{}
	keys := pki.NewMemoryKeyStore()
	svc, err := pki.New(cfg, pki.Deps{DB: pool, Keys: keys, Audit: sink, Notifier: configdist.Notifier{Store: store.New(pool)},
		LinkCloser: closer, DataPlaneStatus: dataPlaneStatus{q: pool}})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	token := func() string {
		kind := adminapi.EnrollmentTokenCreateKindDataplane
		resp, err := svc.AdminHandlers().CreateEnrollmentToken(ctx, adminapi.CreateEnrollmentTokenRequestObject{Body: &adminapi.EnrollmentTokenCreate{Kind: &kind}})
		if err != nil {
			t.Fatal(err)
		}
		issued, ok := resp.(adminapi.CreateEnrollmentToken201JSONResponse)
		if !ok {
			t.Fatalf("create token: %T", resp)
		}
		return issued.Body.Token
	}
	tb, err := svc.TrustBundle(ctx)
	if err != nil || len(tb.GetComponentCaCertificates()) == 0 {
		t.Fatalf("trust bundle: %v", err)
	}
	pin := sha256.Sum256(tb.GetComponentCaCertificates()[0])
	f := &linkFixture{pool: pool, svc: svc, keys: keys, closer: closer}
	var addr0, addr1 string
	f.ll0, addr0, f.accepted0 = joiningListener(t, "dataplane-0", token(), pin[:])
	f.ll1, addr1, _ = joiningListener(t, "dataplane-1", token(), pin[:])
	f.dp0, f.links0, f.dp1, f.links1 = f.ll0.Identity, f.ll0.Links, f.ll1.Identity, f.ll1.Links

	tlsCfg, keepTrust, err := edgeLinkTLS(&Config{}, "cp-0", svc, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	// The edge link rereads the component CA roots every edgeLinkTrustTTL,
	// as edgeLink runs it in production.
	tctx, stopTrust := context.WithCancel(ctx)
	trustDone := make(chan struct{})
	go func() { defer close(trustDone); keepTrust(tctx) }()
	t.Cleanup(func() { stopTrust(); <-trustDone })
	lis := edgelink.NewListener()
	gs := grpc.NewServer(edgelink.ServerOptions()...)
	edgev1.RegisterEnrollmentServiceServer(gs, svc.EnrollmentServer())
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	check := linkCheck(svc, revokedSerials)
	if wrap != nil {
		check = wrap(check)
	}
	f.d = &edgelink.Dialer{Targets: []string{addr0, addr1}, TLS: tlsCfg, Listener: lis, Join: svc, Check: check,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	closer.set(f.d)
	if l := cfg.ComponentCertLifetime; l > 0 && l < time.Minute {
		// Certificates of a few seconds: replacement retries scaled to
		// them, as MinReplaceInterval is to seven days.
		f.d.MinReplace = l / 20
	}
	dctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); _ = f.d.Run(dctx) }()
	t.Cleanup(func() { cancel(); <-done })
	eventually(t, "both replicas to join", func() bool { return f.dp0.Joined() && f.dp1.Joined() })
	eventually(t, "both edge links", func() bool { return len(f.d.Up()) == 2 && f.links0.Count() == 1 && f.links1.Count() == 1 })
	return f
}

// distributor runs a configuration distributor over the fixture's
// database with WS11's sources until the test ends, as every control
// plane replica does.
func (f *linkFixture) distributor(t *testing.T) *configdist.Distributor {
	t.Helper()
	st := store.New(f.pool)
	srv := &coreadmin.Server{Store: st, BaseDomain: "access.example.com"}
	b := &configdist.Builder{Store: st, BaseDomain: "access.example.com", Settings: srv.GetSettingsValue,
		Sources: configdist.Sources{Certificates: f.svc, TrustBundle: f.svc, Signer: f.svc, GrantKeys: f.svc}}
	dist := configdist.NewDistributor(b, f.pool, nil)
	if err := dist.Prime(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	ran := make(chan struct{})
	go func() { defer close(ran); _ = dist.Run(ctx) }()
	t.Cleanup(func() { stop(); <-ran })
	return dist
}

// revoke revokes a data plane replica the way WS11 records it.
func (f *linkFixture) revoke(t *testing.T, name string) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), `UPDATE ca_subjects SET revoked_at = now(), revoke_reason = 'test' WHERE role = 'dataplane' AND name = $1`, name); err != nil {
		t.Fatal(err)
	}
}

// TestRevokedDataPlaneLosesEdgeLink proves the control plane side of
// per-replica revocation (section 8.4, #128) with WS11's CA and WS4's
// replica: once the replica is revoked, the periodic link check closes its
// edge link and every redial is refused right after the handshake.
// CloseDataPlaneLinks closes the link without waiting for the check.
func TestRevokedDataPlaneLosesEdgeLink(t *testing.T) {
	interval := edgeLinkCheckInterval
	edgeLinkCheckInterval = 100 * time.Millisecond
	t.Cleanup(func() { edgeLinkCheckInterval = interval })
	ctx := context.Background()
	f := newLinkFixture(t, nil)
	d, links0, links1 := f.d, f.links0, f.links1
	cctx, stopChecks := context.WithCancel(ctx)
	checks := make(chan struct{})
	go func() { defer close(checks); checkEdgeLinks(cctx, d, nil) }()
	t.Cleanup(func() { stopChecks(); <-checks })

	// The link check closes a revoked replica's link on its own.
	f.revoke(t, "dataplane-1")
	eventually(t, "the revoked replica's link to close", func() bool { return links1.Count() == 0 })

	// CloseDataPlaneLinks closes at once, without the periodic check.
	stopChecks()
	<-checks
	closer := &edgeLinkCloser{}
	closer.set(d)
	f.revoke(t, "dataplane-0")
	n, err := closer.CloseDataPlaneLinks(ctx, "dataplane-0")
	if err != nil || n != 1 {
		t.Fatalf("CloseDataPlaneLinks: %d, %v", n, err)
	}
	eventually(t, "dataplane-0's link to close", func() bool { return links0.Count() == 0 })

	// Both stay away: every redial is refused after the handshake. The
	// dialer may still list a link it just closed until its goroutine marks
	// it down (a refused redial is never listed), so a link only fails the
	// test when it stays up for longer than linkGrace (#118). The periodic
	// check is stopped here, so linkGrace is a fixed duration.
	const linkGrace = 300 * time.Millisecond
	deadline := time.Now().Add(time.Second)
	since := map[string]time.Time{}
	for time.Now().Before(deadline) {
		now := time.Now()
		seen := map[string]bool{}
		for _, addr := range d.Up() {
			seen[addr] = true
			if _, ok := since[addr]; !ok {
				since[addr] = now
			}
			if up := now.Sub(since[addr]); up > linkGrace {
				t.Fatalf("revoked replica keeps a link to %s for %v", addr, up)
			}
		}
		for addr := range since {
			if !seen[addr] {
				delete(since, addr)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	eventually(t, "the replicas to hold no link", func() bool { return links0.Count() == 0 && links1.Count() == 0 })
	if n, err := closer.CloseDataPlaneLinks(ctx, "dataplane-0"); err != nil || n != 0 {
		t.Fatalf("second CloseDataPlaneLinks: %d, %v", n, err)
	}
	if _, err := (&edgeLinkCloser{}).CloseDataPlaneLinks(ctx, ""); err == nil {
		t.Fatal("empty replica name accepted")
	}
}

// TestAdminRevokeClosesEdgeLinkAtOnce covers ADR-0049 decision 4 (#128,
// section 8.4) as plugPKI wires it: POST /dataplanes/{id}:revoke through
// WS11's Admin API handlers closes this replica's edge link to the
// replica through the LinkCloser, with no link check running, and the
// replica stays away.
func TestAdminRevokeClosesEdgeLinkAtOnce(t *testing.T) {
	ctx := context.Background()
	f := newLinkFixture(t, nil)
	h := f.svc.AdminHandlers()
	list, err := h.ListDataPlanes(ctx, adminapi.ListDataPlanesRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	var id *adminapi.ResourceId
	for _, d := range list.(adminapi.ListDataPlanes200JSONResponse).Items {
		if d.Name != nil && *d.Name == "dataplane-1" {
			id = d.Id
		}
	}
	if id == nil {
		t.Fatalf("dataplane-1 not listed: %+v", list)
	}
	start := time.Now()
	if _, err := h.RevokeDataPlane(ctx, adminapi.RevokeDataPlaneRequestObject{Id: *id, Body: &adminapi.RevokeRequest{Reason: "test"}}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the revoked replica's link to close", func() bool { return f.links1.Count() == 0 })
	if d := time.Since(start); d > edgeLinkCheckInterval/2 {
		t.Fatalf("link closed after %s, not by the closer", d)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		for _, name := range f.d.Up() {
			if name == "dataplane-1" {
				t.Fatalf("the revoked replica is linked again: %v", f.d.Up())
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if f.links0.Count() != 1 {
		t.Fatal("the other replica lost its link")
	}
}

// TestDataPlaneStateFromEdgeLinks covers #190 (IF-1 DataPlane state,
// edge_links and last_seen_at; ADR-0049, ADR-0063; FR-ADM-03, FR-ADM-04)
// with WS11's handlers
// and real edge links: while this replica records its links, GET
// /dataplanes shows both replicas online with this replica's link; once it
// stops, they are offline and keep the time they were last seen.
func TestDataPlaneStateFromEdgeLinks(t *testing.T) {
	interval := edgeLinkReportInterval
	edgeLinkReportInterval = 50 * time.Millisecond
	t.Cleanup(func() { edgeLinkReportInterval = interval })
	ctx := context.Background()
	f := newLinkFixture(t, nil)
	h := f.svc.AdminHandlers()
	list := func() map[string]adminapi.DataPlane {
		t.Helper()
		resp, err := h.ListDataPlanes(ctx, adminapi.ListDataPlanesRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]adminapi.DataPlane{}
		for _, d := range resp.(adminapi.ListDataPlanes200JSONResponse).Items {
			out[*d.Name] = d
		}
		return out
	}
	for name, d := range list() {
		if *d.State != adminapi.DataPlaneStateOffline || d.LastSeenAt != nil {
			t.Fatalf("%s before any report: %s %v", name, *d.State, d.LastSeenAt)
		}
	}
	rctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		reportEdgeLinks(rctx, f.pool, "cp-0", f.d.Links, slog.New(slog.DiscardHandler))
	}()
	t.Cleanup(func() { stop(); <-done })
	eventually(t, "both replicas online", func() bool {
		for _, d := range list() {
			if *d.State != adminapi.DataPlaneStateOnline {
				return false
			}
		}
		return true
	})
	for name, d := range list() {
		links := *d.EdgeLinks
		if len(links) != 1 || links[0].ControlplaneReplica != "cp-0" || links[0].ConnectedSince.IsZero() ||
			d.LastSeenAt == nil || time.Since(*d.LastSeenAt) > time.Minute {
			t.Fatalf("%s online: links %+v, last seen %v", name, links, d.LastSeenAt)
		}
	}
	stop()
	<-done
	for name, d := range list() {
		if *d.State != adminapi.DataPlaneStateOffline || len(*d.EdgeLinks) != 0 || d.LastSeenAt == nil {
			t.Fatalf("%s after this replica stopped: %s %+v %v", name, *d.State, *d.EdgeLinks, d.LastSeenAt)
		}
	}
}

// TestDataPlaneStateAcrossReplicas covers #190 with two control plane
// replicas (ADR-0063; FR-ADM-03, NFR-HA-01): the Admin API of either
// replica shows the links both report, a second address to the same data
// plane replica counts once, and a replica that stops removes only its own
// links.
func TestDataPlaneStateAcrossReplicas(t *testing.T) {
	interval := edgeLinkReportInterval
	edgeLinkReportInterval = 50 * time.Millisecond
	t.Cleanup(func() { edgeLinkReportInterval = interval })
	ctx := context.Background()
	f := newLinkFixture(t, nil)
	h := f.svc.AdminHandlers()
	links := func() map[string][]string {
		t.Helper()
		resp, err := h.ListDataPlanes(ctx, adminapi.ListDataPlanesRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string][]string{}
		for _, d := range resp.(adminapi.ListDataPlanes200JSONResponse).Items {
			for _, l := range *d.EdgeLinks {
				out[*d.Name] = append(out[*d.Name], l.ControlplaneReplica)
			}
		}
		return out
	}
	start := func(replica string, held func() []edgelink.LinkInfo) func() {
		rctx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			reportEdgeLinks(rctx, f.pool, replica, held, slog.New(slog.DiscardHandler))
		}()
		t.Cleanup(func() { stop(); <-done })
		return func() { stop(); <-done }
	}
	start("cp-0", f.d.Links)
	// cp-1 reaches dataplane-0 through two addresses.
	since := time.Now().Add(-time.Minute)
	stop1 := start("cp-1", func() []edgelink.LinkInfo {
		return []edgelink.LinkInfo{{Replica: "dataplane-0", Since: since}, {Replica: "dataplane-0", Since: since.Add(time.Second)}}
	})
	eventually(t, "dataplane-0 linked from both replicas", func() bool {
		l := links()
		return len(l["dataplane-0"]) == 2 && len(l["dataplane-1"]) == 1
	})
	if l := links(); l["dataplane-0"][0] != "cp-0" || l["dataplane-0"][1] != "cp-1" || l["dataplane-1"][0] != "cp-0" {
		t.Fatalf("links: %v", l)
	}
	stop1()
	if l := links(); len(l["dataplane-0"]) != 1 || l["dataplane-0"][0] != "cp-0" || len(l["dataplane-1"]) != 1 {
		t.Fatalf("links after cp-1 stopped: %v", l)
	}
}

// TestRevocationRevisionClosesLinkWithin10s proves the bound of ADR-0049
// decision 3 on the path production takes (section 8.4, #128): with the
// default one-minute check interval and a real configuration distributor,
// a revocation that publishes a revision closes the replica's edge link
// within 10 seconds, through the revision change and not the ticker.
func TestRevocationRevisionClosesLinkWithin10s(t *testing.T) {
	if edgeLinkCheckInterval < time.Minute {
		t.Fatalf("check interval %v; this test needs the default", edgeLinkCheckInterval)
	}
	ctx := context.Background()
	var distPtr atomic.Pointer[configdist.Distributor]
	f := newLinkFixture(t, func() []string {
		if d := distPtr.Load(); d != nil {
			return d.RevokedSerials()
		}
		return nil
	})
	st := store.New(f.pool)
	dist := f.distributor(t)
	distPtr.Store(dist)
	rctx, stop := context.WithCancel(ctx)
	checks := make(chan struct{})
	go func() { defer close(checks); checkEdgeLinks(rctx, f.d, dist) }()
	t.Cleanup(func() { stop(); <-checks })
	// Let the checker take the current revision, then revoke and publish.
	time.Sleep(200 * time.Millisecond)

	start := time.Now()
	f.revoke(t, "dataplane-1")
	if err := (configdist.Notifier{Store: st}).ConfigChanged(ctx, "test: data plane replica revoked"); err != nil {
		t.Fatal(err)
	}
	deadline := start.Add(10 * time.Second)
	for f.links1.Count() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the revoked replica's edge link was not closed within 10 seconds")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if f.links0.Count() != 1 {
		t.Fatal("the other replica lost its link")
	}
}

// staterFunc adapts a function to dataPlaneLinkStater.
type staterFunc func(ctx context.Context, chain [][]byte) (pki.DataPlaneLinkState, error)

func (f staterFunc) DataPlaneLinkState(ctx context.Context, chain [][]byte) (pki.DataPlaneLinkState, error) {
	return f(ctx, chain)
}

// TestLinkCheckFallsBackToRevokedSerials proves that when WS11 cannot
// judge a certificate, a leaf listed among the distributed trust bundle's
// revoked serials is still refused, and any other one is left to the
// dialer's last verdict (ADR-0049 decision 3, section 8.4).
func TestLinkCheckFallsBackToRevokedSerials(t *testing.T) {
	ca := mtlstest.NewCA(t, "internal CA")
	cert := ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}.URL()}, Server: true})
	serial := hex.EncodeToString(cert.Leaf.SerialNumber.Bytes())
	down := staterFunc(func(context.Context, [][]byte) (pki.DataPlaneLinkState, error) {
		return pki.LinkUnknown, errors.New("database unavailable")
	})
	chain := [][]byte{cert.Certificate[0]}
	if a, err := linkCheck(down, func() []string { return []string{"00ff", serial} })(context.Background(), chain); err != nil || a != edgelink.LinkClose {
		t.Fatalf("revoked serial with the state unknown: %v, %v", a, err)
	}
	if _, err := linkCheck(down, func() []string { return []string{"00ff"} })(context.Background(), chain); err == nil {
		t.Fatal("an unlisted serial was judged although the state is unknown")
	}
	if _, err := linkCheck(down, nil)(context.Background(), chain); err == nil {
		t.Fatal("no serial list: the state must stay unknown")
	}
}
