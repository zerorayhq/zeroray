package edge_test

import (
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// TestWatchStreamsMoveToNewestLink covers section 8.4 and IF-2 README
// rule 4 with #128: when control plane replica cp-0 opens a new edge link
// next to the one the watches run on, WatchConfig resubscribes on the new
// link from the current revision and WatchRevocations resumes after the
// last sequence, without waiting for the old link to fail, so the
// replica can drain the old link.
func TestWatchStreamsMoveToNewestLink(t *testing.T) {
	var f *linkFixture
	h := newHarness(t, func(h *harness, o *edge.Options) {
		withRealLinks()(h, o)
		f = h.linkFixture
	})
	dialProxy := func() net.Conn {
		pc, err := f.dialEdgeWith(f.cert(mtls.RoleControlPlane, "cp-0"),
			grpc.NewServer(grpc.ForceServerCodec(rawCodec{}), grpc.UnknownServiceHandler(proxyHandler(h.api.Conn()))))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	}
	watches := func() (cfg, revs []proto.Message) {
		for _, c := range h.api.CallsTo(edgev1.ConfigService_WatchConfig_FullMethodName) {
			cfg = append(cfg, c.Requests...)
		}
		for _, c := range h.api.CallsTo(edgev1.AccessService_WatchRevocations_FullMethodName) {
			revs = append(revs, c.Requests...)
		}
		return cfg, revs
	}
	waitFor(t, 5*time.Second, func() bool { c, r := watches(); return len(c) == 1 && len(r) == 1 })

	// Advance both watches past their starting point on the old link.
	rev := h.edge.Store().Load().Revision
	h.config <- &edgev1.WatchConfigResponse{Revision: rev + 1, Update: &edgev1.WatchConfigResponse_Delta{Delta: &edgev1.ConfigDelta{
		Changes: []*edgev1.ConfigChange{{Change: &edgev1.ConfigChange_ReplaceSettings{ReplaceSettings: h.edge.Store().Load().Settings()}}}}}}
	waitFor(t, 5*time.Second, func() bool { return h.edge.Store().Revision() == rev+1 })
	h.revs <- &edgev1.WatchRevocationsResponse{Revocations: []*edgev1.Revocation{
		{Sequence: 7, Target: &edgev1.Revocation_UserId{UserId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a99"}}}}
	waitFor(t, 5*time.Second, func() bool {
		return len(h.api.CallsTo(edgev1.AccessService_WatchRevocations_FullMethodName)[0].Responses) == 2
	})
	time.Sleep(200 * time.Millisecond) // let the edge apply what it received

	dialProxy()
	waitFor(t, 5*time.Second, func() bool { return f.links.Count() == 2 })
	start := time.Now()
	waitFor(t, 5*time.Second, func() bool { c, r := watches(); return len(c) == 2 && len(r) == 2 })
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("watches reopened after %v", d)
	}
	cfg, revs := watches()
	if got := cfg[1].(*edgev1.WatchConfigRequest).GetCurrentRevision(); got != rev+1 {
		t.Fatalf("WatchConfig reopened at revision %d, want %d", got, rev+1)
	}
	if got := revs[1].(*edgev1.WatchRevocationsRequest).GetAfterSequence(); got != 7 {
		t.Fatalf("WatchRevocations reopened after sequence %d, want 7", got)
	}
}
