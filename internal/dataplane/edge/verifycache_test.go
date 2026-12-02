package edge_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// TestConfigChangeInvalidatesVerifiedGrant covers IF-5 access-grant.md
// section 3 (steps 3, 4 and 8) and NFR-PERF-02 (review of !231): a
// configuration applied through the ConfigStore that removes the grant's
// signing key or disables its application stops the next dial of a grant
// whose verification is cached, without any other invalidation.
func TestConfigChangeInvalidatesVerifiedGrant(t *testing.T) {
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub := other.Public().(ed25519.PublicKey)
	for _, tc := range []struct {
		name   string
		change func(h *harness) *edgev1.ConfigChange
	}{
		{"signing key removed", func(*harness) *edgev1.ConfigChange {
			return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_ReplaceGrantKeys{ReplaceGrantKeys: &edgev1.GrantKeySet{
				Keys: []*commonv1.GrantKey{{KeyId: grant.KeyID(otherPub), PublicKey: otherPub,
					NotBefore: timestamppb.New(time.Now().Add(-time.Hour)), NotAfter: timestamppb.New(time.Now().Add(48 * time.Hour))}}}}}
		}},
		{"application disabled", func(h *harness) *edgev1.ConfigChange {
			app := proto.Clone(h.edge.Store().Load().Application(crmID)).(*edgev1.Application)
			app.Enabled = false
			return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_UpsertApplication{UpsertApplication: app}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.tunnels.backends[crmID] = echoBackend("crm")
			rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
			app := h.edge.Store().Load().Application(crmID)
			g, den, err := h.edge.PEP().Authorize(context.Background(), aliceToken, app, rc)
			if err != nil || den != nil {
				t.Fatalf("authorize: %v %v", den, err)
			}
			for range 2 { // the second dial uses the cached verification
				conn, err := g.Dial(context.Background())
				if err != nil {
					t.Fatalf("dial before the change: %v", err)
				}
				_ = conn.Close()
			}
			rev := h.edge.Store().Load().Revision
			h.config <- &edgev1.WatchConfigResponse{Revision: rev + 1, Update: &edgev1.WatchConfigResponse_Delta{
				Delta: &edgev1.ConfigDelta{Changes: []*edgev1.ConfigChange{tc.change(h)}}}}
			// Wait for the effect, not the revision: the store publishes
			// the revision before its listeners run.
			waitFor(t, 5*time.Second, func() bool {
				conn, err := g.Dial(context.Background())
				if err == nil {
					_ = conn.Close()
				}
				return err != nil
			})
		})
	}
}
