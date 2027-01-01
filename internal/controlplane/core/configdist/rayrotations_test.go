package configdist_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// rotatingTrust plays WS11's TrustBundleSource with a changeable list of
// signed root rotations.
type rotatingTrust struct {
	mu        sync.Mutex
	rotations []*commonv1.SignedMessage
}

func (r *rotatingTrust) TrustBundle(context.Context) (*edgev1.TrustBundle, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return &edgev1.TrustBundle{ComponentCaCertificates: [][]byte{[]byte("root")}, RayRootRotations: r.rotations}, nil
}

func (r *rotatingTrust) set(ms ...*commonv1.SignedMessage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rotations = ms
}

// TestRayRootRotationsInTrustBundle_NFR_SEC_03_FR_CRT_05 covers the distribution of
// ADR-0094 decision 3.6: the snapshot carries TrustBundle.ray_root_rotations,
// and a revision published after the list changed sends replace_trust_bundle
// with the new list.
func TestRayRootRotationsInTrustBundle_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	trust := &rotatingTrust{}
	published := &commonv1.SignedMessage{PayloadType: "zeroray.tunnel.v1.RootRotation", KeyId: "k1", Payload: []byte{1}}
	trust.set(published)
	e := setupWith(t, func(d *configdist.Distributor) { d.Builder.Sources.TrustBundle = trust })
	updates := receive(e.watch(t))
	first := <-updates
	if first.err != nil {
		t.Fatal(first.err)
	}
	got := first.resp.GetSnapshot().GetTrustBundle().GetRayRootRotations()
	if len(got) != 1 || !proto.Equal(got[0], published) {
		t.Fatalf("snapshot ray_root_rotations %v", got)
	}

	switched := &commonv1.SignedMessage{PayloadType: "zeroray.tunnel.v1.RootRotation", KeyId: "k2", Payload: []byte{2}}
	trust.set(switched)
	if err := (configdist.Notifier{Store: store.New(e.pool)}).ConfigChanged(context.Background(), "ray root rotation messages"); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("no replace_trust_bundle within 5 seconds")
		case u := <-updates:
			if u.err != nil {
				t.Fatal(u.err)
			}
			for _, c := range u.resp.GetDelta().GetChanges() {
				if tb := c.GetReplaceTrustBundle(); tb != nil {
					if rr := tb.GetRayRootRotations(); len(rr) != 1 || !proto.Equal(rr[0], switched) {
						t.Fatalf("replace_trust_bundle ray_root_rotations %v", rr)
					}
					return
				}
			}
		}
	}
}
