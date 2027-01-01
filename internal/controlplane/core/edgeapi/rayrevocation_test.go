package edgeapi_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgeapi"
)

// revocationSource plays WS3's AccessService: it replays the given batch.
type revocationSource struct {
	edgev1.UnimplementedAccessServiceServer
	batch []*edgev1.Revocation
}

func (r *revocationSource) WatchRevocations(_ *edgev1.WatchRevocationsRequest, s edgev1.AccessService_WatchRevocationsServer) error {
	return s.Send(&edgev1.WatchRevocationsResponse{Revocations: r.batch, ReplayComplete: true})
}

type sentRevocations struct {
	grpc.ServerStream
	got []*edgev1.WatchRevocationsResponse
}

func (s *sentRevocations) Context() context.Context { return context.Background() }
func (s *sentRevocations) Send(m *edgev1.WatchRevocationsResponse) error {
	s.got = append(s.got, m)
	return nil
}

type fakeRevocationSigner struct {
	calls map[string]time.Time
	fail  string
}

func (f *fakeRevocationSigner) SignedRayRevocation(_ context.Context, rayID string, revokedAt time.Time) (*commonv1.SignedMessage, error) {
	if rayID == f.fail {
		return nil, errors.New("token unavailable")
	}
	f.calls[rayID] = revokedAt
	return &commonv1.SignedMessage{PayloadType: "zeroray.tunnel.v1.RayRevocation", KeyId: rayID}, nil
}

// TestSignRayRevocations_FR_CON_05 covers IF-2 Revocation
// .signed_ray_revocation (ADR-0094 decision 2): every ray_id revocation of
// WatchRevocations carries WS11's signed RayRevocation, replays included;
// other targets never do; a revocation whose signing fails is still sent.
func TestSignRayRevocations_FR_CON_05(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	src := &revocationSource{batch: []*edgev1.Revocation{
		{Sequence: 1, Target: &edgev1.Revocation_RayId{RayId: "ray-a"}, RevokedAt: timestamppb.New(at)},
		{Sequence: 2, Target: &edgev1.Revocation_UserId{UserId: "user-1"}, RevokedAt: timestamppb.New(at)},
		{Sequence: 3, Target: &edgev1.Revocation_RayId{RayId: "ray-b"}, RevokedAt: timestamppb.New(at)},
		{Sequence: 4, Target: &edgev1.Revocation_RayId{RayId: "ray-c"}},
	}}
	signer := &fakeRevocationSigner{calls: map[string]time.Time{}, fail: "ray-b"}
	access := edgeapi.SignRayRevocations(src, signer, nil)
	stream := &sentRevocations{}
	if err := access.WatchRevocations(&edgev1.WatchRevocationsRequest{}, stream); err != nil {
		t.Fatal(err)
	}
	if len(stream.got) != 1 || len(stream.got[0].GetRevocations()) != 4 {
		t.Fatalf("sent %v", stream.got)
	}
	revs := stream.got[0].GetRevocations()
	if revs[0].GetSignedRayRevocation().GetKeyId() != "ray-a" || !signer.calls["ray-a"].Equal(at) {
		t.Fatal("ray revocation not signed with its revoked_at")
	}
	if revs[1].GetSignedRayRevocation() != nil {
		t.Fatal("user revocation carries a signed ray revocation")
	}
	if revs[2].GetSignedRayRevocation() != nil || revs[2].GetRayId() != "ray-b" {
		t.Fatal("a revocation whose signing failed must still be sent, unsigned")
	}
	if revs[3].GetSignedRayRevocation() == nil || !signer.calls["ray-c"].IsZero() {
		t.Fatal("a ray revocation without revoked_at is signed with a zero revoked_at")
	}
	if edgeapi.SignRayRevocations(src, nil, nil) != edgev1.AccessServiceServer(src) {
		t.Fatal("without a signer the service is not unchanged")
	}
}
