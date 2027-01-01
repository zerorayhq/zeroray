package edgeapi

import (
	"context"
	"log/slog"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// Limits on signing inside a revocation stream, so a slow token never holds
// a revocation back: each signature gets rayRevocationSignTimeout, and one
// message gets rayRevocationSignBudget in all, well inside the 10 seconds of
// FR-CON-05; revocations left over are
// sent unsigned and signed on a later replay. WS11's signer job signs the
// backlog of older revocations, so streams normally find them signed.
var (
	rayRevocationSignTimeout = 2 * time.Second
	rayRevocationSignBudget  = 3 * time.Second
)

// RayRevocationSigner returns the signed RayRevocation of a revoked ray
// (WS11, ADR-0094 decision 2): signed on the first call, the same message
// on every later one.
type RayRevocationSigner interface {
	SignedRayRevocation(ctx context.Context, rayID string, revokedAt time.Time) (*commonv1.SignedMessage, error)
}

// SignRayRevocations wraps WS3's AccessService so that every ray_id
// revocation of WatchRevocations carries signed_ray_revocation, including
// replays of revocations recorded before the control plane signed them
// (IF-2 Revocation.signed_ray_revocation, ADR-0094). A revocation whose
// signing fails is still sent, without the signed form: data planes enforce
// it either way (FR-CON-05), and the next replay signs it. A nil signer
// returns access unchanged.
func SignRayRevocations(access edgev1.AccessServiceServer, signer RayRevocationSigner, log *slog.Logger) edgev1.AccessServiceServer {
	if access == nil || signer == nil {
		return access
	}
	if log == nil {
		log = slog.Default()
	}
	return &signedRevocations{AccessServiceServer: access, signer: signer, log: log}
}

type signedRevocations struct {
	edgev1.AccessServiceServer
	signer RayRevocationSigner
	log    *slog.Logger
}

func (a *signedRevocations) WatchRevocations(req *edgev1.WatchRevocationsRequest, stream edgev1.AccessService_WatchRevocationsServer) error {
	return a.AccessServiceServer.WatchRevocations(req, &signingRevocationStream{AccessService_WatchRevocationsServer: stream, a: a})
}

type signingRevocationStream struct {
	edgev1.AccessService_WatchRevocationsServer
	a *signedRevocations
}

func (s *signingRevocationStream) Send(m *edgev1.WatchRevocationsResponse) error {
	ctx := s.Context()
	deadline := time.Now().Add(rayRevocationSignBudget)
	unsigned := 0
	for _, r := range m.GetRevocations() {
		rayID := r.GetRayId()
		if rayID == "" || r.GetSignedRayRevocation() != nil {
			continue
		}
		left := time.Until(deadline)
		if left <= 0 {
			unsigned++
			continue
		}
		var revokedAt time.Time
		if r.GetRevokedAt() != nil {
			revokedAt = r.GetRevokedAt().AsTime()
		}
		sctx, cancel := context.WithTimeout(ctx, min(rayRevocationSignTimeout, left))
		signed, err := s.a.signer.SignedRayRevocation(sctx, rayID, revokedAt)
		cancel()
		if err != nil {
			s.a.log.WarnContext(ctx, "sign ray revocation; sending it unsigned", "ray_id", rayID, "error", err)
			continue
		}
		r.SignedRayRevocation = signed
	}
	if unsigned > 0 {
		s.a.log.WarnContext(ctx, "ray revocation signing budget spent; sending the rest unsigned", "unsigned", unsigned)
	}
	return s.AccessService_WatchRevocationsServer.Send(m)
}
