package identity

import (
	"context"
	"errors"
	"log/slog"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// authServer implements the Edge API AuthService (IF-2) for the data plane.
// No response carries an identity provider secret, token or refresh token
// (section 6.2); errors carry no internal detail.
type authServer struct {
	edgev1.UnimplementedAuthServiceServer
	s *Service
}

// grpcError maps an internal error to a gRPC status without leaking its
// cause.
func (a *authServer) grpcError(ctx context.Context, method string, err error) error {
	if errors.Is(err, errSessionInvalid) {
		return status.Error(codes.Unauthenticated, "session is unknown, ended or expired")
	}
	var pe *problem.Error
	if errors.As(err, &pe) {
		if pe.Kind == problem.KindInternal {
			a.s.log.ErrorContext(ctx, "identity: "+method, slog.Any("error", err))
		}
		return problem.GRPCStatus(err)
	}
	if ctx.Err() != nil {
		return status.FromContextError(ctx.Err()).Err()
	}
	a.s.log.ErrorContext(ctx, "identity: "+method, slog.Any("error", err))
	return status.Error(codes.Internal, "internal error")
}

func (a *authServer) StartLogin(ctx context.Context, r *edgev1.StartLoginRequest) (*edgev1.StartLoginResponse, error) {
	res, err := a.s.startLogin(ctx, r.GetIdpId(), r.GetLoginHint(), r.GetReturnUrl(), r.GetPrompt(), r.GetContext())
	if err != nil {
		return nil, a.grpcError(ctx, "StartLogin", err)
	}
	return &edgev1.StartLoginResponse{
		AuthorizationUrl: res.AuthorizationURL,
		BrowserBinding:   res.BrowserBinding,
		IdpId:            res.IdpID,
		ExpiresAt:        timestamppb.New(res.ExpiresAt),
	}, nil
}

func (a *authServer) CompleteLogin(ctx context.Context, r *edgev1.CompleteLoginRequest) (*edgev1.CompleteLoginResponse, error) {
	res, err := a.s.completeLogin(ctx, sessionKindPortal, r.GetCode(), r.GetState(), r.GetBrowserBinding(),
		r.GetError(), r.GetErrorDescription(), r.GetPreviousSessionToken(), sourceFromContext(r.GetContext()), contextHash(r.GetContext()))
	if err != nil {
		return nil, a.grpcError(ctx, "CompleteLogin", err)
	}
	return &edgev1.CompleteLoginResponse{SessionToken: res.Token, Session: res.Session, ReturnUrl: res.ReturnURL}, nil
}

func (a *authServer) GetSession(ctx context.Context, r *edgev1.GetSessionRequest) (*edgev1.GetSessionResponse, error) {
	if r.GetSessionToken() == "" {
		return nil, status.Error(codes.Unauthenticated, "session is unknown, ended or expired")
	}
	sess, changed, err := a.s.getSession(ctx, r.GetSessionToken(), r.GetContext(), r.GetTouch())
	if err != nil {
		return nil, a.grpcError(ctx, "GetSession", err)
	}
	if sess.GetUser() == nil || sess.GetSessionId() == "" {
		return nil, status.Error(codes.Internal, "internal error")
	}
	return &edgev1.GetSessionResponse{Session: sess, ContextChanged: changed}, nil
}

func (a *authServer) Logout(ctx context.Context, r *edgev1.LogoutRequest) (*edgev1.LogoutResponse, error) {
	if r.GetSessionToken() == "" {
		return &edgev1.LogoutResponse{}, nil
	}
	// The data plane may report an idle session it detected (informational;
	// timeouts are enforced here as well).
	reason := endLogout
	if r.GetReason() == edgev1.LogoutReason_LOGOUT_REASON_IDLE {
		reason = endIdleTimeout
	}
	u, err := a.s.logout(ctx, r.GetSessionToken(), reason, sourceFromContext(r.GetContext()))
	if err != nil {
		return nil, a.grpcError(ctx, "Logout", err)
	}
	return &edgev1.LogoutResponse{EndSessionUrl: u}, nil
}
