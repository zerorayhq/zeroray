package edge

import (
	"context"
	"net/http"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote"
)

// remotePrefix is the path of the IF-7 remote session channel on the portal
// host (section 5.4).
const remotePrefix = "/remote/v1/"

// newRemote builds the WS6 remote session channel (IF-7) on the edge's
// collaborators: the portal session cookie, the request context, the
// current configuration, the Edge API clients, the tunnel server, the rate
// limiter of section 8.3 and the audit event reporter.
func (e *Edge) newRemote(o Options) *remote.Handler {
	m := remoteMetrics(e.dm)
	return remote.NewHandler(remote.Deps{
		PortalOrigin: func() string {
			if cfg := e.store.Load(); cfg != nil && cfg.PortalHost() != "" {
				return "https://" + cfg.PortalHost()
			}
			return ""
		},
		SessionToken:   func(r *http.Request) string { return cookieValue(r, CookiePortal) },
		RequestContext: requestContext,
		Application: func(id string) (*edgev1.Application, bool) {
			cfg := e.store.Load()
			if cfg == nil {
				return nil, false
			}
			app := cfg.Application(id)
			return app, app != nil && app.GetEnabled()
		},
		Auth:       e.auth,
		Access:     verifiedAccess{AccessServiceClient: e.access, e: e},
		Recording:  edgev1.NewRecordingServiceClient(o.Conn),
		OpenStream: e.tunnels.OpenStream,
		Allow: func(r *http.Request) bool {
			ok, _, lockStart := e.limiter.take(clientIP(r), e.clock(), true)
			if lockStart {
				e.ipLockout(r)
			}
			return ok
		},
		Audit:   e.events.Emit,
		Metrics: m,
		Logger:  o.Logger,
	})
}

// verifiedAccess is the Access client of the remote channel. Every grant in
// an Authorize or RenewGrant answer goes through the PEP's checkGrant, the
// data plane verification of IF-5 access-grant.md section 3 (the
// ray's own check on stream open is the NFR-SEC-03 counterpart),
// before the channel sees it: the shared verifier, the decision match and
// the binding to the channel's session (sid, session revocations). A grant
// that fails becomes a DENY_REASON_ERROR denial, so the channel ends with
// "access denied" (4403) instead of opening a stream with it; only an
// Authorize grant refused inside a scope revocation window is asked for
// again first (issue #439).
type verifiedAccess struct {
	edgev1.AccessServiceClient
	e *Edge
}

// Authorize also applies the per-user decision limiter of the PEP (section
// 8.3): the session is looked up first, so the user's decisions on the
// remote channel and on proxied applications share one allowance.
//
// The refusal is ResourceExhausted. Authorize runs after the WebSocket
// upgrade, so the WS6 channel ends such a channel with close code 4429
// (IF-7 remote-channel.md section 5, issue #376).
//
// RenewGrant is not limited per user: renewals are paced by the grant's
// renew_after, not by the client, and every grant being renewed was
// issued by an Authorize that the limiter allowed, so the client cannot
// raise the renewal rate past what the limit already bounds. Refusing a
// renewal would end the user's open sessions instead.
func (a verifiedAccess) Authorize(ctx context.Context, in *edgev1.AuthorizeRequest, opts ...grpc.CallOption) (*edgev1.AuthorizeResponse, error) {
	sess, err := a.e.auth.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: in.GetSessionToken(), Context: in.GetContext()})
	if err != nil {
		return nil, err
	}
	if !a.e.pep.allowUser(ctx, in.GetContext(), sess.GetSession()) {
		return nil, errUserRateLimited
	}
	// A grant refused only because it was issued inside the window of a
	// user or application scope revocation is asked for again once that
	// window ends, as PEP.Authorize does (access-grant.md section 3,
	// issue #439); the retries count as the one decision the limiter
	// allowed.
	var retryUntil time.Time // set at the first refusal
	for {
		res, err := a.AccessServiceClient.Authorize(ctx, in, opts...)
		if err != nil {
			return nil, err
		}
		err = a.check(res.GetDecision(), sess.GetSession(), in.GetContext(), in.GetApplicationId())
		if w, ok := a.e.pep.scopeWindowRetry(err, &retryUntil); ok {
			a.e.logger.InfoContext(ctx, "remote: grant issued inside a revocation window; authorizing again",
				"application_id", in.GetApplicationId(), "reissue_at", w.reissueAt, "wait", w.wait)
			if err := a.e.pep.pause(ctx, w.wait); err != nil {
				return nil, status.FromContextError(err).Err()
			}
			continue
		}
		if err != nil {
			a.e.logger.WarnContext(ctx, "remote: grant refused", "application_id", in.GetApplicationId(), "grant_jti", res.GetDecision().GetGrant().GetJti(), "error", err)
			res = &edgev1.AuthorizeResponse{Decision: refusedDecision()}
		}
		return res, nil
	}
}

func (a verifiedAccess) RenewGrant(ctx context.Context, in *edgev1.RenewGrantRequest, opts ...grpc.CallOption) (*edgev1.RenewGrantResponse, error) {
	res, err := a.AccessServiceClient.RenewGrant(ctx, in, opts...)
	if err != nil {
		return nil, err
	}
	refuse, err := a.refuse(ctx, res.GetDecision(), in.GetSessionToken(), in.GetContext(), in.GetApplicationId())
	if err != nil {
		return nil, err
	}
	if refuse {
		res = &edgev1.RenewGrantResponse{Decision: refusedDecision()}
	}
	return res, nil
}

// refuse reports whether the decision carries a grant that fails
// checkGrant for app and the session of token. A failing session lookup
// is returned as the call's error, as the channel treats Authorize errors.
func (a verifiedAccess) refuse(ctx context.Context, d *edgev1.Decision, token string, rc *edgev1.RequestContext, appID string) (bool, error) {
	g := d.GetGrant()
	if g == nil {
		return false, nil
	}
	sess, err := a.e.auth.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: token, Context: rc})
	if err != nil {
		return false, err
	}
	return a.refuseFor(ctx, d, sess.GetSession(), rc, appID), nil
}

// refuseFor is refuse with the session already looked up.
func (a verifiedAccess) refuseFor(ctx context.Context, d *edgev1.Decision, s *edgev1.Session, rc *edgev1.RequestContext, appID string) bool {
	if err := a.check(d, s, rc, appID); err != nil {
		a.e.logger.WarnContext(ctx, "remote: grant refused", "application_id", appID, "grant_jti", d.GetGrant().GetJti(), "error", err)
		return true
	}
	return false
}

// check is the checkGrant refusal of the grant in d for app and session s,
// nil when d carries no grant or the grant passes.
func (a verifiedAccess) check(d *edgev1.Decision, s *edgev1.Session, rc *edgev1.RequestContext, appID string) error {
	g := d.GetGrant()
	if g == nil {
		return nil
	}
	_, err := a.e.pep.checkGrant(g, &edgev1.Application{ApplicationId: appID}, s, contextHash(rc))
	return err
}

func refusedDecision() *edgev1.Decision {
	return &edgev1.Decision{Outcome: &edgev1.Decision_Denial{Denial: &edgev1.Denial{Reason: edgev1.DenyReason_DENY_REASON_ERROR}}}
}
