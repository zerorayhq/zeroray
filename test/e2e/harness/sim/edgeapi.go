package sim

import (
	"context"
	"crypto/sha256"
	"net/url"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
	"github.com/zerorayhq/zeroray/internal/ray/agent/agenttest"
)

const (
	sessionIdle     = 30 * time.Minute
	sessionLifetime = 10 * time.Hour
	grantLifetime   = 5 * time.Minute
)

var errUnauthenticated = status.Error(codes.Unauthenticated, "unknown or ended session")

// programEdgeAPI makes the Edge API fake answer like the control plane
// for the requests of the real data plane (IF-2): configuration and
// revocation streams, login and sessions, the launcher, decisions with
// signed access grants, the enrollment relay and the tunnel registry.
func (s *System) programEdgeAPI() {
	api := s.edgeAPI
	api.Handle(edgev1.ConfigService_WatchConfig_FullMethodName, fakes.ServerStream(
		func(ctx context.Context, _ *edgev1.WatchConfigRequest, send func(*edgev1.WatchConfigResponse) error) error {
			for {
				s.mu.Lock()
				snap, changed := s.snapshot(), s.configCh
				s.mu.Unlock()
				if err := send(snap); err != nil {
					return err
				}
				select {
				case <-ctx.Done():
					return nil
				case <-changed:
				}
			}
		}))
	api.Handle(edgev1.AccessService_WatchRevocations_FullMethodName, fakes.ServerStream(
		func(ctx context.Context, req *edgev1.WatchRevocationsRequest, send func(*edgev1.WatchRevocationsResponse) error) error {
			after, replayed := req.GetAfterSequence(), false
			for {
				s.mu.Lock()
				var batch []*edgev1.Revocation
				for _, r := range s.revs {
					if r.GetSequence() > after {
						batch = append(batch, r)
					}
				}
				changed := s.revCh
				s.mu.Unlock()
				if len(batch) > 0 || !replayed {
					if err := send(&edgev1.WatchRevocationsResponse{Revocations: batch, ReplayComplete: !replayed}); err != nil {
						return err
					}
					replayed = true
					if n := len(batch); n > 0 {
						after = batch[n-1].GetSequence()
					}
				}
				select {
				case <-ctx.Done():
					return nil
				case <-changed:
				}
			}
		}))
	api.Handle(edgev1.AuthService_StartLogin_FullMethodName, fakes.Unary(s.startLogin))
	api.Handle(edgev1.AuthService_CompleteLogin_FullMethodName, fakes.Unary(s.completeLogin))
	api.Handle(edgev1.AuthService_GetSession_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.GetSessionRequest) (*edgev1.GetSessionResponse, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			sess := s.liveSession(r.GetSessionToken())
			if sess == nil {
				return nil, errUnauthenticated
			}
			return &edgev1.GetSessionResponse{Session: s.sessionProto(sess)}, nil
		}))
	api.Handle(edgev1.AuthService_Logout_FullMethodName, fakes.Unary(s.logout))
	api.Handle(edgev1.AccessService_ListApplications_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.ListApplicationsRequest) (*edgev1.ListApplicationsResponse, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			sess := s.liveSession(r.GetSessionToken())
			if sess == nil {
				return nil, errUnauthenticated
			}
			out := &edgev1.ListApplicationsResponse{}
			for _, app := range sortedApps(s.apps) {
				if s.decide(sess, app, r.GetContext()) == "" { // FR-ACC-04, FR-POL-01
					out.Applications = append(out.Applications, &edgev1.PortalApplication{
						ApplicationId: app.Id.String(), Name: app.Name, Description: deref(app.Description),
						Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTP, LaunchUrl: s.AppURL(app.Slug),
					})
				}
			}
			return out, nil
		}))
	api.Handle(edgev1.AccessService_Authorize_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.AuthorizeRequest) (*edgev1.AuthorizeResponse, error) {
			d, err := s.decision(r.GetSessionToken(), r.GetApplicationId(), r.GetContext())
			if err != nil {
				return nil, err
			}
			return &edgev1.AuthorizeResponse{Decision: d}, nil
		}))
	api.Handle(edgev1.AccessService_RenewGrant_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.RenewGrantRequest) (*edgev1.RenewGrantResponse, error) {
			d, err := s.decision(r.GetSessionToken(), r.GetApplicationId(), r.GetContext())
			if err != nil {
				return nil, err
			}
			return &edgev1.RenewGrantResponse{Decision: d}, nil
		}))
	api.Handle(edgev1.EnrollmentService_Enroll_FullMethodName, fakes.Unary(s.enroll))
	api.Handle(edgev1.TunnelRegistryService_ReportTunnels_FullMethodName, fakes.ClientStream(
		func(_ context.Context, recv func() (*edgev1.ReportTunnelsRequest, error)) (*edgev1.ReportTunnelsResponse, error) {
			for {
				r, err := recv()
				if err != nil {
					return &edgev1.ReportTunnelsResponse{}, nil //nolint:nilerr // end of the report stream
				}
				s.applyTunnelReport(r)
			}
		}))
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// liveSession returns the session of a token unless it ended. Callers hold
// s.mu.
func (s *System) liveSession(token string) *session {
	sess := s.sessions[token]
	if sess == nil || sess.ended {
		return nil
	}
	return sess
}

func (s *System) sessionProto(sess *session) *edgev1.Session {
	u := sess.user
	out := &edgev1.Session{
		SessionId: sess.id.String(),
		User: &edgev1.User{UserId: u.id.String(), IdpId: s.idpID.String(), Subject: u.subject,
			DisplayName: u.name, Email: u.name + "@sim.test"},
		Amr:           simAMR,
		CreatedAt:     timestamp(sess.created),
		IdleExpiresAt: timestamp(time.Now().Add(sessionIdle)),
		ExpiresAt:     timestamp(sess.created.Add(sessionLifetime)),
	}
	for _, g := range u.groups {
		out.Groups = append(out.Groups, &edgev1.Group{GroupId: s.groupIDs[g].String(), ExternalId: g, DisplayName: g})
	}
	return out
}

// startLogin begins an authorization code login at the simulated identity
// provider (flow A step 1).
func (s *System) startLogin(_ context.Context, r *edgev1.StartLoginRequest) (*edgev1.StartLoginResponse, error) {
	if id := r.GetIdpId(); id != "" && id != s.idpID.String() {
		return nil, status.Error(codes.NotFound, "unknown identity provider")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pl := &pendingLogin{state: randHex(16), binding: randHex(24), returnURL: r.GetReturnUrl()}
	s.logins[pl.state] = pl
	return &edgev1.StartLoginResponse{
		AuthorizationUrl: "http://" + IdPHost + "/authorize?" + url.Values{
			"state": {pl.state}, "redirect_uri": {s.PortalURL() + "/api/portal/v1/auth/callback"},
		}.Encode(),
		BrowserBinding: pl.binding,
		IdpId:          s.idpID.String(),
		ExpiresAt:      timestamp(time.Now().Add(10 * time.Minute)),
	}, nil
}

// completeLogin redeems the authorization code and creates the session
// (flow A steps 2 and 3, FR-AUD-01 login event).
func (s *System) completeLogin(_ context.Context, r *edgev1.CompleteLoginRequest) (*edgev1.CompleteLoginResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pl := s.codes[r.GetCode()]
	delete(s.codes, r.GetCode())
	if r.GetError() != "" || pl == nil || pl.state != r.GetState() || pl.binding != r.GetBrowserBinding() {
		return nil, status.Error(codes.Unauthenticated, "login not completed")
	}
	sess := &session{id: mustV7(), token: randHex(32), user: pl.user, created: time.Now().UTC(), apps: map[uuid.UUID]bool{}}
	s.sessions[sess.token] = sess
	s.sessByID[sess.id] = sess
	s.appendAudit(adminapi.AuditEventClassAuth, "login", "success", sess, map[string]any{"type": "session", "id": sess.id.String()}, nil)
	return &edgev1.CompleteLoginResponse{SessionToken: sess.token, Session: s.sessionProto(sess), ReturnUrl: pl.returnURL}, nil
}

// logout ends the session, audits the end of every application session
// and publishes the revocation that every data plane replica applies
// (FR-IDN-06).
func (s *System) logout(_ context.Context, r *edgev1.LogoutRequest) (*edgev1.LogoutResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.liveSession(r.GetSessionToken())
	if sess == nil {
		return nil, errUnauthenticated
	}
	sess.ended = true
	s.appendAudit(adminapi.AuditEventClassAuth, "logout", "success", sess, map[string]any{"type": "session", "id": sess.id.String()}, nil)
	for _, app := range sortedApps(s.apps) {
		if sess.apps[*app.Id] {
			s.appendAudit(adminapi.AuditEventClassAccess, "session_end", "success", sess,
				map[string]any{"type": "application", "id": app.Id.String()}, map[string]any{"reason": "logout"})
		}
	}
	now := time.Now()
	sum := sha256.Sum256([]byte(sess.token))
	s.revs = append(s.revs, &edgev1.Revocation{
		Sequence: uint64(len(s.revs) + 1), Target: &edgev1.Revocation_SessionTokenSha256{SessionTokenSha256: sum[:]},
		Reason: edgev1.RevocationReason_REVOCATION_REASON_LOGOUT, RevokedAt: timestamp(now),
		KeepUntil: timestamp(sess.created.Add(sessionLifetime)), SessionId: sess.id.String(),
	})
	close(s.revCh)
	s.revCh = make(chan struct{})
	return &edgev1.LogoutResponse{EndSessionUrl: "http://" + IdPHost + "/logout"}, nil
}

var denyReasons = map[string]edgev1.DenyReason{
	"policy_denied":          edgev1.DenyReason_DENY_REASON_POLICY_DENIED,
	"second_factor_required": edgev1.DenyReason_DENY_REASON_SECOND_FACTOR_REQUIRED,
	"no_policy":              edgev1.DenyReason_DENY_REASON_NO_POLICY,
	"policy_invalid":         edgev1.DenyReason_DENY_REASON_POLICY_INVALID,
	"application_disabled":   edgev1.DenyReason_DENY_REASON_APPLICATION_DISABLED,
}

// decision evaluates and audits an access decision and signs the access
// grant the ray verifies (flow A step 6, IF-5).
func (s *System) decision(token, appID string, rc *edgev1.RequestContext) (*edgev1.Decision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.liveSession(token)
	if sess == nil {
		return nil, errUnauthenticated
	}
	id, err := uuid.Parse(appID)
	app := s.apps[id]
	if err != nil || app == nil {
		return nil, status.Error(codes.NotFound, "unknown application")
	}
	if reason := s.authorize(sess, app, rc); reason != "" {
		return &edgev1.Decision{Outcome: &edgev1.Decision_Denial{Denial: &edgev1.Denial{
			Reason: denyReasons[reason], DecisionId: mustV7().String()}}}, nil
	}
	sess.apps[id] = true
	now := time.Now().Truncate(time.Second)
	jti := mustV7().String()
	group := app.RayGroupId.String()
	// The ctx claim binds the grant to the client the edge sees (IF-5
	// section 2.1), as the control plane's PDP computes it.
	ctxHash, err := grant.ContextHash(rc.GetClientIp(), rc.GetUserAgent())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "request context has no valid client IP")
	}
	tok := s.pki.Grant(s.t, agenttest.GrantSpec{JTI: jti, SID: sess.id.String(), Sub: sess.user.id.String(),
		App: appID, CG: group, IAT: now, Lifetime: grantLifetime, Ctx: ctxHash})
	return &edgev1.Decision{Outcome: &edgev1.Decision_Grant{Grant: &edgev1.AccessGrant{
		Token: tok, Jti: jti, ApplicationId: appID, RayGroupId: group,
		IssuedAt: timestamp(now), ExpiresAt: timestamp(now.Add(grantLifetime)), RenewAfter: timestamp(now.Add(grantLifetime * 4 / 5)),
		Flags: &commonv1.GrantFlags{},
	}}}, nil
}

// applyTunnelReport sets the rays' state from the tunnel server's
// registry report (section 5.4): online while at least one tunnel is
// connected.
func (s *System) applyTunnelReport(r *edgev1.ReportTunnelsRequest) {
	type tun = struct {
		ConnectedSince   time.Time `json:"connected_since"`
		DataplaneReplica string    `json:"dataplane_replica"`
	}
	up := map[string][]tun{}
	for _, t := range r.GetTunnels() {
		if t.GetState() == edgev1.TunnelState_TUNNEL_STATE_CONNECTED {
			up[t.GetRayId()] = append(up[t.GetRayId()], tun{ConnectedSince: t.GetConnectedAt().AsTime().UTC(), DataplaneReplica: "sim-dataplane-0"})
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for id, c := range s.rays {
		if ts := up[id.String()]; len(ts) > 0 {
			c.State, c.Tunnels, c.LastSeenAt = ptr(adminapi.RayStateOnline), &ts, &now
		} else if r.GetFull() {
			c.State, c.Tunnels = ptr(adminapi.RayStateOffline), nil
		}
	}
}
