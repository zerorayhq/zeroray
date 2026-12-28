package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// adminAuthHandlers serves the "Admin authentication" area (section 5.2,
// FR-ADM-02, ADR-0044): admin login through OIDC with the provider's admin
// client, the break-glass account, logout and the current principal.
type adminAuthHandlers struct{ s *Service }

var _ contracts.AdminAuthenticationHandlers = (*adminAuthHandlers)(nil)

// errNoAdminRole is the answer when a user's groups map to no admin role.
var errNoAdminRole = problem.New(problem.KindPermissionDenied, "your groups grant no administration role")

func (h *adminAuthHandlers) GetAdminLoginOptions(ctx context.Context, _ adminapi.GetAdminLoginOptionsRequestObject) (adminapi.GetAdminLoginOptionsResponseObject, error) {
	out := adminapi.GetAdminLoginOptions200JSONResponse{
		Providers: []struct {
			DisplayName string              `json:"display_name"`
			Id          adminapi.ResourceId `json:"id"`
		}{},
		BreakGlassEnabled: h.s.breakGlassEnabled(ctx),
	}
	if h.s.cfg.AdminURL == "" {
		return out, nil
	}
	rows, err := h.s.db.Query(ctx, `SELECT id, display_name FROM identity_providers
		WHERE enabled AND admin_client_id IS NOT NULL ORDER BY display_name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out.Providers = append(out.Providers, struct {
			DisplayName string              `json:"display_name"`
			Id          adminapi.ResourceId `json:"id"`
		}{name, id})
	}
	return out, rows.Err()
}

// adminOrigin is the configured admin origin without a trailing slash.
func (s *Service) adminOrigin() string { return strings.TrimSuffix(s.cfg.AdminURL, "/") }

// validAdminReturn accepts a path inside the admin origin only (open
// redirect prevention, section 8.3).
func validAdminReturn(p string) bool {
	if p == "" || p[0] != '/' || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n\t") {
		return false
	}
	u, err := url.Parse(p)
	return err == nil && u.Scheme == "" && u.Host == "" && u.User == nil
}

func (h *adminAuthHandlers) StartAdminLogin(ctx context.Context, r adminapi.StartAdminLoginRequestObject) (adminapi.StartAdminLoginResponseObject, error) {
	s := h.s
	src := adminSourceFrom(ctx)
	if !s.limiter.allow("admin-start/" + src.ClientIP) {
		return nil, problem.New(problem.KindTooManyRequests, "too many login attempts")
	}
	if _, ok := adminRequestFrom(ctx); !ok || s.cfg.AdminURL == "" {
		return nil, problem.New(problem.KindInvalidArgument, "admin login through an identity provider is not configured")
	}
	ret := defaultAdminReturn
	if r.Params.ReturnTo != nil {
		if !validAdminReturn(*r.Params.ReturnTo) {
			return nil, problem.New(problem.KindInvalidArgument, "return_to must be a path inside the admin UI")
		}
		ret = *r.Params.ReturnTo
	}
	p, err := s.loadIdP(ctx, s.db, r.Params.Idp.String())
	if errors.Is(err, contracts.ErrNotFound) || (err == nil && (!p.Enabled || p.AdminClientID == nil)) {
		return nil, problem.New(problem.KindInvalidArgument, "unknown or disabled identity provider, or no admin client")
	}
	if err != nil {
		return nil, err
	}
	origin := s.adminOrigin()
	st, err := s.newLoginTransaction(ctx, p, sessionKindAdmin, origin+adminCallbackPath, origin+ret, "", false)
	if err != nil {
		return nil, err
	}
	return startAdminLoginRedirect{redirectResponse{
		location: st.AuthorizationURL,
		cookies:  []string{loginCookie(st.BrowserBinding, s.cfg.LoginTTL)},
	}}, nil
}

// adminContextHash records the client address and user agent an admin
// session was created from (the sessions column is shared with portal
// sessions). Admin sessions are not bound to it: administrators move
// between addresses inside the management network (ADR-0044 decision 9).
func adminContextHash(src requestSource) []byte {
	h := sha256.Sum256([]byte(src.ClientIP + "\x00" + src.UserAgent))
	return h[:]
}

func (h *adminAuthHandlers) CompleteAdminLogin(ctx context.Context, r adminapi.CompleteAdminLoginRequestObject) (adminapi.CompleteAdminLoginResponseObject, error) {
	s := h.s
	ar, ok := adminRequestFrom(ctx)
	if !ok {
		return nil, problem.New(problem.KindInvalidArgument, "admin login is not configured")
	}
	src := adminSourceFrom(ctx)
	deref := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	res, err := s.completeLogin(ctx, sessionKindAdmin, deref(r.Params.Code), r.Params.State, ar.loginCookie,
		deref(r.Params.Error), deref(r.Params.ErrorDescription), "", src, adminContextHash(src))
	if errors.Is(err, errLoginFailed) {
		err = problem.New(problem.KindInvalidArgument, "login failed")
	}
	if err != nil {
		if ar.navigate {
			return completeAdminLoginRedirect{s.adminLoginFailedRedirect(err, src.RequestID)}, nil
		}
		return nil, err
	}
	return completeAdminLoginRedirect{redirectResponse{
		location: res.ReturnURL,
		cookies:  []string{sessionCookie(res.Token, res.Row.ExpiresAt), clearCookie(adminLoginCookie)},
	}}, nil
}

// adminLoginFailedRedirect sends a browser whose admin login failed to the
// admin UI's sign-in page with the reason and the request ID (#395,
// FR-ADM-02): login_error is no_admin_role (403), rate_limited (429) or
// login_failed (anything else); request_id is the request's ID from the
// same request source as the audit event, so the two match. The login cookie is cleared, so the
// next attempt starts afresh. API clients keep the problem answer.
func (s *Service) adminLoginFailedRedirect(err error, requestID string) redirectResponse {
	code := "login_failed"
	switch problem.KindOf(err) {
	case problem.KindPermissionDenied:
		code = "no_admin_role"
	case problem.KindTooManyRequests:
		code = "rate_limited"
	case problem.KindInternal:
		s.log.Error("identity: admin login failed", slog.Any("error", err))
	}
	q := url.Values{"login_error": {code}}
	if requestID != "" && logging.ValidRequestID(requestID) {
		q.Set("request_id", requestID)
	}
	return redirectResponse{
		location: s.adminOrigin() + defaultAdminReturn + "?" + q.Encode(),
		cookies:  []string{clearCookie(adminLoginCookie)},
	}
}

func (h *adminAuthHandlers) BreakGlassLogin(ctx context.Context, r adminapi.BreakGlassLoginRequestObject) (adminapi.BreakGlassLoginResponseObject, error) {
	if r.Body == nil {
		return nil, problem.New(problem.KindInvalidArgument, "missing body")
	}
	deref := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	token, expires, err := h.s.breakGlassLogin(ctx, r.Body.Username, deref(r.Body.Password), deref(r.Body.TotpCode), adminSourceFrom(ctx))
	if err != nil {
		return nil, err
	}
	return adminapi.BreakGlassLogin204Response{
		Headers: adminapi.BreakGlassLogin204ResponseHeaders{SetCookie: ptr(sessionCookie(token, expires))},
	}, nil
}

func (h *adminAuthHandlers) AdminLogout(ctx context.Context, _ adminapi.AdminLogoutRequestObject) (adminapi.AdminLogoutResponseObject, error) {
	p, ok := principalFrom(ctx)
	if !ok || p.SessionID == "" {
		return adminapi.AdminLogout401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: adminapi.UnauthorizedApplicationProblemPlusJSONResponse(problemUnauthorized(ctx)),
		}, nil
	}
	info := endInfo{src: adminSourceFrom(ctx)}
	var err error
	if string(p.Type) == PrincipalBreakGlass {
		err = h.s.endBreakGlassSession(ctx, p.SessionID, endLogout, info)
	} else {
		_, err = h.s.endSessionByID(ctx, p.SessionID, endLogout, info)
		if errors.Is(err, contracts.ErrNotFound) {
			err = nil
		}
	}
	if err != nil {
		return nil, err
	}
	return adminapi.AdminLogout204Response{
		Headers: adminapi.AdminLogout204ResponseHeaders{SetCookie: ptr(clearCookie(AdminSessionCookie))},
	}, nil
}

func (h *adminAuthHandlers) GetCurrentPrincipal(ctx context.Context, _ adminapi.GetCurrentPrincipalRequestObject) (adminapi.GetCurrentPrincipalResponseObject, error) {
	p, ok := principalFrom(ctx)
	if !ok {
		return adminapi.GetCurrentPrincipal401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: adminapi.UnauthorizedApplicationProblemPlusJSONResponse(problemUnauthorized(ctx)),
		}, nil
	}
	id, err := uuid.Parse(p.ID)
	if err != nil {
		return nil, err
	}
	out := adminapi.GetCurrentPrincipal200JSONResponse{
		Type:  p.Type,
		Id:    id,
		Roles: append([]adminapi.PrincipalRoles{}, p.Roles...),
	}
	if p.Name != "" {
		out.DisplayName = ptr(p.Name)
	}
	if p.IdpID != "" {
		idp, err := uuid.Parse(p.IdpID)
		if err == nil {
			out.IdpId = &idp
		}
	}
	var exp time.Time
	switch {
	case p.Type == adminapi.PrincipalTypeApiToken:
		err = h.s.db.QueryRow(ctx, `SELECT expires_at FROM api_tokens WHERE id = $1`, p.ID).Scan(&exp)
	case p.SessionID != "" && string(p.Type) == PrincipalBreakGlass:
		err = h.s.db.QueryRow(ctx, `SELECT LEAST(idle_expires_at, expires_at) FROM break_glass_sessions WHERE id = $1`,
			p.SessionID).Scan(&exp)
	case p.SessionID != "":
		var email string
		err = h.s.db.QueryRow(ctx, `SELECT LEAST(s.idle_expires_at, s.expires_at), u.email FROM sessions s
			JOIN users u ON u.id = s.user_id WHERE s.id = $1`, p.SessionID).Scan(&exp, &email)
		if email != "" {
			out.Email = ptr(email)
		}
	default:
		err = pgx.ErrNoRows // the break-glass bearer token has no expiry
	}
	if err == nil {
		out.SessionExpiresAt = ptr(exp.UTC())
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if p.SessionID != "" {
		if ar, ok := adminRequestFrom(ctx); ok && ar.sessionCookie != "" {
			out.CsrfToken = ptr(csrfToken(ar.sessionCookie))
		}
	}
	return out, nil
}
