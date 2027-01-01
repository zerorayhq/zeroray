package edge

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

const portalAPIBase = "/api/portal/v1"

// promptLogin is the only accepted /auth/start prompt value (IF-6,
// FR-IDN-04).
const promptLogin = "login"

// problemBody is RFC 9457 problem details with the IF-6 extension members.
type problemBody struct {
	Type              string `json:"type"`
	Title             string `json:"title"`
	Status            int    `json:"status"`
	Detail            string `json:"detail,omitempty"`
	Code              string `json:"code"`
	RequestID         string `json:"request_id,omitempty"`
	Reason            string `json:"reason,omitempty"`
	RetryAfterSeconds int    `json:"retry_after_seconds,omitempty"`
	// cause is the internal reason (for example the control plane's error
	// message); it is logged, never sent to the browser.
	cause string
}

func writeProblem(w http.ResponseWriter, r *http.Request, p problemBody) {
	p.Type = problem.TypeBase + p.Type
	p.RequestID = logging.RequestID(r.Context())
	if n, ok := r.Context().Value(answerNoteKey{}).(*answerNote); ok {
		n.edge, n.code, n.detail, n.cause = true, p.Code, p.Detail, p.cause
	}
	w.Header().Set("Content-Type", problem.ContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

var (
	probUnauthenticated = problemBody{Type: "unauthenticated", Title: "Login required", Status: http.StatusUnauthorized, Code: "unauthenticated"}
	probCSRF            = problemBody{Type: "csrf", Title: "CSRF token invalid", Status: http.StatusForbidden, Code: "csrf_token_invalid"}
	probNotFound        = problemBody{Type: "not-found", Title: "Not found", Status: http.StatusNotFound, Code: "not_found"}
	probUnavailable     = problemBody{Type: "unavailable", Title: "Service unavailable", Status: http.StatusServiceUnavailable, Code: "controlplane_unavailable"}
)

func probBadRequest(code, detail string) problemBody {
	return problemBody{Type: "bad-request", Title: "Bad request", Status: http.StatusBadRequest, Code: code, Detail: detail}
}

// rpcProblem maps an Edge API error of a portal call to problem details.
// The error's message is kept as the logged cause.
func rpcProblem(err error) problemBody {
	var p problemBody
	switch status.Code(err) {
	case codes.Unauthenticated:
		p = probUnauthenticated
	case codes.InvalidArgument:
		p = probBadRequest("bad_request", "")
	case codes.ResourceExhausted:
		p = problemBody{Type: "rate-limited", Title: "Too many requests", Status: http.StatusTooManyRequests, Code: "rate_limited"}
	default:
		p = probUnavailable
	}
	if err != nil {
		p.cause = err.Error()
	}
	return p
}

func setPortalSecurityHeaders(w http.ResponseWriter, portalHost string) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
		"connect-src 'self' wss://"+portalHost+"; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
}

// servePortal serves the portal host: the Portal API, the remote session
// endpoint of WS6 and the portal assets of WS8 (section 5.4, IF-6).
func (e *Edge) servePortal(w http.ResponseWriter, r *http.Request, cfg *Config) {
	setPortalSecurityHeaders(w, cfg.PortalHost())
	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, portalAPIBase+"/"):
		e.servePortalAPI(w, r, cfg, strings.TrimPrefix(p, portalAPIBase))
	case strings.HasPrefix(p, remotePrefix):
		// The IF-7 remote session channel of WS6.
		e.remoteActive.enter()
		defer e.remoteActive.leave()
		e.remote.ServeHTTP(w, r)
	default:
		e.serveAssets(w, r)
	}
}

func (e *Edge) servePortalAPI(w http.ResponseWriter, r *http.Request, cfg *Config, path string) {
	get, post := r.Method == http.MethodGet || r.Method == http.MethodHead, r.Method == http.MethodPost
	switch {
	case path == "/login-options" && get:
		e.loginOptions(w, r, cfg)
	case path == "/auth/start" && get:
		e.authStart(w, r, cfg)
	case path == "/auth/callback" && get:
		e.authCallback(w, r, cfg)
	case path == "/me" && get:
		e.me(w, r)
	case path == "/applications" && get:
		e.listApplications(w, r, cfg)
	case strings.HasPrefix(path, "/applications/") && strings.HasSuffix(path, ":launch") && post:
		e.launch(w, r, cfg, strings.TrimSuffix(strings.TrimPrefix(path, "/applications/"), ":launch"))
	case path == "/requestable-applications" && get:
		e.listRequestableApplications(w, r)
	case path == "/access-requests" && get:
		e.listAccessRequests(w, r)
	case path == "/access-requests" && post:
		e.createAccessRequest(w, r)
	case strings.HasPrefix(path, "/access-requests/") && strings.HasSuffix(path, ":cancel") && post:
		e.cancelAccessRequest(w, r, strings.TrimSuffix(strings.TrimPrefix(path, "/access-requests/"), ":cancel"))
	case path == "/logout" && post:
		e.logout(w, r)
	default:
		writeProblem(w, r, probNotFound)
	}
}

func (e *Edge) serveAssets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeProblem(w, r, probNotFound)
		return
	}
	if e.portal != nil {
		e.portal.ServeHTTP(w, r)
		return
	}
	if r.URL.Path != "/" {
		writeProblem(w, r, probNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>ZeroRay</title></head><body><p>ZeroRay portal</p></body></html>\n")
}

// rateLimited applies the per-IP limiter of section 8.3 to a portal or
// application host request, answers 429 when it refuses and audits the
// start of a lockout as auth.lockout.
func (e *Edge) rateLimited(w http.ResponseWriter, r *http.Request) bool {
	ok, retry, lockStart := e.limiter.take(clientIP(r), e.clock(), true)
	if ok {
		return false
	}
	if lockStart {
		e.ipLockout(r)
	}
	writeRateLimited(w, r, retry)
	return true
}

// enrollAttempt is the response to one request of the IF-4 relay of
// endpoint ("enroll" or "renew") on the tunnel hostname. A failed answer
// counts for the attempts detail of system.lockout (audit-cef-mapping.md
// section 3: failures counted in the window); a refusal of the per-IP
// limiter is counted by the limiter itself.
type enrollAttempt struct {
	statusRecorder
	e        *Edge
	endpoint string
	key      string
	limited  bool
}

func (e *Edge) newEnrollAttempt(w http.ResponseWriter, r *http.Request, endpoint string) *enrollAttempt {
	return &enrollAttempt{statusRecorder: statusRecorder{ResponseWriter: w}, e: e, endpoint: endpoint, key: endpoint + ":" + clientIP(r)}
}

// done counts the attempt as failed when it was answered with an error
// that the limiter did not give. Call it when the handler returns.
func (a *enrollAttempt) done() {
	if !a.limited && a.code >= http.StatusBadRequest {
		a.e.limiter.fail(a.key, a.e.clock())
	}
}

// enrollRateLimited applies the per-IP limiter of section 8.3 to the
// attempt a. Each endpoint has its own bucket per client IP, apart from the
// portal's, so one system.lockout is written per lockout window of that
// endpoint (audit-cef-mapping.md section 3).
func (e *Edge) enrollRateLimited(a *enrollAttempt, r *http.Request) bool {
	ok, retry, lockStart, failures := e.limiter.takeCounted(a.key, e.clock(), true)
	if ok {
		return false
	}
	a.limited = true
	if lockStart {
		e.enrollmentLockout(r, a.endpoint, retry, failures)
	}
	writeRateLimited(a, r, retry)
	return true
}

func writeRateLimited(w http.ResponseWriter, r *http.Request, retry int) {
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	writeProblem(w, r, problemBody{Type: "rate-limited", Title: "Too many requests", Status: http.StatusTooManyRequests, Code: "rate_limited"})
}

func (e *Edge) loginOptions(w http.ResponseWriter, r *http.Request, cfg *Config) {
	type provider struct {
		ID          string `json:"id"`
		DisplayName string `json:"display_name"`
	}
	out := struct {
		Providers []provider `json:"providers"`
		RoutedIdp *string    `json:"routed_idp"`
	}{Providers: []provider{}}
	idps := cfg.Snapshot.GetIdentityProviders()
	for _, p := range idps {
		out.Providers = append(out.Providers, provider{ID: p.GetIdpId(), DisplayName: p.GetDisplayName()})
	}
	if id := routedIdP(r.URL.Query().Get("login_hint"), idps); id != "" {
		out.RoutedIdp = &id
	}
	writeJSON(w, http.StatusOK, out)
}

// validReturnTo accepts absolute https URLs on the portal host or a
// configured application hostname only (open redirect prevention,
// section 8.3). It returns the URL and whether it is on an application host.
func validReturnTo(raw string, cfg *Config) (*url.URL, bool, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || u.Opaque != "" {
		return nil, false, false
	}
	h := strings.ToLower(u.Hostname())
	if h == cfg.PortalHost() {
		return u, false, true
	}
	if cfg.IsApplicationHost(h) {
		return u, true, true
	}
	return nil, false, false
}

// sessionFromPortal returns the portal session token and the session, or
// an empty token when the cookie is missing or the session is not valid.
func (e *Edge) sessionFromPortal(r *http.Request) (string, *edgev1.Session, error) {
	token := cookieValue(r, CookiePortal)
	if token == "" {
		return "", nil, nil
	}
	resp, err := e.auth.GetSession(r.Context(), &edgev1.GetSessionRequest{SessionToken: token, Context: requestContext(r), Touch: true})
	if err != nil {
		if status.Code(err) == codes.Unauthenticated {
			return "", nil, nil
		}
		return "", nil, err
	}
	return token, resp.GetSession(), nil
}

// redirectToLogin sends the browser to the portal login page (IF-6
// /auth/start, #147): /?return_to=&binding=&login_hint=, each only when
// set. return_to and binding have passed authStart's validation; the
// login page sends them back to /auth/start with the chosen provider,
// which validates them again. prompt=login travels the same way
// (FR-IDN-04).
func (e *Edge) redirectToLogin(w http.ResponseWriter, r *http.Request, retURL, binding, hint, prompt string) {
	v := url.Values{}
	if prompt != "" {
		v.Set("prompt", prompt)
	}
	if retURL != "" {
		v.Set("return_to", retURL)
	}
	if binding != "" {
		v.Set("binding", binding)
	}
	if hint != "" {
		v.Set("login_hint", hint)
	}
	next := "/"
	if len(v) > 0 {
		next += "?" + v.Encode()
	}
	http.Redirect(w, r, next, http.StatusFound)
}

// routedIdP returns the identity provider whose email domains match the
// domain of login_hint (home realm discovery, as GET /login-options), or
// "".
func routedIdP(hint string, idps []*edgev1.IdentityProvider) string {
	domain := strings.ToLower(hint)
	if i := strings.LastIndexByte(domain, '@'); i >= 0 {
		domain = domain[i+1:]
	}
	if domain == "" {
		return ""
	}
	for _, p := range idps {
		for _, d := range p.GetEmailDomains() {
			if strings.EqualFold(d, domain) {
				return p.GetIdpId()
			}
		}
	}
	return ""
}

func (e *Edge) authStart(w http.ResponseWriter, r *http.Request, cfg *Config) {
	if e.rateLimited(w, r) {
		return
	}
	q := r.URL.Query()
	// prompt=login forces a new identity provider login even with a portal
	// session (IF-6 /auth/start, FR-IDN-04).
	prompt := q.Get("prompt")
	if q.Has("prompt") && prompt != promptLogin {
		writeProblem(w, r, probBadRequest("prompt_invalid", "prompt must be login."))
		return
	}
	var ret *url.URL
	onApp := false
	if raw := q.Get("return_to"); raw != "" {
		var ok bool
		if ret, onApp, ok = validReturnTo(raw, cfg); !ok {
			writeProblem(w, r, probBadRequest("return_to_not_allowed", "return_to must be on the portal host or an application hostname."))
			return
		}
	}
	binding := ""
	if onApp {
		// ADR-0043 decision 2: an application host return needs the
		// binding of that host's handoff cookie.
		if binding = q.Get("binding"); !validBinding(binding) {
			writeProblem(w, r, probBadRequest("handoff_binding_required", "return_to on an application host requires a handoff binding."))
			return
		}
	}
	token := ""
	if prompt == "" {
		var err error
		if token, _, err = e.sessionFromPortal(r); err != nil {
			writeProblem(w, r, rpcProblem(err))
			return
		}
	}
	if token != "" {
		if ret == nil {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		if !onApp {
			http.Redirect(w, r, ret.String(), http.StatusFound) //nolint:gosec // G710: ret passed validReturnTo (portal or configured application host).
			return
		}
		host := strings.ToLower(ret.Hostname())
		app := cfg.Application(cfg.Route(host).GetApplicationId())
		if app == nil {
			writeProblem(w, r, probBadRequest("return_to_not_allowed", "return_to names an unknown application."))
			return
		}
		e.handoff(w, r, token, app, host, ret.RequestURI(), binding)
		return
	}
	// No session, or prompt=login: start the identity provider login (flow
	// A step 1). With prompt=login the session cookie stays until
	// /auth/callback replaces it.
	idp := q.Get("idp")
	if idp != "" && !isUUID(idp) {
		writeProblem(w, r, probBadRequest("invalid_idp", "idp must be an identity provider ID."))
		return
	}
	retURL := ""
	if ret != nil {
		retURL = ret.String()
	}
	hint := q.Get("login_hint")
	if idp == "" {
		// IF-6 /auth/start (#147): a provider is selected by idp, by
		// login_hint routing to one, or because only one is enabled.
		// Otherwise the portal login page lists the providers and starts
		// the login with the chosen one (section 5.2, FR-IDN-02, #146).
		idps := cfg.Snapshot.GetIdentityProviders()
		idp = routedIdP(hint, idps)
		switch {
		case idp != "":
		case len(idps) == 1:
			idp = idps[0].GetIdpId()
		case len(idps) > 1:
			e.redirectToLogin(w, r, retURL, binding, hint, prompt)
			return
		}
	}
	resp, err := e.auth.StartLogin(r.Context(), &edgev1.StartLoginRequest{IdpId: idp, LoginHint: hint, ReturnUrl: retURL, Prompt: prompt, Context: requestContext(r)})
	if err != nil {
		writeProblem(w, r, rpcProblem(err))
		return
	}
	maxAge := 600
	if exp := resp.GetExpiresAt(); exp != nil {
		maxAge = max(1, int(time.Until(exp.AsTime()).Seconds()))
	}
	state, err := e.sealLoginState(loginState{BrowserBinding: resp.GetBrowserBinding(), Handoff: binding})
	if err != nil {
		writeProblem(w, r, probUnavailable)
		return
	}
	setCookie(w, CookieLogin, state, maxAge)
	http.Redirect(w, r, resp.GetAuthorizationUrl(), http.StatusFound)
}

// handoff authorizes the application for the portal session and redirects
// to its /.zeroray/auth with a one-time ticket, or to its denied page
// (flow A steps 5 and 6, IF-6). The ticket carries the handoff binding of
// the application host's cookie (ADR-0043).
func (e *Edge) handoff(w http.ResponseWriter, r *http.Request, token string, app *edgev1.Application, host, path, binding string) {
	_, denial, err := e.pep.Authorize(r.Context(), token, app, requestContext(r))
	if errors.Is(err, ErrUnauthenticated) {
		clearCookie(w, CookiePortal)
		v := url.Values{"return_to": {"https://" + host + path}, "binding": {binding}}
		http.Redirect(w, r, portalAPIBase+"/auth/start?"+v.Encode(), http.StatusFound)
		return
	}
	if err != nil {
		writeProblem(w, r, rpcProblem(err))
		return
	}
	if denial != nil {
		http.Redirect(w, r, deniedLocation("https://"+host, denyReason(denial.GetReason()), path), http.StatusFound) //nolint:gosec // G710: host is the configured application hostname; return_to passed localPath.
		return
	}
	t, _, err := e.issueTicket(token, app.GetApplicationId(), binding, time.Now())
	if err != nil {
		writeProblem(w, r, probUnavailable)
		return
	}
	// The ticket URL must not leak through Referer (ADR-0043 decision 5).
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, handoffURL(host, t, path), http.StatusFound) //nolint:gosec // G710: host is the configured application hostname.
}

func handoffURL(host, ticket, path string) string {
	v := url.Values{"ticket": {ticket}}
	if path != "" && path != "/" {
		v.Set("return_to", path)
	}
	return "https://" + host + "/.zeroray/auth?" + v.Encode()
}

func (e *Edge) authCallback(w http.ResponseWriter, r *http.Request, cfg *Config) {
	if e.rateLimited(w, r) {
		return
	}
	q := r.URL.Query()
	fail := func(code string) {
		clearCookie(w, CookieLogin)
		http.Redirect(w, r, "/error?code="+code+"&request_id="+url.QueryEscape(logging.RequestID(r.Context())), http.StatusFound)
	}
	if q.Get("state") == "" {
		fail("login_failed")
		return
	}
	// The login cookie lives exactly as long as the login transaction
	// (StartLogin's expires_at), so a callback without it most likely comes
	// after the sign-in took too long; the control plane still consumes and
	// audits the transaction.
	loginCookie := cookieValue(r, CookieLogin)
	state := e.openLoginState(loginCookie)
	resp, err := e.auth.CompleteLogin(r.Context(), &edgev1.CompleteLoginRequest{
		Code:             q.Get("code"),
		State:            q.Get("state"),
		BrowserBinding:   state.BrowserBinding,
		Error:            q.Get("error"),
		ErrorDescription: q.Get("error_description"),
		// The control plane ends this session after a successful
		// prompt=login login and ignores it otherwise (FR-IDN-04).
		PreviousSessionToken: cookieValue(r, CookiePortal),
		Context:              requestContext(r),
	})
	if err != nil {
		switch {
		case (status.Code(err) == codes.Unauthenticated || status.Code(err) == codes.InvalidArgument) && loginCookie == "":
			fail("login_expired")
		case status.Code(err) == codes.Unauthenticated || status.Code(err) == codes.InvalidArgument:
			fail("login_failed")
		case status.Code(err) == codes.FailedPrecondition:
			// A prompt=login login without a new authentication: the
			// previous session stays, and the error page ends the round
			// trip instead of looping (FR-IDN-04).
			fail("reauthentication_failed")
		default:
			fail("login_unavailable")
		}
		return
	}
	maxAge := 0 // session cookie unless the absolute lifetime is known
	if exp := resp.GetSession().GetExpiresAt(); exp != nil {
		maxAge = max(1, int(time.Until(exp.AsTime()).Seconds()))
	}
	setCookie(w, CookiePortal, resp.GetSessionToken(), maxAge)
	clearCookie(w, CookieLogin)
	next := "/"
	if ret, onApp, ok := validReturnTo(resp.GetReturnUrl(), cfg); ok {
		switch {
		case onApp && validBinding(state.Handoff):
			v := url.Values{"return_to": {ret.String()}, "binding": {state.Handoff}}
			next = portalAPIBase + "/auth/start?" + v.Encode()
		case onApp:
			// No binding kept (a login started before an upgrade): the
			// application host starts a bound handoff itself.
			next = ret.String()
		default:
			next = ret.String()
		}
	}
	http.Redirect(w, r, next, http.StatusFound)
}

func timeString(t interface{ AsTime() time.Time }) string {
	return t.AsTime().UTC().Format(time.RFC3339)
}

func (e *Edge) me(w http.ResponseWriter, r *http.Request) {
	token, s, err := e.sessionFromPortal(r)
	if err != nil {
		writeProblem(w, r, rpcProblem(err))
		return
	}
	if token == "" {
		writeProblem(w, r, probUnauthenticated)
		return
	}
	var email *string
	if v := s.GetUser().GetEmail(); v != "" {
		email = &v
	}
	amr := s.GetAmr()
	if amr == nil {
		amr = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":           s.GetUser().GetUserId(),
			"display_name": s.GetUser().GetDisplayName(),
			"email":        email,
			"idp_id":       s.GetUser().GetIdpId(),
		},
		"session": map[string]any{
			"id":              s.GetSessionId(),
			"created_at":      timeString(s.GetCreatedAt()),
			"idle_expires_at": timeString(s.GetIdleExpiresAt()),
			"expires_at":      timeString(s.GetExpiresAt()),
			"amr":             amr,
		},
		"csrf_token": CSRFToken(token),
	})
}

func protocolName(p commonv1.ApplicationProtocol) (kind, protocol string) {
	name := strings.ToLower(strings.TrimPrefix(p.String(), "APPLICATION_PROTOCOL_"))
	switch name {
	case "http", "https":
		return "http", ""
	case "rdp", "vnc", "ssh", "telnet":
		return "remote", name
	default:
		return "", ""
	}
}

func recordingModeName(m edgev1.RecordingMode) string {
	switch m {
	case edgev1.RecordingMode_RECORDING_MODE_ON:
		return "on"
	case edgev1.RecordingMode_RECORDING_MODE_REQUIRED:
		return "required"
	default:
		return "off"
	}
}

func (e *Edge) listApplications(w http.ResponseWriter, r *http.Request, cfg *Config) {
	token := cookieValue(r, CookiePortal)
	if token == "" {
		writeProblem(w, r, probUnauthenticated)
		return
	}
	resp, err := e.access.ListApplications(r.Context(), &edgev1.ListApplicationsRequest{SessionToken: token, Context: requestContext(r)})
	if err != nil {
		writeProblem(w, r, rpcProblem(err))
		return
	}
	notice := cfg.Settings().GetRecordingNotice()
	items := []map[string]any{}
	for _, a := range resp.GetApplications() {
		kind, proto := protocolName(a.GetProtocol())
		if kind == "" {
			continue
		}
		item := map[string]any{
			"id":          a.GetApplicationId(),
			"name":        a.GetName(),
			"description": a.GetDescription(),
			"kind":        kind,
			"url":         nil,
			"recording":   nil,
		}
		if until := a.GetTemporaryAccessUntil(); until != nil {
			// The user may open the application only because of an
			// approved access request (FR-POL-08, ADR-0069).
			item["temporary_access_until"] = timeString(until)
		}
		if kind == "http" {
			item["url"] = a.GetLaunchUrl()
		} else {
			item["protocol"] = proto
			if m := recordingModeName(a.GetRecordingMode()); m != "off" {
				item["recording"] = map[string]any{"mode": m, "notice": map[string]string{"en": notice["en"], "de": notice["de"]}}
			}
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func denyReason(r edgev1.DenyReason) string {
	switch r {
	case edgev1.DenyReason_DENY_REASON_POLICY_DENIED:
		return "policy_denied"
	case edgev1.DenyReason_DENY_REASON_SECOND_FACTOR_REQUIRED:
		// The portal offers a fresh login with a second factor
		// (/auth/start?prompt=login, FR-IDN-04).
		return "second_factor_required"
	case edgev1.DenyReason_DENY_REASON_PENDING:
		return "pending"
	case edgev1.DenyReason_DENY_REASON_NO_POLICY:
		return "no_policy"
	case edgev1.DenyReason_DENY_REASON_POLICY_INVALID:
		return "policy_invalid"
	case edgev1.DenyReason_DENY_REASON_APPLICATION_DISABLED:
		return "application_disabled"
	case edgev1.DenyReason_DENY_REASON_CONTEXT_CHANGED:
		return "context_changed"
	default:
		return "error"
	}
}

func (e *Edge) launch(w http.ResponseWriter, r *http.Request, cfg *Config, id string) {
	token := cookieValue(r, CookiePortal)
	if token == "" {
		writeProblem(w, r, probUnauthenticated)
		return
	}
	if !validCSRF(r, token) {
		writeProblem(w, r, probCSRF)
		return
	}
	if e.rateLimited(w, r) {
		return
	}
	var req struct {
		RecordingNoticeAcknowledged bool `json:"recording_notice_acknowledged"`
	}
	if r.ContentLength != 0 {
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeProblem(w, r, probBadRequest("invalid_body", "The request body is not a valid launch request."))
			return
		}
	}
	app := cfg.Application(id)
	if app == nil || !isUUID(id) {
		writeProblem(w, r, probNotFound)
		return
	}
	kind, proto := protocolName(app.GetProtocol())
	if kind == "" {
		writeProblem(w, r, probNotFound)
		return
	}
	mode := recordingModeName(app.GetRecordingMode())
	if kind == "remote" && mode != "off" && !req.RecordingNoticeAcknowledged {
		writeProblem(w, r, problemBody{Type: "recording-notice-required", Title: "Recording notice not acknowledged", Status: http.StatusUnprocessableEntity, Code: "recording_notice_required"})
		return
	}
	g, denial, err := e.pep.Authorize(r.Context(), token, app, requestContext(r))
	if errors.Is(err, ErrUnauthenticated) {
		writeProblem(w, r, probUnauthenticated)
		return
	}
	if err != nil {
		writeProblem(w, r, rpcProblem(err))
		return
	}
	if denial != nil {
		p := problemBody{Type: "access-denied", Title: "Access denied", Status: http.StatusForbidden, Code: "access_denied", Reason: denyReason(denial.GetReason())}
		if p.Reason == "pending" {
			secs := max(1, int(denial.GetRetryAfter().AsDuration().Seconds()))
			p.Type, p.Title, p.Code, p.RetryAfterSeconds = "access-pending", "Waiting for an external check", "access_pending", secs
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		writeProblem(w, r, p)
		return
	}
	if kind == "http" {
		// ADR-0043 decision 4: the application URL itself, so the handoff
		// starts at the application host and is bound to this browser.
		host := cfg.ApplicationHost(app)
		if host == "" {
			writeProblem(w, r, probUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"kind": "http", "url": "https://" + host + "/", "expires_at": g.expiresAt().UTC().Format(time.RFC3339)})
		return
	}
	var notice any
	if mode != "off" {
		lang := "en"
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Accept-Language")), "de") {
			lang = "de"
		}
		notice = cfg.Settings().GetRecordingNotice()[lang]
	}
	flags := g.e.grant.GetFlags()
	writeJSON(w, http.StatusOK, map[string]any{
		"kind": "remote",
		"remote": map[string]any{
			"websocket_url":      "wss://" + cfg.PortalHost() + "/remote/v1/connect?application=" + id,
			"subprotocol":        "zeroray-remote.v1",
			"protocol":           proto,
			"clipboard":          flags.GetClipboard(),
			"file_transfer":      flags.GetFileTransfer(),
			"credentials_prompt": false,
			"recording":          mode != "off",
			"recording_mode":     mode,
			"recording_notice":   notice,
		},
		"expires_at": timeString(g.e.grant.GetExpiresAt()),
	})
}

func (e *Edge) logout(w http.ResponseWriter, r *http.Request) {
	token := cookieValue(r, CookiePortal)
	if token == "" {
		writeProblem(w, r, probUnauthenticated)
		return
	}
	if !validCSRF(r, token) {
		writeProblem(w, r, probCSRF)
		return
	}
	resp, err := e.auth.Logout(r.Context(), &edgev1.LogoutRequest{SessionToken: token, Reason: edgev1.LogoutReason_LOGOUT_REASON_USER, Context: requestContext(r)})
	if err != nil && status.Code(err) != codes.Unauthenticated {
		writeProblem(w, r, rpcProblem(err))
		return
	}
	// Close this replica's streams now; the control plane's revocation
	// reaches every replica (FR-IDN-06).
	e.pep.DropSession(token)
	clearCookie(w, CookiePortal)
	var redirect *string
	if u := resp.GetEndSessionUrl(); u != "" {
		redirect = &u
	}
	writeJSON(w, http.StatusOK, map[string]any{"redirect_url": redirect})
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}
