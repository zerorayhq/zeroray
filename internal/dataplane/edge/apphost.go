package edge

import (
	"errors"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/httpproxy"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
)

// reservedPrefix is answered by the data plane on every application host
// and never reaches the target (IF-6).
const reservedPrefix = "/.zeroray/"

// serveApplication serves an application hostname: the reserved paths,
// the authentication redirect through the portal host, the PEP and the
// reverse proxy into a tunnel stream (flow A steps 5 to 7).
func (e *Edge) serveApplication(w http.ResponseWriter, r *http.Request, cfg *Config, host string, app *edgev1.Application) {
	if strings.HasPrefix(r.URL.Path, reservedPrefix) {
		e.serveReserved(w, r, cfg, host, app)
		return
	}
	if p := app.GetProtocol(); p != commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTP && p != commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTPS {
		writeProblem(w, r, probNotFound)
		return
	}
	token := e.appSessionToken(r, app.GetApplicationId())
	if token == "" {
		e.redirectToPortal(w, r, cfg, host)
		return
	}
	g, denial, err := e.pep.Authorize(r.Context(), token, app, requestContext(r))
	switch {
	case errors.Is(err, ErrUnauthenticated):
		clearCookie(w, CookieApp)
		e.redirectToPortal(w, r, cfg, host)
		return
	case status.Code(err) == codes.ResourceExhausted:
		e.errorPage(w, r, http.StatusTooManyRequests, "rate_limited")
		return
	case err != nil:
		e.logger.WarnContext(r.Context(), "authorization unavailable", "application_id", app.GetApplicationId(), "error", err)
		e.errorPage(w, r, http.StatusServiceUnavailable, "controlplane_unavailable")
		return
	case denial != nil:
		http.Redirect(w, r, deniedLocation("", denyReason(denial.GetReason()), r.URL.RequestURI()), http.StatusFound) //nolint:gosec // G710: a same-host path; return_to passed localPath.
		return
	}
	t := httpproxy.Target{
		Transport:    e.withLatency(g.Transport()),
		Host:         host,
		PublicOrigin: publicOrigin(r, host),
		ErrorPage:    e.errorPage,
		Logger:       e.logger,
	}
	if h := app.GetHttp(); h != nil {
		t.MaxRequestBytes = h.GetMaxRequestBytes()
		if h.GetUpstreamHostHeader() != "" {
			t.Host = h.GetUpstreamHostHeader()
		}
		t.TargetPort = h.GetTargetPort()
		if h.GetInjectIdentityHeaders() {
			s := g.Session()
			id := &httpproxy.Identity{User: s.GetUser().GetDisplayName()}
			for _, gr := range s.GetGroups() {
				id.Groups = append(id.Groups, gr.GetDisplayName())
			}
			t.Identity = id
		}
	}
	httpproxy.Serve(w, r, t)
}

// publicOrigin is the origin the browser used for the application host:
// https, the application hostname and the port of the request's Host when
// it is not 443 (ADR-0087). A port that is not a number from 1 to 65535 is
// dropped, so a crafted Host header cannot put other text into the origin.
func publicOrigin(r *http.Request, host string) string {
	o := "https://" + host
	if _, p, err := net.SplitHostPort(r.Host); err == nil && p != "" && p != "443" {
		if n, err := strconv.Atoi(p); err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == p {
			o += ":" + p
		}
	}
	return o
}

// redirectToPortal sends the browser to the portal host, which logs the
// user in if needed and hands off back with a ticket bound to this
// browser's handoff cookie (IF-6 flow A, ADR-0043).
func (e *Edge) redirectToPortal(w http.ResponseWriter, r *http.Request, cfg *Config, host string) {
	binding, err := handoffBinding(w, r)
	if err != nil {
		e.errorPage(w, r, http.StatusServiceUnavailable, "error")
		return
	}
	ret := httpproxy.ReturnURL(r, host)
	v := url.Values{"return_to": {ret}, "binding": {binding}}
	http.Redirect(w, r, "https://"+cfg.PortalHost()+portalAPIBase+"/auth/start?"+v.Encode(), http.StatusFound)
}

func (e *Edge) serveReserved(w http.ResponseWriter, r *http.Request, cfg *Config, host string, app *edgev1.Application) {
	setPageSecurityHeaders(w)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeProblem(w, r, probNotFound)
		return
	}
	q := r.URL.Query()
	switch r.URL.Path {
	case reservedPrefix + "auth":
		// Redemption is rate limited per client IP like /auth/start
		// (ADR-0043 decision 5); setPageSecurityHeaders sends no-referrer.
		if e.rateLimited(w, r) {
			return
		}
		token, binding, err := e.redeemTicket(q.Get("ticket"), app.GetApplicationId(), time.Now())
		if err != nil {
			http.Redirect(w, r, "/.zeroray/error?code=ticket_invalid&request_id="+url.QueryEscape(logging.RequestID(r.Context())), http.StatusFound)
			return
		}
		if !bindingMatches(r, binding) {
			// The ticket is consumed all the same (ADR-0043 decision 3).
			e.logger.WarnContext(r.Context(), "handoff ticket presented without its binding cookie", "application_id", app.GetApplicationId())
			http.Redirect(w, r, "/.zeroray/error?code=handoff_binding_mismatch&request_id="+url.QueryEscape(logging.RequestID(r.Context())), http.StatusFound)
			return
		}
		v, err := e.sealAppSession(token, app.GetApplicationId())
		if err != nil {
			http.Redirect(w, r, "/.zeroray/error?code=unavailable", http.StatusFound)
			return
		}
		setCookie(w, CookieApp, v, 0)
		clearCookie(w, CookieHandoff)
		http.Redirect(w, r, localPath(q.Get("return_to")), http.StatusFound) //nolint:gosec // G710: localPath returns a same-host path only.
	case reservedPrefix + "login":
		e.appHostLogin(w, r, cfg, host)
	case reservedPrefix + "logout":
		clearCookie(w, CookieApp)
		http.Redirect(w, r, "https://"+cfg.PortalHost()+"/", http.StatusFound)
	case reservedPrefix + "portal":
		// IF-6 appHostPortal (FR-ACC-01, FR-IDN-06): back to the launcher
		// without touching any cookie or the portal session. The target is
		// fixed and the query is ignored, so it is not an open redirect.
		http.Redirect(w, r, "https://"+cfg.PortalHost()+"/", http.StatusFound)
	case reservedPrefix + "denied", reservedPrefix + "error":
		if e.portal != nil {
			e.portal.ServeHTTP(w, r)
			return
		}
		e.builtinPage(w, r, app)
	default:
		if e.portal != nil {
			e.portal.ServeHTTP(w, r)
			return
		}
		writeProblem(w, r, probNotFound)
	}
}

// appHostLogin serves GET /.zeroray/login (IF-6 appHostLogin, FR-IDN-04,
// ADR-0065): it starts a login on the portal host with this host's handoff
// binding, optionally forcing a new identity provider authentication with
// prompt=login. It is served even when the request carries a valid
// application cookie, which it keeps: the application session ends with
// the previous portal session only when the new login replaces it.
func (e *Edge) appHostLogin(w http.ResponseWriter, r *http.Request, cfg *Config, host string) {
	if e.rateLimited(w, r) {
		return
	}
	q := r.URL.Query()
	prompt := q.Get("prompt")
	if q.Has("prompt") && prompt != promptLogin {
		http.Redirect(w, r, "/.zeroray/error?code=prompt_invalid&request_id="+url.QueryEscape(logging.RequestID(r.Context())), http.StatusFound)
		return
	}
	binding, err := handoffBinding(w, r)
	if err != nil {
		e.errorPage(w, r, http.StatusServiceUnavailable, "error")
		return
	}
	v := url.Values{"return_to": {"https://" + host + localPath(q.Get("return_to"))}, "binding": {binding}}
	if prompt != "" {
		v.Set("prompt", prompt)
	}
	http.Redirect(w, r, "https://"+cfg.PortalHost()+portalAPIBase+"/auth/start?"+v.Encode(), http.StatusFound)
}

// builtinPage renders the denied and error pages when no portal build is
// mounted.
func (e *Edge) builtinPage(w http.ResponseWriter, r *http.Request, app *edgev1.Application) {
	q := r.URL.Query()
	switch r.URL.Path {
	case reservedPrefix + "denied":
		reason := q.Get("reason")
		if _, ok := deniedText[reason]; !ok {
			reason = "error"
		}
		e.renderPage(w, r, http.StatusForbidden, pageData{Reason: reason, Pending: reason == "pending", SignIn: reason == "second_factor_required", App: app.GetName(), ReturnTo: deniedReturnTo(q.Get("return_to"))})
	case reservedPrefix + "error":
		code := q.Get("code")
		if !validCode(code) {
			code = "error"
		}
		e.renderPage(w, r, http.StatusOK, pageData{Code: code, RequestID: q.Get("request_id"), App: app.GetName()})
	}
}

// localPath returns rt when it is a path on the same host, else "/". It
// refuses scheme-relative forms, backslashes and control characters, which
// browsers strip before resolving (so "/\t/evil.example" would become
// "//evil.example"), and returns the re-encoded path and query.
func localPath(rt string) string {
	if !strings.HasPrefix(rt, "/") || strings.HasPrefix(rt, "//") || strings.ContainsRune(rt, '\\') {
		return "/"
	}
	for i := 0; i < len(rt); i++ {
		if rt[i] < 0x20 || rt[i] == 0x7f {
			return "/"
		}
	}
	u, err := url.Parse(rt)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" {
		return "/"
	}
	out := u.EscapedPath()
	if strings.HasPrefix(out, "//") || !strings.HasPrefix(out, "/") {
		return "/"
	}
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
}

// maxDeniedLocation is the longest Location of a redirect to the denied
// page that carries return_to (IF-6 appHostDenied, ADR-0094 item 4).
const maxDeniedLocation = 2048

// deniedLocation is the Location of a redirect to the denied page of an
// application host for reason. base is "" for a same-host redirect or
// "https://<host>" from the portal host. original is the denied request's
// path and query, which becomes return_to so that the waiting page of a
// pending decision, or the second-factor login, comes back to it (IF-6
// appHostDenied, ADR-0094 item 4). It is left out when it is not a valid
// local path, when it is "/" (the page's default), when it names a
// reserved /.zeroray/ path, and when the Location would exceed 2048 bytes.
func deniedLocation(base, reason, original string) string {
	loc := base + reservedPrefix + "denied?reason=" + url.QueryEscape(reason)
	ret := deniedReturnTo(original)
	if ret == "/" {
		return loc
	}
	withRet := loc + "&return_to=" + url.QueryEscape(ret)
	if len(withRet) > maxDeniedLocation {
		return loc
	}
	return withRet
}

// deniedReturnTo validates return_to of the denied page (IF-6
// appHostDenied, ADR-0094 item 4) like localPath does for /.zeroray/auth
// and /.zeroray/login, and in addition refuses a value longer than 2048
// bytes, one whose path is under the reserved prefix /.zeroray/, and one
// whose path starts with "//" once dot segments are removed as a browser
// removes them ("/.//evil.example" would load "//evil.example"). The
// reserved check looks at the path as sent and percent-decoded, and at the
// path the edge routes: the escaped path with dot segments removed (what the
// browser loads), then decoded. So "/x/../.zeroray/logout",
// "/%2Ezeroray/logout" and "/./%2Ezeroray%2F%2e%2e" are refused, while an
// encoded "/%2F%2Fevil.example" stays a path on this host.
// Anything refused becomes "/".
//
// appHostReturnTo in web/portal/src/returnTo.ts applies the same rules to
// the same value. The differences that remain only make one of them
// refuse more, for example an invalid escape such as "%zz", which
// url.Parse rejects here; that is intentional, since a refused value only
// falls back to "/".
func deniedReturnTo(rt string) string {
	if len(rt) > maxDeniedLocation {
		return "/"
	}
	out := localPath(rt)
	if out == "/" {
		return out
	}
	u, err := url.Parse(out)
	if err != nil {
		return "/"
	}
	// The browser loads the escaped path with its dot segments removed; the
	// edge routes that path decoded, so "/./%2Ezeroray%2F%2e%2e" would
	// reach the reserved handler as "/.zeroray/..".
	loaded := removeDotSegments(u.EscapedPath())
	if strings.HasPrefix(loaded, "//") {
		return "/"
	}
	if routed, err := url.PathUnescape(loaded); err != nil || strings.HasPrefix(routed, reservedPrefix) {
		return "/"
	}
	for _, p := range []string{u.EscapedPath(), u.Path} {
		if strings.HasPrefix(p, reservedPrefix) || strings.HasPrefix(removeDotSegments(p), reservedPrefix) {
			return "/"
		}
	}
	if len(out) > maxDeniedLocation {
		return "/"
	}
	return out
}

// removeDotSegments removes "." and ".." segments of an absolute path the
// way a browser does (RFC 3986 section 5.2.4, with "%2e" as a dot), but
// unlike path.Clean keeps empty segments, so "/a/..//b" stays "//b".
func removeDotSegments(p string) string {
	segs := strings.Split(p, "/")[1:]
	out := make([]string, 0, len(segs))
	for i, s := range segs {
		last := i == len(segs)-1
		switch strings.ToLower(s) {
		case ".", "%2e":
		case "..", ".%2e", "%2e.", "%2e%2e":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, s)
			continue
		}
		if last {
			out = append(out, "")
		}
	}
	return "/" + strings.Join(out, "/")
}

func validCode(s string) bool {
	if s == "" || len(s) > 64 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func setPageSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
}

// errorPage renders the error page directly, for failures while proxying.
func (e *Edge) errorPage(w http.ResponseWriter, r *http.Request, status int, code string) {
	setPageSecurityHeaders(w)
	e.renderPage(w, r, status, pageData{Code: code, RequestID: logging.RequestID(r.Context())})
}

type pageData struct {
	Lang      string
	Title     string
	Message   string
	App       string
	Reason    string
	Code      string
	RequestID string
	Pending   bool
	Refresh   int
	// ReturnTo is the validated path of the denied request (ADR-0094
	// item 4): the waiting page retries it, the sign-in link returns to it.
	ReturnTo string
	// SignIn adds the link to a forced login on this host (FR-IDN-04).
	SignIn      bool
	SignInHref  string
	SignInLabel string
}

// appHostLoginHref is the same-origin forced login of the second-factor
// denial (IF-6 appHostLogin, ADR-0065). It returns to ret, the validated
// return_to of the denied page (ADR-0094 item 4), or to the application's /.
func appHostLoginHref(ret string) string {
	href := reservedPrefix + "login?prompt=login"
	if ret != "" && ret != "/" {
		href += "&return_to=" + url.QueryEscape(ret)
	}
	return href
}

var pageTemplate = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="{{.Lang}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
{{if .Refresh}}<meta http-equiv="refresh" content="{{.Refresh}};url={{.ReturnTo}}">{{end}}<title>{{.Title}}</title></head>
<body><main><h1>{{.Title}}</h1>{{if .App}}<p>{{.App}}</p>{{end}}<p>{{.Message}}</p>{{if .SignIn}}<p><a href="{{.SignInHref}}">{{.SignInLabel}}</a></p>{{end}}{{if .RequestID}}<p><small>{{.RequestID}}</small></p>{{end}}</main></body></html>
`))

func (e *Edge) renderPage(w http.ResponseWriter, r *http.Request, status int, d pageData) {
	switch {
	case d.Reason != "":
		noteAnswer(r, "access_denied", d.Reason)
	default:
		noteAnswer(r, d.Code, "")
	}
	i := pageLanguage(r.Header.Get("Accept-Language"))
	d.Lang = pageLanguages[i]
	if d.Reason != "" {
		d.Title = deniedTitle[i]
		d.Message = deniedText[d.Reason][i]
		if d.ReturnTo == "" {
			d.ReturnTo = "/"
		}
		if d.Pending {
			d.Refresh = 2
		}
		if d.SignIn {
			d.SignInHref, d.SignInLabel = appHostLoginHref(d.ReturnTo), signInAgain[i]
		}
	} else {
		d.Title = errorTitle[i]
		t, ok := errorText[d.Code]
		if !ok {
			t = errorText["error"]
		}
		d.Message = t[i]
	}
	if d.RequestID != "" && !logging.ValidRequestID(d.RequestID) {
		d.RequestID = ""
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Language", d.Lang)
	if d.Pending {
		w.Header().Set("Retry-After", strconv.Itoa(d.Refresh))
	}
	w.WriteHeader(status)
	_ = pageTemplate.Execute(w, d)
}
