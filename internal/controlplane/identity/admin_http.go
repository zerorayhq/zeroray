package identity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/logging"
)

// Admin UI cookies (ADR-0044). Both are host-only (__Host- prefix: Secure,
// Path=/, no Domain) and HttpOnly. SameSite=Lax lets the identity
// provider's top-level redirect to the callback carry the login cookie;
// state-changing calls are protected by the CSRF token (section 8.3).
const (
	AdminSessionCookie = "__Host-zeroray-admin"
	adminLoginCookie   = "__Host-zeroray-admin-login"
	// AdminCSRFHeader carries the session-bound CSRF token on every
	// state-changing call made with the session cookie (IF-1).
	AdminCSRFHeader = "X-Zeroray-CSRF"
)

// adminCallbackPath is the admin OIDC redirect URI path (IF-1
// /auth/callback under the Admin API base path).
const adminCallbackPath = "/api/admin/v1/auth/callback"

// defaultAdminReturn is where a completed admin login lands without
// return_to, and where a failed browser login is sent: the admin UI's
// start page. /ui/ holds only its assets (ADR-0031 item 3) and answers 404
// to a path without a file, so it must not be used here (#397).
const defaultAdminReturn = "/"

// adminRequest is the part of an Admin API HTTP request that WS2's
// handlers need but the generated strict handlers do not pass: cookies,
// the CSRF header, the method and the client address.
type adminRequest struct {
	method        string
	csrf          string
	sessionCookie string
	loginCookie   string
	src           requestSource
	// navigate is true for a top-level browser navigation (Sec-Fetch-Mode
	// navigate, or an Accept header that asks for HTML): a failed admin
	// login callback then ends on the admin UI instead of problem JSON
	// (#395).
	navigate bool
}

type adminRequestKey struct{}

// AdminRequestMiddleware makes the admin cookies, the CSRF header and the
// request source available to WS2's admin authentication (ADR-0044). WS1
// wraps the Admin API handler with it, outside the RBAC middleware, so that
// Authenticator.AuthenticateSession can enforce the CSRF token itself.
// Without it, session cookies never authenticate (fail closed).
func AdminRequestMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ar := &adminRequest{method: r.Method, csrf: r.Header.Get(AdminCSRFHeader)}
		if c, err := r.Cookie(AdminSessionCookie); err == nil {
			ar.sessionCookie = c.Value
		}
		if c, err := r.Cookie(adminLoginCookie); err == nil {
			ar.loginCookie = c.Value
		}
		ar.src = requestSource{ClientIP: peerIP(r), UserAgent: truncate(r.UserAgent(), 1024), RequestID: logging.RequestID(r.Context())}
		dest := r.Header.Get("Sec-Fetch-Dest")
		ar.navigate = (r.Header.Get("Sec-Fetch-Mode") == "navigate" && (dest == "" || dest == "document")) ||
			strings.Contains(r.Header.Get("Accept"), "text/html")
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), adminRequestKey{}, ar)))
	})
}

func adminRequestFrom(ctx context.Context) (*adminRequest, bool) {
	ar, ok := ctx.Value(adminRequestKey{}).(*adminRequest)
	return ar, ok
}

// adminSourceFrom is the request source of an Admin API call: from WS1's
// RequestSource when authenticated, else from the middleware.
func adminSourceFrom(ctx context.Context) requestSource {
	src := adminSource(ctx)
	if ar, ok := adminRequestFrom(ctx); ok {
		if src.ClientIP == "" {
			src.ClientIP = ar.src.ClientIP
		}
		if src.UserAgent == "" {
			src.UserAgent = ar.src.UserAgent
		}
		// Public operations (admin login) run without WS1's RequestSource;
		// their audit events still carry the request ID (#397 review).
		if src.RequestID == "" {
			src.RequestID = ar.src.RequestID
		}
	}
	return src
}

func peerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return ""
}

// safeMethod reports whether a method changes nothing and so needs no CSRF
// token.
func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// csrfToken derives the CSRF token from the session token: knowing the
// token proves the caller could read GET /me, which a cross-site page
// cannot; the session token cannot be recovered from it.
func csrfToken(sessionToken string) string {
	h := sha256.Sum256([]byte("zeroray/admin/csrf\x00" + sessionToken))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func validCSRF(sessionToken, header string) bool {
	want := csrfToken(sessionToken)
	return header != "" && subtle.ConstantTimeCompare([]byte(want), []byte(strings.TrimSpace(header))) == 1
}

func sessionCookie(token string, expires time.Time) string {
	c := &http.Cookie{
		Name: AdminSessionCookie, Value: token, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Expires: expires.UTC(),
	}
	return c.String()
}

func clearCookie(name string) string {
	c := &http.Cookie{Name: name, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1}
	return c.String()
}

func loginCookie(binding string, ttl time.Duration) string {
	c := &http.Cookie{
		Name: adminLoginCookie, Value: binding, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(ttl / time.Second),
	}
	return c.String()
}

// redirectResponse is a 302 with Set-Cookie headers. The generated
// response types carry at most one Set-Cookie; a login sets the session
// and clears the login cookie.
type redirectResponse struct {
	location string
	cookies  []string
}

func (r redirectResponse) write(w http.ResponseWriter) error {
	for _, c := range r.cookies {
		w.Header().Add("Set-Cookie", c)
	}
	w.Header().Set("Location", r.location)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusFound)
	return nil
}

type startAdminLoginRedirect struct{ redirectResponse }

func (r startAdminLoginRedirect) VisitStartAdminLoginResponse(w http.ResponseWriter) error {
	return r.write(w)
}

type completeAdminLoginRedirect struct{ redirectResponse }

func (r completeAdminLoginRedirect) VisitCompleteAdminLoginResponse(w http.ResponseWriter) error {
	return r.write(w)
}
