package sim

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// formPage renders a minimal login form. Field names match those the
// harness login driver understands (see harness.Login).
func formPage(w http.ResponseWriter, title, action string, hidden map[string]string, fields ...string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var b strings.Builder
	fmt.Fprintf(&b, "<!doctype html><title>%s</title><h1>%s</h1><form method=\"post\" action=\"%s\">", html.EscapeString(title), html.EscapeString(title), html.EscapeString(action))
	keys := make([]string, 0, len(hidden))
	for k := range hidden {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "<input type=\"hidden\" name=\"%s\" value=\"%s\">", html.EscapeString(k), html.EscapeString(hidden[k]))
	}
	for _, f := range fields {
		fmt.Fprintf(&b, "<label>%s <input name=\"%s\"></label>", f, f)
	}
	b.WriteString("<button type=\"submit\">Continue</button></form>")
	_, _ = w.Write([]byte(b.String()))
}

// serveIdP is a stand-in for the identity provider: password, TOTP
// enrollment on first login (like the realm's CONFIGURE_TOTP required
// action), TOTP code with reuse protection, then the code redirect.
func (s *System) serveIdP(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(stripPort(r.Host), IdPHost) {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	state := r.Form.Get("state")
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.URL.Path == "/logout" { // end-session endpoint
		delete(s.idpSSO, cookie(r.Header, idpCookie))
		http.SetCookie(w, &http.Cookie{Name: idpCookie, Value: "", Path: "/", MaxAge: -1}) //nolint:gosec // plain HTTP simulation
		_, _ = w.Write([]byte("Signed out"))
		return
	}
	pl := s.logins[state]
	if pl == nil {
		http.Error(w, "unknown login", http.StatusBadRequest)
		return
	}
	// Like a real identity provider, an existing single sign-on session
	// completes the login without any form.
	if u := s.idpSSO[cookie(r.Header, idpCookie)]; u != nil && r.Method == http.MethodGet {
		pl.user = u
		s.finishLogin(w, r, pl)
		return
	}
	hidden := map[string]string{"state": state}
	action := "http://" + IdPHost + "/login"
	switch {
	case r.Method == http.MethodGet || r.Form.Get("username") != "":
		if r.Method == http.MethodPost {
			u := s.users[r.Form.Get("username")]
			if u == nil || u.password != r.Form.Get("password") {
				formPage(w, "Sign in (invalid credentials)", action, hidden, "username", "password")
				return
			}
			pl.user = u
			if u.totpSecret == "" {
				// Like Keycloak: the raw secret, not its base32 form.
				hidden["totpSecret"] = randHex(10)
				formPage(w, "Set up one-time codes", action, hidden, "totp", "userLabel")
				return
			}
			formPage(w, "One-time code", action, hidden, "otp")
			return
		}
		formPage(w, "Sign in", action, hidden, "username", "password")
	case r.Form.Get("totpSecret") != "" && pl.user != nil:
		secret := r.Form.Get("totpSecret")
		if !validCode(harness.SecretFromSetupForm(secret), r.Form.Get("totp")) {
			hidden["totpSecret"] = secret
			formPage(w, "Set up one-time codes (invalid code)", action, hidden, "totp", "userLabel")
			return
		}
		pl.user.totpSecret = harness.SecretFromSetupForm(secret)
		s.finishLogin(w, r, pl)
	case r.Form.Get("otp") != "" && pl.user != nil:
		if !validCode(pl.user.totpSecret, r.Form.Get("otp")) {
			formPage(w, "One-time code (invalid code)", action, hidden, "otp")
			return
		}
		s.finishLogin(w, r, pl)
	default:
		http.Error(w, "unexpected form", http.StatusBadRequest)
	}
}

func validCode(secret, code string) bool {
	now := time.Now()
	for _, t := range []time.Time{now, now.Add(-30 * time.Second)} {
		if c, err := harness.TOTP(secret, t); err == nil && c == code {
			return true
		}
	}
	return false
}

func (s *System) finishLogin(w http.ResponseWriter, r *http.Request, pl *pendingLogin) {
	delete(s.logins, pl.state)
	sso := randHex(16)
	s.idpSSO[sso] = pl.user
	http.SetCookie(w, &http.Cookie{Name: idpCookie, Value: sso, Path: "/", HttpOnly: true}) //nolint:gosec // plain HTTP simulation
	code := randHex(16)
	s.codes[code] = pl
	http.Redirect(w, r, s.PortalURL()+"/api/portal/v1/auth/callback?"+url.Values{"code": {code}, "state": {pl.state}}.Encode(), http.StatusFound)
}

// echo is the sample target: it answers with the request line and headers,
// like the development web target.
func echo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintf(w, "%s %s\n", r.Method, r.URL.RequestURI()) //nolint:gosec // text/plain echo of the test request
	keys := make([]string, 0, len(r.Header))
	for k := range r.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		_, _ = fmt.Fprintf(w, "%s: %s\n", k, strings.Join(r.Header[k], ",")) //nolint:gosec // text/plain echo of the test request
	}
}

const idpCookie = "sim-idp-session"

func cookie(h http.Header, name string) string {
	c, err := (&http.Request{Header: h}).Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

func stripPort(host string) string {
	if i := strings.LastIndex(host, ":"); i >= 0 {
		return host[:i]
	}
	return host
}
