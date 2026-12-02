package edge

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
)

// CookieHandoff holds the handoff binding secret on an application host
// (IF-6 "Handoff binding", ADR-0043 decision 1).
const CookieHandoff = "__Host-zeroray-handoff"

// handoffCookieMaxAge covers an identity provider login with MFA.
const handoffCookieMaxAge = 600

// purposeLoginState seals the login cookie, which keeps the handoff binding
// with the login state across /auth/callback (ADR-0043 decision 2).
const purposeLoginState = "login-state"

var bindingPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// validBinding reports whether b has the form of a handoff binding.
func validBinding(b string) bool { return bindingPattern.MatchString(b) }

// handoffCookieOK reports whether v is a well-formed handoff cookie: 32
// random bytes, base64url without padding.
func handoffCookieOK(v string) bool {
	if len(v) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(v)
	return err == nil && len(b) == 32
}

// bindingOf is the binding of a handoff cookie value:
// base64url(SHA-256(value)).
func bindingOf(cookie string) string {
	s := sha256.Sum256([]byte(cookie))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

// handoffBinding sets the handoff cookie on the application host, reusing
// a well-formed one so parallel tabs do not invalidate each other, and
// returns its binding (ADR-0043 decisions 1 and 2).
func handoffBinding(w http.ResponseWriter, r *http.Request) (string, error) {
	v := cookieValue(r, CookieHandoff)
	if !handoffCookieOK(v) {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		v = base64.RawURLEncoding.EncodeToString(b)
	}
	setCookie(w, CookieHandoff, v, handoffCookieMaxAge)
	return bindingOf(v), nil
}

// bindingMatches reports whether the request's handoff cookie hashes to
// the binding sealed into a ticket, compared in constant time (ADR-0043
// decision 3). A missing cookie or binding never matches.
func bindingMatches(r *http.Request, sealed string) bool {
	v := cookieValue(r, CookieHandoff)
	if !handoffCookieOK(v) || !validBinding(sealed) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(bindingOf(v)), []byte(sealed)) == 1
}

// loginState is the content of the login cookie: the control plane's
// browser binding of the login transaction and the handoff binding of the
// application host that sent the browser to log in, if any.
type loginState struct {
	BrowserBinding string `json:"b"`
	Handoff        string `json:"h,omitempty"`
}

func (e *Edge) sealLoginState(s loginState) (string, error) {
	b, _ := json.Marshal(s)
	e.refreshSealKey()
	return e.sealer.Seal(purposeLoginState, b)
}

// openLoginState reads the login cookie. A value that does not open (a
// login started before an upgrade) is taken as the bare browser binding.
func (e *Edge) openLoginState(v string) loginState {
	if v == "" {
		return loginState{}
	}
	e.refreshSealKey()
	b, err := e.sealer.Open(purposeLoginState, v)
	if err != nil {
		return loginState{BrowserBinding: v}
	}
	var s loginState
	if json.Unmarshal(b, &s) != nil {
		return loginState{BrowserBinding: v}
	}
	return s
}
