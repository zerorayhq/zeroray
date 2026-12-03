package identity

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// fakeIdP is a minimal OpenID Connect provider for tests: discovery, JWKS,
// the token endpoint (authorization code with PKCE, refresh token),
// userinfo and an end-session endpoint. The browser step is simulated by
// authorize, which reads the authorization URL like the provider would.
type fakeIdP struct {
	t            *testing.T
	srv          *httptest.Server
	key          *rsa.PrivateKey
	clientID     string
	clientSecret string
	now          func() time.Time

	mu       sync.Mutex
	users    map[string]*fakeUser
	codes    map[string]fakeCode
	refresh  map[string]string // refresh token -> username
	access   map[string]string // access token -> username
	issued   []string          // every token issued, for leak scans
	failNext bool              // reject the next refresh with invalid_grant
	down     bool              // answer 503 on the token endpoint
	noIDTok  bool              // omit id_token on refresh (userinfo path)
	tokenReq int
	tid      string // Entra ID tenant claim, when set
}

type fakeUser struct {
	sub, username, email, name string
	groups                     []string
	amr                        []string
	disabled                   bool
	// authTime, when set, is sent as the auth_time claim (FR-IDN-04).
	authTime time.Time
	// fixture replaces the generated claims (recorded Entra ID shape).
	fixture map[string]any
	// extra claims are added to the generated ones (for example oid or a
	// person identifier claim, ADR-0069).
	extra map[string]any
}

type fakeCode struct {
	user, nonce, challenge, redirect string
	expires                          time.Time
}

func newFakeIdP(t *testing.T, clientID, clientSecret string, now func() time.Time) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{
		t: t, key: key, clientID: clientID, clientSecret: clientSecret, now: now,
		users: map[string]*fakeUser{}, codes: map[string]fakeCode{}, refresh: map[string]string{}, access: map[string]string{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", f.discovery)
	mux.HandleFunc("GET /keys", f.keys)
	mux.HandleFunc("POST /token", f.token)
	mux.HandleFunc("GET /userinfo", f.userinfo)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdP) issuer() string { return f.srv.URL }

func (f *fakeIdP) addUser(u *fakeUser) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u.amr == nil {
		u.amr = []string{"pwd", "otp"}
	}
	f.users[u.username] = u
}

func (f *fakeIdP) setGroups(username string, groups ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users[username].groups = groups
}

// setSubject changes a user's sub, like a pairwise subject that differs
// per client (ADR-0069 decision 5).
func (f *fakeIdP) setSubject(username, sub string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users[username].sub = sub
}

// setExtra replaces a user's extra claims.
func (f *fakeIdP) setExtra(username string, extra map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users[username].extra = extra
}

func (f *fakeIdP) setDisabled(username string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users[username].disabled = true
}

func (f *fakeIdP) secrets() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{f.clientSecret}, f.issued...)
}

func (f *fakeIdP) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                f.issuer(),
		"authorization_endpoint":                f.issuer() + "/auth",
		"token_endpoint":                        f.issuer() + "/token",
		"jwks_uri":                              f.issuer() + "/keys",
		"userinfo_endpoint":                     f.issuer() + "/userinfo",
		"end_session_endpoint":                  f.issuer() + "/logout",
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
	})
}

func (f *fakeIdP) keys(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
}

// authorize plays the browser and the provider's login page: it checks the
// authorization request and returns the callback parameters.
func (f *fakeIdP) authorize(authURL, username string) (code, state string) {
	f.t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		f.t.Fatal(err)
	}
	q := u.Query()
	if !strings.HasPrefix(authURL, f.issuer()+"/auth?") {
		f.t.Fatalf("authorization URL %q does not point at the provider", authURL)
	}
	for k, want := range map[string]string{"client_id": f.clientID, "response_type": "code", "code_challenge_method": "S256"} {
		if q.Get(k) != want {
			f.t.Fatalf("authorization request %s = %q, want %q", k, q.Get(k), want)
		}
	}
	for _, k := range []string{"state", "nonce", "code_challenge", "redirect_uri"} {
		if q.Get(k) == "" {
			f.t.Fatalf("authorization request without %s", k)
		}
	}
	if !strings.Contains(" "+q.Get("scope")+" ", " openid ") {
		f.t.Fatalf("scope %q lacks openid", q.Get("scope"))
	}
	code = "code-" + randString()
	f.mu.Lock()
	f.codes[code] = fakeCode{user: username, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"),
		redirect: q.Get("redirect_uri"), expires: f.now().Add(time.Minute)}
	f.mu.Unlock()
	return code, q.Get("state")
}

func randString() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (f *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	id, secret, ok := r.BasicAuth()
	if ok {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenReq++
	if f.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if id != f.clientID || secret != f.clientSecret {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	var (
		user  *fakeUser
		nonce string
	)
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		c, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || f.now().After(c.expires) || c.redirect != r.PostForm.Get("redirect_uri") ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		user, nonce = f.users[c.user], c.nonce
	case "refresh_token":
		name, ok := f.refresh[r.PostForm.Get("refresh_token")]
		delete(f.refresh, r.PostForm.Get("refresh_token")) // rotation
		if !ok || f.failNext || f.users[name].disabled {
			f.failNext = false
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		user = f.users[name]
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	access, refresh := "at-"+randString(), "rt-"+randString()
	f.access[access], f.refresh[refresh] = user.username, user.username
	resp := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 300, "refresh_token": refresh}
	if r.PostForm.Get("grant_type") == "authorization_code" || !f.noIDTok {
		resp["id_token"] = f.idToken(user, nonce)
		f.issued = append(f.issued, resp["id_token"].(string))
	}
	f.issued = append(f.issued, access, refresh)
	writeJSON(w, http.StatusOK, resp)
}

func (f *fakeIdP) claims(u *fakeUser) map[string]any {
	if u.fixture != nil {
		c := make(map[string]any, len(u.fixture))
		for k, v := range u.fixture {
			c[k] = v
		}
		return c
	}
	c := map[string]any{
		"sub": u.sub, "preferred_username": u.username, "email": u.email, "name": u.name,
		"amr": u.amr, "acr": "1",
	}
	if len(u.groups) > 0 { // like Keycloak's group mapper: no claim without groups
		c["groups"] = u.groups
	}
	if !u.authTime.IsZero() {
		c["auth_time"] = u.authTime.Unix()
	}
	if f.tid != "" {
		c["tid"] = f.tid
	}
	for k, v := range u.extra {
		c[k] = v
	}
	return c
}

func (f *fakeIdP) idToken(u *fakeUser, nonce string) string {
	c := f.claims(u)
	now := f.now()
	c["iss"], c["aud"], c["iat"], c["exp"] = f.issuer(), f.clientID, now.Unix(), now.Add(5*time.Minute).Unix()
	if nonce != "" {
		c["nonce"] = nonce
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		f.t.Fatal(err)
	}
	payload, _ := json.Marshal(c)
	obj, err := signer.Sign(payload)
	if err != nil {
		f.t.Fatal(err)
	}
	s, err := obj.CompactSerialize()
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

func (f *fakeIdP) userinfo(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	name, ok := f.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, f.claims(f.users[name]))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
