package identity

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // TOTP (RFC 6238) as configured in the realm uses HMAC-SHA1
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"golang.org/x/net/html"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// keycloakImage is the Keycloak of make dev (test/fixtures/dev/dev.sh).
const keycloakImage = "docker.io/keycloak/keycloak:26.8.2"

// keycloakPortal is the portal origin registered as redirect URI in the
// development realm (test/fixtures/keycloak).
const keycloakPortal = "https://portal.zeroray.localhost"

type keycloak struct {
	base          string // http://host:port
	adminPassword string
	clientSecret  string
	passwords     map[string]string
}

func (k *keycloak) issuer() string { return k.base + "/realms/zeroray-dev" }

// startKeycloak runs the development realm of make dev (3 users, 3 groups,
// TOTP required) with throwaway credentials.
func startKeycloak(t *testing.T) *keycloak {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping Keycloak test in -short mode")
	}
	if !pgtest.DockerAvailable() {
		if os.Getenv("CI") != "" {
			t.Fatal("Docker is required in CI for the Keycloak test")
		}
		t.Skip("Docker is not available; skipping Keycloak test")
	}
	tmpl, err := os.ReadFile(filepath.Join("..", "..", "..", "test", "fixtures", "keycloak", "realm-zeroray-dev.json.tmpl"))
	if err != nil {
		t.Fatal(err)
	}
	k := &keycloak{adminPassword: randString(), clientSecret: randString(), passwords: map[string]string{}}
	realm := string(tmpl)
	for _, u := range []string{"alice", "bob", "carol"} {
		k.passwords[u] = randString()
		realm = strings.ReplaceAll(realm, "@"+strings.ToUpper(u)+"_PASSWORD@", k.passwords[u])
	}
	realm = strings.ReplaceAll(realm, "@CLIENT_SECRET@", k.clientSecret)
	if strings.Contains(realm, "@") && strings.Contains(realm, "_PASSWORD@") {
		t.Fatal("unfilled placeholder in the realm template")
	}
	ctx := context.Background()
	c, err := testcontainers.Run(ctx, keycloakImage,
		testcontainers.WithEnv(map[string]string{
			"KC_BOOTSTRAP_ADMIN_USERNAME": "admin",
			"KC_BOOTSTRAP_ADMIN_PASSWORD": k.adminPassword,
		}),
		testcontainers.WithCmd("start-dev", "--import-realm", "--http-port", "8080"),
		testcontainers.WithExposedPorts("8080/tcp"),
		testcontainers.WithFiles(testcontainers.ContainerFile{
			Reader: strings.NewReader(realm), ContainerFilePath: "/opt/keycloak/data/import/realm-zeroray-dev.json", FileMode: 0o644,
		}),
		// WithWaitStrategy caps the wait at 60 seconds whatever the
		// strategy's own timeout; Keycloak's first start with a realm import
		// can take longer on a loaded CI runner.
		testcontainers.WithWaitStrategyAndDeadline(5*time.Minute,
			wait.ForHTTP("/realms/zeroray-dev/.well-known/openid-configuration").
				WithPort("8080/tcp").WithStartupTimeout(5*time.Minute)),
	)
	if err != nil {
		if os.Getenv("CI") == "" && strings.Contains(err.Error(), "Too Many Requests") {
			t.Skipf("Keycloak image pull is rate limited outside CI: %v", err)
		}
		t.Fatalf("start Keycloak: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(c) })
	ep, err := c.PortEndpoint(ctx, "8080/tcp", "http")
	if err != nil {
		t.Fatal(err)
	}
	k.base = strings.Replace(ep, "127.0.0.1", "localhost", 1)
	return k
}

// insecureJar keeps Keycloak's cookies on plain HTTP: it drops the Secure
// attribute that the Go jar would otherwise honor (test only).
type insecureJar struct{ *cookiejar.Jar }

func (j insecureJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	for _, c := range cookies {
		c.Secure = false
	}
	j.Jar.SetCookies(u, cookies)
}

// browser is a minimal user agent for Keycloak's login pages.
type browser struct {
	t      *testing.T
	client *http.Client
	// wrongSetupCodeFirst makes the TOTP setup page get a wrong code once
	// before the right one; Keycloak must show the setup page again
	// instead of returning to the callback (FR-IDN-04, issue #169).
	wrongSetupCodeFirst bool
	// setupRejected records that Keycloak showed the setup page again,
	// with the same secret, after the wrong code.
	setupRejected bool
}

func newBrowser(t *testing.T) *browser {
	jar, _ := cookiejar.New(nil)
	b := &browser{t: t}
	b.client = &http.Client{
		Jar:     insecureJar{jar},
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if strings.HasPrefix(req.URL.String(), keycloakPortal) {
				return http.ErrUseLastResponse // the callback goes to the data plane, not here
			}
			return nil
		},
	}
	return b
}

// form is the first HTML form of a page.
type form struct {
	action string
	fields url.Values
}

func parseForm(t *testing.T, base *url.URL, body string) (*form, string) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var (
		f     *form
		title string
		walk  func(*html.Node, *form)
	)
	walk = func(n *html.Node, cur *form) {
		if n.Type == html.ElementNode {
			attr := func(k string) string {
				for _, a := range n.Attr {
					if a.Key == k {
						return a.Val
					}
				}
				return ""
			}
			switch n.Data {
			case "title":
				if n.FirstChild != nil {
					title = n.FirstChild.Data
				}
			case "form":
				if f == nil {
					u, err := base.Parse(attr("action"))
					if err != nil {
						t.Fatal(err)
					}
					f = &form{action: u.String(), fields: url.Values{}}
					cur = f
				}
			case "input":
				if cur != nil && attr("name") != "" && attr("type") != "submit" {
					cur.fields.Set(attr("name"), attr("value"))
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, cur)
		}
	}
	walk(doc, nil)
	return f, strings.TrimSpace(title)
}

// totp computes an RFC 6238 code (HMAC-SHA1, 6 digits, 30 seconds), the
// realm's OTP policy. Keycloak's hidden totpSecret field holds the raw
// secret, whose bytes are the HMAC key (totpSecretEncoded is its base32
// form for authenticator apps).
func totp(secret string, at time.Time) string {
	key := []byte(secret)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(at.Unix()/30))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", code%1_000_000)
}

// wrongCode returns a code of the same length that differs from code.
func wrongCode(code string) string {
	if code == "000000" {
		return "111111"
	}
	return "000000"
}

// toSetup opens authURL, submits the password and returns the TOTP setup
// form. Reaching the callback, or any other page, fails the test: a user
// without a second factor must not get past the password alone.
func (b *browser) toSetup(authURL, username, password string) *form {
	b.t.Helper()
	resp, err := b.client.Get(authURL) //nolint:bodyclose // b.page closes it
	if err != nil {
		b.t.Fatal(err)
	}
	for step := 0; step < 3; step++ {
		f, title := b.page(resp)
		switch {
		case f == nil:
			b.t.Fatalf("Keycloak page %q (status %d) has no form", title, resp.StatusCode)
		case f.fields.Has("totpSecret"):
			return f
		case f.fields.Has("username") || f.fields.Has("password"):
			f.fields.Set("username", username)
			f.fields.Set("password", password)
		default:
			b.t.Fatalf("unexpected Keycloak page %q before the TOTP setup", title)
		}
		if resp, err = b.client.PostForm(f.action, f.fields); err != nil { //nolint:bodyclose // b.page closes it
			b.t.Fatal(err)
		}
	}
	b.t.Fatal("the TOTP setup page did not appear")
	return nil
}

// page reads resp and returns its form. A redirect to the portal callback
// fails the test when it carries an authorization code.
func (b *browser) page(resp *http.Response) (*form, string) {
	b.t.Helper()
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther {
		loc, err := resp.Location()
		if err != nil {
			b.t.Fatal(err)
		}
		if loc.Query().Get("code") != "" {
			b.t.Fatalf("Keycloak issued an authorization code without a second factor (redirect to %s)", loc.Redacted())
		}
		return nil, "redirect without a code: " + loc.Query().Get("error")
	}
	return parseForm(b.t, resp.Request.URL, string(raw))
}

// login drives Keycloak's pages from the authorization URL to the callback:
// username and password, then TOTP enrollment (first login, the realm
// requires it) or a TOTP code. It returns the callback query.
func (b *browser) login(authURL, username, password string, otpSecret *string, otpAt time.Time) url.Values {
	b.t.Helper()
	resp, err := b.client.Get(authURL)
	if err != nil {
		b.t.Fatal(err)
	}
	for step := 0; step < 8; step++ {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther {
			loc, err := resp.Location()
			if err != nil {
				b.t.Fatal(err)
			}
			if !strings.HasPrefix(loc.String(), keycloakPortal+portalCallbackPath) {
				b.t.Fatalf("redirect to %s, want the portal callback", loc.Redacted())
			}
			return loc.Query()
		}
		f, title := parseForm(b.t, resp.Request.URL, string(raw))
		if f == nil {
			b.t.Fatalf("Keycloak page %q (status %d) has no form", title, resp.StatusCode)
		}
		switch {
		case f.fields.Has("username") || f.fields.Has("password"):
			f.fields.Set("username", username)
			f.fields.Set("password", password)
		case f.fields.Has("totpSecret"):
			if b.wrongSetupCodeFirst && *otpSecret != "" && *otpSecret == f.fields.Get("totpSecret") {
				b.setupRejected = true
			}
			*otpSecret = f.fields.Get("totpSecret")
			code := totp(*otpSecret, otpAt)
			if b.wrongSetupCodeFirst && !b.setupRejected {
				code = wrongCode(code)
			}
			f.fields.Set("totp", code)
			f.fields.Set("userLabel", "zeroray-test")
		case f.fields.Has("otp"):
			if *otpSecret == "" {
				b.t.Fatal("OTP requested before enrollment")
			}
			f.fields.Set("otp", totp(*otpSecret, otpAt))
		default:
			keys := make([]string, 0, len(f.fields))
			for k := range f.fields {
				keys = append(keys, k)
			}
			b.t.Fatalf("unexpected Keycloak page %q with fields %v", title, keys)
		}
		resp, err = b.client.PostForm(f.action, f.fields)
		if err != nil {
			b.t.Fatal(err)
		}
	}
	b.t.Fatal("login did not reach the callback")
	return nil
}

// adminRemoveFromGroup removes a user from a group with the Keycloak Admin
// REST API.
func (k *keycloak) adminRemoveFromGroup(t *testing.T, username, group string) {
	t.Helper()
	resp, err := http.PostForm(k.base+"/realms/master/protocol/openid-connect/token", url.Values{
		"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {"admin"}, "password": {k.adminPassword},
	})
	if err != nil {
		t.Fatal(err)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tok)
	_ = resp.Body.Close()
	if tok.AccessToken == "" {
		t.Fatalf("Keycloak admin token: status %d", resp.StatusCode)
	}
	call := func(method, path string, out any) {
		req, _ := http.NewRequest(method, k.base+"/admin/realms/zeroray-dev"+path, nil)
		req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode >= 300 {
			t.Fatalf("Keycloak admin %s %s: %d", method, path, resp.StatusCode)
		}
		if out != nil {
			_ = json.NewDecoder(resp.Body).Decode(out)
		}
	}
	var users, groups []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	call("GET", "/users?exact=true&username="+url.QueryEscape(username), &users)
	call("GET", "/groups?search="+url.QueryEscape(group), &groups)
	if len(users) != 1 {
		t.Fatalf("Keycloak user %s not found", username)
	}
	for _, g := range groups {
		if g.Name == group {
			call("DELETE", "/users/"+users[0].ID+"/groups/"+g.ID, nil)
			return
		}
	}
	t.Fatalf("Keycloak group %s not found", group)
}

// TestKeycloakEndToEnd covers FR-IDN-01, FR-IDN-03, FR-IDN-04, FR-IDN-05,
// FR-IDN-06 and FR-AUD-01 against Keycloak 26 with the realm of make dev
// (TOTP required): login with TOTP enrollment, which counts as a second
// factor (amr otp, issue #169), a second login with a TOTP code,
// group resolution, claim refresh after a group removal, and logout with an
// audit event and a grant revocation. No Keycloak secret or token appears
// in logs or Edge API responses.
func TestKeycloakEndToEnd(t *testing.T) {
	k := startKeycloak(t)
	h := newHarness(t, func(c *Config) { c.PortalURL = keycloakPortal })
	ctx := context.Background()
	h.clock.t = time.Now() // tokens from Keycloak carry real timestamps
	h.s.nowFn = time.Now

	// The issuer is plain HTTP inside the test, so the provider is inserted
	// directly instead of through the Admin API.
	id := newID()
	sealed, err := h.s.sealSecret(ctx, "identity_providers", id, "client_secret", k.clientSecret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(ctx, `INSERT INTO identity_providers (`+idpColumns+`)
		VALUES ($1, 'Development realm', 'keycloak', $2, 'zeroray-controlplane', $3, $4, $5, NULL, '{}', NULL, NULL, true, now(), now(), 1, NULL)`,
		id, k.issuer(), sealed, defaultScopes, defaultClaims()); err != nil {
		t.Fatal(err)
	}

	var otpSecret string
	loginOnce := func(b *browser, otpAt time.Time) *edgev1.CompleteLoginResponse {
		start, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: id, Context: testContext})
		if err != nil {
			t.Fatalf("StartLogin: %v", err)
		}
		q := b.login(start.AuthorizationUrl, "alice", k.passwords["alice"], &otpSecret, otpAt)
		if q.Get("error") != "" {
			t.Fatalf("Keycloak returned error %q", q.Get("error"))
		}
		res, err := h.client.CompleteLogin(ctx, &edgev1.CompleteLoginRequest{
			Code: q.Get("code"), State: q.Get("state"), BrowserBinding: start.BrowserBinding, Context: testContext,
		})
		if err != nil {
			t.Fatalf("CompleteLogin: %v", err)
		}
		return res
	}

	// A login that has not set up its factor yet never gets a code
	// (FR-IDN-04, issue #169), here with bob, who has no TOTP yet:
	// cancelling the setup through an app-initiated action (kc_action plus
	// cancel-aia) does not skip it, and an abandoned setup is asked for
	// again, after the password, at the next login.
	authURL := func() string {
		start, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: id, Context: testContext})
		if err != nil {
			t.Fatalf("StartLogin: %v", err)
		}
		return start.AuthorizationUrl
	}
	aia := newBrowser(t)
	f := aia.toSetup(authURL()+"&kc_action=CONFIGURE_TOTP", "bob", k.passwords["bob"])
	f.fields.Del("totp")
	f.fields.Set("cancel-aia", "true")
	resp, err := aia.client.PostForm(f.action, f.fields)
	if err != nil {
		t.Fatal(err)
	}
	if g, title := aia.page(resp); g == nil || !g.fields.Has("totpSecret") {
		t.Logf("after cancel-aia: %q (no code)", title)
	}
	newBrowser(t).toSetup(authURL(), "bob", k.passwords["bob"]) // abandoned
	newBrowser(t).toSetup(authURL(), "bob", k.passwords["bob"]) // asked again

	// The first login sets up TOTP. A wrong code from the new
	// authenticator keeps the setup page (no callback, no session); the
	// right one completes the login, and that login counts as a second
	// factor (FR-IDN-04, issue #169): amr ["pwd","otp"], so an mfa rule
	// with otp does not deny it with second_factor_required.
	enrol := newBrowser(t)
	enrol.wrongSetupCodeFirst = true
	first := loginOnce(enrol, time.Now())
	if !enrol.setupRejected {
		t.Error("Keycloak accepted a wrong code on the TOTP setup page, or did not show the page again")
	}
	if !slices.Contains(first.Session.Amr, "otp") || !slices.Contains(first.Session.Amr, "pwd") {
		t.Errorf("amr of the login that set up TOTP = %v, want pwd and otp (issue #169)", first.Session.Amr)
	}
	if first.Session.User.Email != "alice@dev.zeroray.invalid" || first.Session.User.IdpId != id {
		t.Errorf("user = %v", first.Session.User)
	}
	if got := groupNames(first.Session.Groups); !slices.Equal(got, []string{"engineering", "zeroray-admins"}) {
		t.Errorf("groups = %v, want the Keycloak groups engineering and zeroray-admins", got)
	}
	t.Logf("amr %v, acr %q", first.Session.Amr, first.Session.Acr)

	// Second login with the enrolled TOTP. Keycloak refuses a reused code,
	// so use the next period, which the realm's look-ahead window accepts.
	second := loginOnce(newBrowser(t), time.Now().Add(30*time.Second))
	if !slices.Equal(second.Session.Amr, []string{"pwd", "otp"}) {
		t.Errorf("amr of the login with a TOTP code = %v, want [pwd otp]", second.Session.Amr)
	}

	// Group removal in Keycloak shows after one refresh.
	k.adminRemoveFromGroup(t, "alice", "engineering")
	if err := h.s.RefreshSession(ctx, second.Session.SessionId); err != nil {
		t.Fatal(err)
	}
	got, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: second.SessionToken, Context: testContext, Touch: true})
	if err != nil {
		t.Fatalf("GetSession after refresh: %v", err)
	}
	if names := groupNames(got.Session.Groups); !slices.Equal(names, []string{"zeroray-admins"}) {
		t.Errorf("groups after removal and refresh = %v", names)
	}

	out, err := h.client.Logout(ctx, &edgev1.LogoutRequest{SessionToken: second.SessionToken, Context: testContext})
	if err != nil {
		t.Fatal(err)
	}
	// FR-IDN-06, section 6.2: no ID token in the URL the data plane relays.
	if !strings.HasPrefix(out.EndSessionUrl, k.issuer()+"/protocol/openid-connect/logout?") || strings.Contains(out.EndSessionUrl, "id_token_hint") {
		t.Errorf("end session URL = %q", out.EndSessionUrl)
	}
	if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: second.SessionToken}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("GetSession after logout: %v", err)
	}
	h.flush()
	if len(h.audit.find("auth", "login")) != 2 || len(h.audit.find("auth", "refresh")) != 1 || len(h.audit.find("auth", "logout")) != 1 {
		t.Errorf("audit events: %v", h.audit.all())
	}
	if rv := h.revoker.list(); !slices.Contains(rv, revocation{"session", second.Session.SessionId, revokeLogout}) {
		t.Errorf("revocations = %v", rv)
	}
	secrets := []string{k.clientSecret, k.passwords["alice"], first.SessionToken, second.SessionToken, otpSecret}
	h.assertNoSecrets("logs", h.logs.String(), secrets)
	h.assertNoSecrets("audit events", mustJSON(h.audit.all()), secrets)
}
