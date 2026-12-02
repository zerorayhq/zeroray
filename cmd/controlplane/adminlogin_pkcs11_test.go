//go:build pkcs11

package main

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP uses HMAC-SHA-1
	"crypto/tls"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/controlplane/identity"
	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// TestAdminIdPLoginWired covers FR-ADM-02 and ADR-0044 (section 8.3, #172)
// through the real control plane server: with identity.admin_url set and an
// identity provider with an admin client, GET /api/admin/v1/auth/start
// redirects to the provider's authorization endpoint with the admin
// callback as redirect URI and sets the login cookie; the callback reaches
// WS2's login check (a missing login cookie fails the login instead of
// "not configured"); the break-glass token keeps working; a break-glass
// session cookie writes only with the CSRF token GET /me returns (ADR-0044
// decision 4), so POST /auth/logout is refused without it and ends the
// session with it. Run with make test-pkcs11.
func TestAdminIdPLoginWired(t *testing.T) {
	module, token, pin := os.Getenv("ZERORAY_TEST_PKCS11_MODULE"), os.Getenv("ZERORAY_TEST_PKCS11_TOKEN_LABEL"), os.Getenv("ZERORAY_TEST_PKCS11_PIN")
	if module == "" || token == "" || pin == "" {
		t.Skip("ZERORAY_TEST_PKCS11_* not set; skipping SoftHSM2 test")
	}
	// A provider that only answers discovery and JWKS: the test never
	// completes a login at it.
	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize", "token_endpoint": idp.URL + "/token",
				"jwks_uri": idp.URL + "/jwks", "response_types_supported": []string{"code"},
				"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks":
			_, _ = io.WriteString(w, `{"keys":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.Close)

	dir := t.TempDir()
	pinFile := dir + "/pin"
	if err := os.WriteFile(pinFile, []byte(pin+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ca := mtlstest.NewCA(t, "test server CA")
	certFile, keyFile := mtlstest.WriteFiles(t, dir, ca.Issue(t, mtlstest.Options{IPs: []net.IP{net.IPv4(127, 0, 0, 1)}, Server: true}))
	breakGlass := strings.Repeat("g", 40)
	const adminURL = "https://admin.example.com"
	// The local break-glass account, for a session cookie (ADR-0044).
	const password = "test-only-break-glass-password"
	passwordHash, err := identity.HashBreakGlassPassword(password, []byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	totpKey := []byte("test-only-totp-key-0123")
	totpSecret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(totpKey)
	p := apptest.Start(t, run, map[string]string{
		"ZERORAY_DATABASE_URL":                       pgtest.Start(t),
		"ZERORAY_DATABASE_MIGRATIONS_DIR":            "../../db/migrations",
		"ZERORAY_BASE_DOMAIN":                        "access.example.com",
		"ZERORAY_KEY_PROVIDER_TYPE":                  "pkcs11",
		"ZERORAY_KEY_PROVIDER_PKCS11_MODULE_PATH":    module,
		"ZERORAY_KEY_PROVIDER_PKCS11_TOKEN_LABEL":    token,
		"ZERORAY_KEY_PROVIDER_PKCS11_PIN_FILE":       pinFile,
		"ZERORAY_KEY_PROVIDER_PKCS11_KEY_LABEL":      "controlplane-test-admin-login-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		"ZERORAY_SERVER_LISTEN_ADDR":                 "127.0.0.1:0",
		"ZERORAY_SERVER_TLS_CERT_FILE":               certFile,
		"ZERORAY_SERVER_TLS_KEY_FILE":                keyFile,
		"ZERORAY_IDENTITY_BREAK_GLASS_TOKEN":         breakGlass,
		"ZERORAY_IDENTITY_ADMIN_URL":                 adminURL,
		"ZERORAY_IDENTITY_ALLOW_INSECURE_ISSUERS":    "true",
		"ZERORAY_IDENTITY_BREAK_GLASS_USERNAME":      "breakglass",
		"ZERORAY_IDENTITY_BREAK_GLASS_PASSWORD_HASH": passwordHash,
		"ZERORAY_IDENTITY_BREAK_GLASS_TOTP_SECRET":   totpSecret,
	})
	client := &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool, MinVersion: tls.VersionTLS13}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	// reply is the part of a response the test reads; the body is closed.
	type reply struct {
		StatusCode int
		Header     http.Header
		cookies    []*http.Cookie
	}
	call := func(token, method, path, body string, header ...string) (reply, string) {
		t.Helper()
		req, err := http.NewRequest(method, "https://"+p.Addrs["api"].String()+"/api/admin/v1"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for i := 0; i+1 < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return reply{StatusCode: resp.StatusCode, Header: resp.Header, cookies: resp.Cookies()}, string(b)
	}

	// The break-glass token creates the provider with an admin client.
	resp, body := call(breakGlass, http.MethodPost, "/identity-providers",
		`{"display_name":"Test IdP","type":"keycloak","issuer":"`+idp.URL+`","client_id":"portal","client_secret":"portal-secret",`+
			`"admin_client":{"client_id":"admin","client_secret":"admin-secret"}}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create identity provider: %d %s", resp.StatusCode, body)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil || created.ID == "" {
		t.Fatalf("created identity provider: %v %s", err, body)
	}

	resp, body = call("", http.MethodGet, "/auth/start?idp="+created.ID, "")
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("auth/start: %d %s", resp.StatusCode, body)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Scheme+"://"+loc.Host+loc.Path != idp.URL+"/authorize" {
		t.Fatalf("auth/start redirects to %q", resp.Header.Get("Location"))
	}
	q := loc.Query()
	if q.Get("client_id") != "admin" || q.Get("redirect_uri") != adminURL+"/api/admin/v1/auth/callback" || q.Get("state") == "" {
		t.Fatalf("authorization request: %s", loc.RawQuery)
	}
	var loginCookie bool
	for _, c := range resp.cookies {
		if c.Name == "__Host-zeroray-admin-login" && c.Value != "" && c.Secure && c.HttpOnly {
			loginCookie = true
		}
	}
	if !loginCookie {
		t.Fatalf("auth/start set no login cookie: %v", resp.Header.Values("Set-Cookie"))
	}

	// Without the login cookie the callback fails WS2's browser binding
	// check, which needs the request the middleware provides.
	resp, body = call("", http.MethodGet, "/auth/callback?code=c&state="+url.QueryEscape(q.Get("state")), "")
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "login failed") {
		t.Fatalf("auth/callback without the login cookie: %d %s", resp.StatusCode, body)
	}
	if resp, body := call(breakGlass, http.MethodGet, "/identity-providers/"+created.ID, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("break-glass after the login attempts: %d %s", resp.StatusCode, body)
	}

	// A session cookie writes with the CSRF token from GET /me and is
	// refused without it (ADR-0044 decision 4): enable break-glass login,
	// log in, then log out.
	resp, body = call(breakGlass, http.MethodGet, "/settings", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("settings: %d %s", resp.StatusCode, body)
	}
	resp, body = call(breakGlass, http.MethodPatch, "/settings", `{"break_glass":{"enabled":true}}`,
		"Content-Type", "application/merge-patch+json", "If-Match", resp.Header.Get("ETag"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable break-glass login: %d %s", resp.StatusCode, body)
	}
	resp, body = call("", http.MethodPost, "/auth/break-glass",
		`{"username":"breakglass","password":"`+password+`","totp_code":"`+totp(totpKey, time.Now())+`"}`)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("break-glass login: %d %s", resp.StatusCode, body)
	}
	var session string
	for _, c := range resp.cookies {
		if c.Name == "__Host-zeroray-admin" {
			session = c.Value
		}
	}
	if session == "" {
		t.Fatalf("break-glass login set no session cookie: %v", resp.Header.Values("Set-Cookie"))
	}
	cookie := "__Host-zeroray-admin=" + session
	resp, body = call("", http.MethodGet, "/me", "", "Cookie", cookie)
	var me struct {
		CSRFToken string `json:"csrf_token"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &me) != nil || me.CSRFToken == "" {
		t.Fatalf("GET /me with the session: %d %s", resp.StatusCode, body)
	}
	for _, csrf := range []string{"", "wrong"} {
		h := []string{"Cookie", cookie}
		if csrf != "" {
			h = append(h, "X-Zeroray-CSRF", csrf)
		}
		if resp, body := call("", http.MethodPost, "/auth/logout", "", h...); resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("logout with CSRF token %q: %d %s", csrf, resp.StatusCode, body)
		}
	}
	if resp, body := call("", http.MethodPost, "/auth/logout", "", "Cookie", cookie, "X-Zeroray-CSRF", me.CSRFToken); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout with the CSRF token: %d %s", resp.StatusCode, body)
	}
	if resp, body := call("", http.MethodGet, "/me", "", "Cookie", cookie); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /me after logout: %d %s", resp.StatusCode, body)
	}
}

// totp is the RFC 6238 code (SHA-1, six digits, 30-second steps) of key at
// t, as the break-glass account expects.
func totp(key []byte, t time.Time) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(t.Unix()/30)) //nolint:gosec // positive time steps
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1_000_000)
}
