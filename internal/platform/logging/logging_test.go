package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func decodeLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line is not JSON: %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

// TestJSONFieldsAndRequestID checks the log fields required by section 5.11
// (FR-MON-01): JSON with time, level, msg, component and request_id.
func TestJSONFieldsAndRequestID(t *testing.T) {
	var buf bytes.Buffer
	l, err := New(&buf, Options{Component: "dataplane"})
	if err != nil {
		t.Fatal(err)
	}
	l.InfoContext(WithRequestID(context.Background(), "abc-123"), "hello", "k", 1)
	m := decodeLines(t, &buf)[0]
	for _, k := range []string{"time", "level", "msg", KeyComponent, KeyRequestID} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing field %q in %v", k, m)
		}
	}
	if m[KeyComponent] != "dataplane" || m[KeyRequestID] != "abc-123" || m["level"] != "INFO" {
		t.Errorf("unexpected record %v", m)
	}
}

// TestSecretRedaction checks that sensitive attributes never reach the output
// (NFR-SEC-04: secrets are not written in clear text).
func TestSecretRedaction(t *testing.T) {
	var buf bytes.Buffer
	l, err := New(&buf, Options{Component: "controlplane", RedactKeys: []string{"db_url"}})
	if err != nil {
		t.Fatal(err)
	}
	l.Info("x", "client_secret", "s3cr3t-value", "Authorization", "Bearer s3cr3t-value",
		"DB-URL", "postgres://u:s3cr3t-value@h/db", "user", "alice")
	l.With("password", "s3cr3t-value").WithGroup("g").Info("y", "token", "s3cr3t-value")
	if strings.Contains(buf.String(), "s3cr3t-value") {
		t.Fatalf("secret leaked into log output: %s", buf.String())
	}
	if !strings.Contains(buf.String(), "alice") {
		t.Fatalf("non-secret attribute missing: %s", buf.String())
	}
}

func TestParseLevel(t *testing.T) {
	if _, err := ParseLevel("loud"); err == nil {
		t.Fatal("expected error for unknown level")
	}
	var buf bytes.Buffer
	l, _ := New(&buf, Options{Level: "warn"})
	l.Info("dropped")
	if buf.Len() != 0 {
		t.Fatalf("info record written at warn level: %s", buf.String())
	}
}

func TestMiddleware(t *testing.T) {
	var seen string
	h := Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = RequestID(r.Context())
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(HeaderRequestID, "upstream:id.1")
	h.ServeHTTP(rec, req)
	if seen != "upstream:id.1" || rec.Header().Get(HeaderRequestID) != "upstream:id.1" {
		t.Fatalf("valid incoming ID not adopted: %q", seen)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(HeaderRequestID, "bad id\n{\"level\":\"ERROR\"}")
	h.ServeHTTP(rec, req)
	if !ValidRequestID(seen) || !uuidV7.MatchString(seen) {
		t.Fatalf("invalid incoming ID not replaced by a UUIDv7: %q", seen)
	}
}

var uuidV7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// TestTrustedMiddleware checks section 5.11 and observability.md 4.1: an
// incoming request ID is adopted only from a trusted proxy.
func TestTrustedMiddleware(t *testing.T) {
	var seen string
	trusted := false
	h := TrustedMiddleware(func(*http.Request) bool { return trusted }, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = RequestID(r.Context())
	}))
	for _, tr := range []bool{false, true} {
		trusted = tr
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set(HeaderRequestID, "lb:4711")
		h.ServeHTTP(httptest.NewRecorder(), req)
		if got := seen == "lb:4711"; got != tr {
			t.Fatalf("trusted=%v: request ID %q", tr, seen)
		}
		if !tr && !uuidV7.MatchString(seen) {
			t.Fatalf("generated request ID %q is not a UUIDv7", seen)
		}
	}
}

// TestRedactionMatching checks the key matching rules of DefaultRedactKeys
// (NFR-SEC-04): case-insensitive substrings for long words, whole words for
// short ones, record IDs stay readable.
func TestRedactionMatching(t *testing.T) {
	sensitive := []string{
		"password", "Password", "db_password", "passphrase", "ssh_private_key_passphrase", "client_secret",
		"clientSecret", "CLIENTSECRET", "hmac_secret", "token", "session_token", "sessionToken", "join_token",
		"access_token", "Authorization", "cookie", "Set-Cookie", "private_key", "ssh_private_key_pem",
		"privateKey", "pin", "PIN", "pkcs11_pin", "pkcs11PIN", "dsn", "database_dsn", "hmac", "csrf",
		"X-Zeroray-CSRF", "csrf_token", "credential", "credentials", "stored_credentials",
		"access_grant", "accessGrant", "ticket", "handoff_ticket", "database_url", "DATABASE_URL",
		"api_key", "secrets", "browser_binding", "browserBinding", "code", "Code", "state", "nonce",
		"code_verifier", "codeVerifier",
	}
	for _, k := range sensitive {
		if !IsSensitiveKey(k) {
			t.Errorf("%q not treated as sensitive", k)
		}
	}
	readable := []string{
		"session_id", "sessionId", "request_id", "user_id", "application_id", "grant_jti", "channel_id",
		"recording_id", "ray_id", "ping", "pinned", "spinner", "shipping", "msg", "level", "error",
		"duration_seconds", "key_id", "kid", "url", "hostname", "status_code", "error_code", "codes",
		"country_code", "statement", "grpc_code",
	}
	for _, k := range readable {
		if IsSensitiveKey(k) {
			t.Errorf("%q treated as sensitive", k)
		}
	}
}
