//go:build pkcs11

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// TestPKCS11KeyProvider covers FR-CRT-04 and NFR-SEC-04: the control plane
// opens its master key in a PKCS#11 token (SoftHSM2) and reports it in
// /readyz. Run with make test-pkcs11.
func TestPKCS11KeyProvider(t *testing.T) {
	cfg := envelope.PKCS11Config{
		ModulePath: os.Getenv("ZERORAY_TEST_PKCS11_MODULE"),
		TokenLabel: os.Getenv("ZERORAY_TEST_PKCS11_TOKEN_LABEL"),
		PIN:        os.Getenv("ZERORAY_TEST_PKCS11_PIN"),
		KeyLabel:   "controlplane-test-master",
	}
	if cfg.ModulePath == "" || cfg.TokenLabel == "" || cfg.PIN == "" {
		t.Skip("ZERORAY_TEST_PKCS11_* not set; skipping SoftHSM2 test")
	}
	setup, err := envelope.OpenPKCS11(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	_ = setup.Close()

	pinFile := t.TempDir() + "/pin"
	if err := os.WriteFile(pinFile, []byte(cfg.PIN+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := apptest.Start(t, run, map[string]string{
		"ZERORAY_KEY_PROVIDER_TYPE":               "pkcs11",
		"ZERORAY_KEY_PROVIDER_PKCS11_MODULE_PATH": cfg.ModulePath,
		"ZERORAY_KEY_PROVIDER_PKCS11_TOKEN_LABEL": cfg.TokenLabel,
		"ZERORAY_KEY_PROVIDER_PKCS11_PIN_FILE":    pinFile,
		"ZERORAY_KEY_PROVIDER_PKCS11_KEY_LABEL":   cfg.KeyLabel,
	})
	waitReady(t, p, `"pkcs11":"ok"`)
	if err := p.Stop(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(p.Logs.String(), cfg.PIN) {
		t.Fatal("PIN written to the log")
	}
}

// TestPKCS11CertificateAuthority covers FR-CRT-04 with WS11, WS2, WS3 and
// WS10 plugged in, the way the k3d profile installs the control plane: at the
// first start the control plane creates the master key (ADR-0025), the
// component CA and the signer key and becomes ready; the break-glass token
// authenticates the Admin API (FR-ADM-03, ADR-0018 decision 7, section
// 8.3) and creates a data plane join token; `controlplane pki trust-bundle`
// prints the CA and the fingerprint replicas pin (ADR-0003 decision 3);
// after the first start, a missing master key is refused instead of created
// again (ADR-0025). Run with make test-pkcs11.
func TestPKCS11CertificateAuthority(t *testing.T) {
	cfg := envelope.PKCS11Config{
		ModulePath: os.Getenv("ZERORAY_TEST_PKCS11_MODULE"),
		TokenLabel: os.Getenv("ZERORAY_TEST_PKCS11_TOKEN_LABEL"),
		PIN:        os.Getenv("ZERORAY_TEST_PKCS11_PIN"),
		// A label no other test creates: the control plane must create it.
		KeyLabel: "controlplane-test-ca-master-" + strconv.FormatInt(time.Now().UnixNano(), 36),
	}
	if cfg.ModulePath == "" || cfg.TokenLabel == "" || cfg.PIN == "" {
		t.Skip("ZERORAY_TEST_PKCS11_* not set; skipping SoftHSM2 test")
	}
	dir := t.TempDir()
	pinFile := dir + "/pin"
	if err := os.WriteFile(pinFile, []byte(cfg.PIN+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ca := mtlstest.NewCA(t, "test server CA")
	certFile, keyFile := mtlstest.WriteFiles(t, dir, ca.Issue(t, mtlstest.Options{IPs: []net.IP{net.IPv4(127, 0, 0, 1)}, Server: true}))
	breakGlass := strings.Repeat("b", 40)
	dsn := pgtest.Start(t)
	env := map[string]string{
		"ZERORAY_DATABASE_URL":                    dsn,
		"ZERORAY_DATABASE_MIGRATIONS_DIR":         "../../db/migrations",
		"ZERORAY_BASE_DOMAIN":                     "access.example.com",
		"ZERORAY_KEY_PROVIDER_TYPE":               "pkcs11",
		"ZERORAY_KEY_PROVIDER_PKCS11_MODULE_PATH": cfg.ModulePath,
		"ZERORAY_KEY_PROVIDER_PKCS11_TOKEN_LABEL": cfg.TokenLabel,
		"ZERORAY_KEY_PROVIDER_PKCS11_PIN_FILE":    pinFile,
		"ZERORAY_KEY_PROVIDER_PKCS11_KEY_LABEL":   cfg.KeyLabel,
		"ZERORAY_SERVER_LISTEN_ADDR":              "127.0.0.1:0",
		"ZERORAY_SERVER_TLS_CERT_FILE":            certFile,
		"ZERORAY_SERVER_TLS_KEY_FILE":             keyFile,
		"ZERORAY_IDENTITY_BREAK_GLASS_TOKEN":      breakGlass,
		// No data plane listens here; the edge link still presents the
		// control plane certificate whose expiry is exposed.
		"ZERORAY_EDGE_LINK_TARGETS": "127.0.0.1:1",
	}
	p := apptest.Start(t, run, env)
	waitReady(t, p, `"configuration":"ok"`)

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool, MinVersion: tls.VersionTLS13}}}
	call := func(token, method, path, body string) (int, string) {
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
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := call("", http.MethodGet, "/enrollment-tokens", ""); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated call: %d %s", code, body)
	}
	if code, body := call(strings.Repeat("x", 40), http.MethodGet, "/enrollment-tokens", ""); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d %s", code, body)
	}
	code, body := call(breakGlass, http.MethodPost, "/enrollment-tokens", `{"kind":"dataplane"}`)
	if code != http.StatusCreated || !strings.Contains(body, `"token":"`) {
		t.Fatalf("create data plane join token: %d %s", code, body)
	}
	// WS10 serves the Dashboard and Issues areas (FR-MON-03, FR-ADM-04).
	for _, path := range []string{"/dashboard", "/issues"} {
		if code, body := call(breakGlass, http.MethodGet, path, ""); code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, code, body)
		}
	}
	if strings.Contains(p.Logs.String(), breakGlass) {
		t.Fatal("break-glass token written to the log")
	}

	checkControlPlaneReadiness(t, p, time.Now())

	var fp, pemOut bytes.Buffer
	if err := run(t.Context(), []string{"pki", "trust-bundle", "-fingerprint"}, apptest.Env(env), &fp, nil); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"pki", "trust-bundle"}, apptest.Env(env), &pemOut, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.Stop(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	var kinds []string
	rows, err := conn.Query(ctx, `SELECT DISTINCT kind FROM ca_state ORDER BY kind`)
	if err != nil {
		t.Fatal(err)
	}
	if kinds, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		t.Fatal(err)
	}
	if strings.Join(kinds, ",") != "component_ca,signer" {
		t.Fatalf("keys bootstrapped: %v", kinds)
	}
	var caDER []byte
	if err := conn.QueryRow(ctx, `SELECT certificate FROM ca_state WHERE kind = 'component_ca'`).Scan(&caDER); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(caDER)
	if got := strings.TrimSpace(fp.String()); got != hex.EncodeToString(sum[:]) {
		t.Fatalf("fingerprint %q, want %x", got, sum)
	}
	block, _ := pem.Decode(pemOut.Bytes())
	if block == nil || !bytes.Equal(block.Bytes, caDER) {
		t.Fatalf("trust bundle PEM does not hold the CA:\n%s", pemOut.String())
	}
	if strings.Contains(p.Logs.String(), cfg.PIN) {
		t.Fatal("PIN written to the log")
	}

	var marker string
	if err := conn.QueryRow(ctx, `SELECT value #>> '{}' FROM settings WHERE key = 'pkcs11_master_key'`).Scan(&marker); err != nil || marker != cfg.KeyLabel {
		t.Fatalf("master key marker %q: %v", marker, err)
	}
	// A token without the master key, after the first start, is refused
	// rather than given a new master key.
	other := map[string]string{}
	for k, v := range env {
		other[k] = v
	}
	missing := "controlplane-test-missing-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	other["ZERORAY_KEY_PROVIDER_PKCS11_KEY_LABEL"] = missing
	err = run(ctx, nil, apptest.Env(other), io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "not created again") {
		t.Fatalf("start with a missing master key after the first start: %v", err)
	}
	if _, err := envelope.NewPKCS11Provider(envelope.PKCS11Config{ModulePath: cfg.ModulePath, TokenLabel: cfg.TokenLabel, PIN: cfg.PIN, KeyLabel: missing}); err == nil {
		t.Fatalf("master key %q was created", missing)
	}
}
