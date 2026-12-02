//go:build pkcs11

package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// TestAuditAndRecordingsWired proves that the control plane runs WS9's
// checkpoint job with WS11's signer: an admin change reaches the audit
// chain, a signed checkpoint follows it, and the chain including the
// checkpoint verifies through the Admin API (FR-AUD-03, ADR-0033). It also
// proves that WS9's recording store serves the recordings area once object
// storage is configured, even while the bucket is not reachable yet
// (FR-REC-04, ADR-0034). Run with make test-pkcs11.
func TestAuditAndRecordingsWired(t *testing.T) {
	module, token, pin := os.Getenv("ZERORAY_TEST_PKCS11_MODULE"), os.Getenv("ZERORAY_TEST_PKCS11_TOKEN_LABEL"), os.Getenv("ZERORAY_TEST_PKCS11_PIN")
	if module == "" || token == "" || pin == "" {
		t.Skip("ZERORAY_TEST_PKCS11_* not set; skipping SoftHSM2 test")
	}
	auditCheckpointInterval = 300 * time.Millisecond
	t.Cleanup(func() { auditCheckpointInterval = 0 })

	dir := t.TempDir()
	pinFile := filepath.Join(dir, "pin")
	if err := os.WriteFile(pinFile, []byte(pin+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ca := mtlstest.NewCA(t, "test server CA")
	certFile, keyFile := mtlstest.WriteFiles(t, dir, ca.Issue(t, mtlstest.Options{IPs: []net.IP{net.IPv4(127, 0, 0, 1)}, Server: true}))
	breakGlass := strings.Repeat("c", 40)
	dsn := pgtest.Start(t)
	p := apptest.Start(t, run, map[string]string{
		"ZERORAY_DATABASE_URL":                    dsn,
		"ZERORAY_DATABASE_MIGRATIONS_DIR":         "../../db/migrations",
		"ZERORAY_BASE_DOMAIN":                     "access.example.com",
		"ZERORAY_KEY_PROVIDER_TYPE":               "pkcs11",
		"ZERORAY_KEY_PROVIDER_PKCS11_MODULE_PATH": module,
		"ZERORAY_KEY_PROVIDER_PKCS11_TOKEN_LABEL": token,
		"ZERORAY_KEY_PROVIDER_PKCS11_PIN_FILE":    pinFile,
		"ZERORAY_KEY_PROVIDER_PKCS11_KEY_LABEL":   "controlplane-test-checkpoint-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		"ZERORAY_SERVER_LISTEN_ADDR":              "127.0.0.1:0",
		"ZERORAY_SERVER_TLS_CERT_FILE":            certFile,
		"ZERORAY_SERVER_TLS_KEY_FILE":             keyFile,
		"ZERORAY_IDENTITY_BREAK_GLASS_TOKEN":      breakGlass,
		// Nothing listens there; the store starts and reports per recording.
		"ZERORAY_RECORDINGS_OBJECT_STORAGE_ENDPOINT": "127.0.0.1:1",
		"ZERORAY_RECORDINGS_OBJECT_STORAGE_BUCKET":   "recordings",
		"ZERORAY_RECORDINGS_OBJECT_STORAGE_INSECURE": "true",
	})
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool, MinVersion: tls.VersionTLS13}}}
	call := func(method, path, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, "https://"+p.Addrs["api"].String()+"/api/admin/v1"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+breakGlass)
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
	if code, body := call(http.MethodGet, "/recordings", ""); code != http.StatusOK || !strings.Contains(body, `"items":[]`) {
		t.Fatalf("recordings area: %d %s", code, body)
	}
	if code, body := call(http.MethodPost, "/ray-groups", `{"name":"checkpoint-test"}`); code != http.StatusCreated {
		t.Fatalf("create ray group: %d %s", code, body)
	}

	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	deadline := time.Now().Add(15 * time.Second)
	for {
		var admin, checkpoints int
		// Only a checkpoint written after the admin event covers it.
		if err := conn.QueryRow(context.Background(), `SELECT count(*) FILTER (WHERE class = 'admin'),
			count(*) FILTER (WHERE class = 'system' AND action = 'checkpoint'
				AND seq > (SELECT coalesce(min(seq), 0) FROM audit_events WHERE class = 'admin'))
			FROM audit_events`).Scan(&admin, &checkpoints); err != nil {
			t.Fatal(err)
		}
		if admin > 0 && checkpoints > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no signed checkpoint after the admin change within 15 seconds (%d admin events, %d checkpoints)", admin, checkpoints)
		}
		time.Sleep(200 * time.Millisecond)
	}
	code, body := call(http.MethodGet, "/audit-events:verify", "")
	if code != http.StatusOK || !strings.Contains(body, `"valid":true`) {
		t.Fatalf("chain verification: %d %s", code, body)
	}
}
