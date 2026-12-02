//go:build pkcs11

package main

import (
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// TestWebhookWiring proves that WS3's webhook parts are wired into the
// control plane (FR-POL-05, FR-POL-07, ADR-0036, ADR-0041): the Admin API
// serves the webhook endpoints and seals their HMAC secrets with the
// envelope, the management listener serves the verdict API, and once a
// mutual TLS endpoint exists the listener asks for client certificates, so
// that endpoint's external system pushes a verdict with its certificate
// while a push without one answers 401 and an administrator's client
// without a certificate still reaches the Admin API. Run with make
// test-pkcs11.
func TestWebhookWiring(t *testing.T) {
	module, token, pin := os.Getenv("ZERORAY_TEST_PKCS11_MODULE"), os.Getenv("ZERORAY_TEST_PKCS11_TOKEN_LABEL"), os.Getenv("ZERORAY_TEST_PKCS11_PIN")
	if module == "" || token == "" || pin == "" {
		t.Skip("ZERORAY_TEST_PKCS11_* not set; skipping SoftHSM2 test")
	}
	ttl := webhookClientCATTL
	webhookClientCATTL = 50 * time.Millisecond
	t.Cleanup(func() { webhookClientCATTL = ttl })

	dir := t.TempDir()
	pinFile := filepath.Join(dir, "pin")
	if err := os.WriteFile(pinFile, []byte(pin+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	serverCA := mtlstest.NewCA(t, "test server CA")
	certFile, keyFile := mtlstest.WriteFiles(t, dir, serverCA.Issue(t, mtlstest.Options{IPs: []net.IP{net.IPv4(127, 0, 0, 1)}, Server: true}))
	breakGlass := strings.Repeat("b", 40)
	p := apptest.Start(t, run, map[string]string{
		"ZERORAY_DATABASE_URL":                    pgtest.Start(t),
		"ZERORAY_DATABASE_MIGRATIONS_DIR":         "../../db/migrations",
		"ZERORAY_BASE_DOMAIN":                     "access.example.com",
		"ZERORAY_KEY_PROVIDER_TYPE":               "pkcs11",
		"ZERORAY_KEY_PROVIDER_PKCS11_MODULE_PATH": module,
		"ZERORAY_KEY_PROVIDER_PKCS11_TOKEN_LABEL": token,
		"ZERORAY_KEY_PROVIDER_PKCS11_PIN_FILE":    pinFile,
		"ZERORAY_KEY_PROVIDER_PKCS11_KEY_LABEL":   "controlplane-test-webhook-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		"ZERORAY_SERVER_LISTEN_ADDR":              "127.0.0.1:0",
		"ZERORAY_SERVER_TLS_CERT_FILE":            certFile,
		"ZERORAY_SERVER_TLS_KEY_FILE":             keyFile,
		"ZERORAY_IDENTITY_BREAK_GLASS_TOKEN":      breakGlass,
		"ZERORAY_POLICY_WEBHOOK_CALLBACK_URL":     "https://admin.example.com/api/webhook/v1/verdicts",
	})
	base := "https://" + p.Addrs["api"].String()

	external := mtlstest.NewCA(t, "external system CA")
	identity, _ := url.Parse("spiffe://siem.example.com/push")
	extCert := external.Issue(t, mtlstest.Options{URIs: []*url.URL{identity}, Client: true})
	clientFor := func(cert *tls.Certificate) *http.Client {
		cfg := &tls.Config{RootCAs: serverCA.Pool, MinVersion: tls.VersionTLS13}
		if cert != nil {
			cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
		}
		// A new transport per call, so that no connection is reused across
		// a change of the client CAs.
		return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
	}
	call := func(c *http.Client, method, path, body string, header map[string]string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range header {
			req.Header.Set(k, v)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	// Webhook endpoints belong to the Policy Administrator, so the
	// break-glass System Administrator issues such an API token first.
	tokenReq, _ := json.Marshal(map[string]any{"name": "policy", "role": "Policy Administrator", "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	code, body := call(clientFor(nil), http.MethodPost, "/api/admin/v1/api-tokens", string(tokenReq), map[string]string{"Authorization": "Bearer " + breakGlass})
	var issued struct {
		Token string `json:"token"`
	}
	if code != http.StatusCreated || json.Unmarshal([]byte(body), &issued) != nil || issued.Token == "" {
		t.Fatalf("issue Policy Administrator token: %d", code)
	}
	admin := map[string]string{"Authorization": "Bearer " + issued.Token}

	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: external.Cert.Raw}))
	create, _ := json.Marshal(map[string]any{
		"name": "SIEM", "url": "https://siem.example.com/zeroray", "hmac_secret": strings.Repeat("s", 32),
		"inbound_auth": "mutual_tls", "inbound_client_identity": identity.String(), "inbound_client_ca_pem": caPEM,
	})
	code, body = call(clientFor(nil), http.MethodPost, "/api/admin/v1/webhook-endpoints", string(create), admin)
	if code != http.StatusCreated {
		t.Fatalf("create webhook endpoint: %d %s", code, body)
	}
	var ep struct {
		ID            string `json:"id"`
		HMACSecretSet bool   `json:"hmac_secret_set"`
	}
	if err := json.Unmarshal([]byte(body), &ep); err != nil || ep.ID == "" || !ep.HMACSecretSet {
		t.Fatalf("created endpoint %s: %v", body, err)
	}
	if strings.Contains(body, strings.Repeat("s", 32)) {
		t.Fatal("HMAC secret returned by the Admin API")
	}

	push := `{"user":{"idp_id":"0193a4a0-0000-7000-8000-000000000001","subject":"alice"},"verdict":"deny","reason":"test"}`
	pushHeader := map[string]string{"Zeroray-Webhook-Endpoint": ep.ID}
	if code, body := call(clientFor(nil), http.MethodPost, verdictPath, push, pushHeader); code != http.StatusUnauthorized {
		t.Fatalf("push without a client certificate: %d %s", code, body)
	}
	// The listener picks up the new endpoint's client CA on its ticker.
	deadline := time.Now().Add(10 * time.Second)
	for {
		code, body = call(clientFor(&extCert), http.MethodPost, verdictPath, push, pushHeader)
		if code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("push with the external system's certificate: %d %s", code, body)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(body, `"status":"applied"`) {
		t.Fatalf("push answer %s", body)
	}
	// Now that the listener requests client certificates, a push without
	// one is still refused.
	if code, body := call(clientFor(nil), http.MethodPost, verdictPath, push, pushHeader); code != http.StatusUnauthorized {
		t.Fatalf("push without a client certificate after the CA was loaded: %d %s", code, body)
	}
	// The verdict API is counted like the Admin API (ADR-0030).
	if code, body := p.Get(t, "observability", "/metrics"); code != http.StatusOK || !strings.Contains(body, `route="`+verdictPath+`"`) {
		t.Fatalf("/metrics without the verdict route: %d", code)
	}
	// An administrator without a client certificate is unaffected.
	if code, body := call(clientFor(nil), http.MethodGet, "/api/admin/v1/webhook-endpoints", "", admin); code != http.StatusOK || !strings.Contains(body, ep.ID) {
		t.Fatalf("list webhook endpoints: %d %s", code, body)
	}
}
