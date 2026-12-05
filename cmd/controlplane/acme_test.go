package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// TestACMEHTTPClient covers FR-CRT-03 (ADR-0045 decision 8, ADR-0056): the
// ACME client trusts the private ACME root of upstream_trust, so a private
// directory such as the chart's step-ca is reachable, and refuses a
// directory whose root it was not given.
func TestACMEHTTPClient(t *testing.T) {
	ca := mtlstest.NewCA(t, "private ACME root")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"newNonce":"x"}`))
	}))
	cert := ca.Issue(t, mtlstest.Options{IPs: []net.IP{net.IPv4(127, 0, 0, 1)}, Server: true})
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()

	cfg := defaultConfig()
	cfg.UpstreamTrust.PrivateCAFile = ca.WriteCA(t, t.TempDir())
	c, err := acmeHTTPClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c.Timeout != acmeTimeout {
		t.Fatalf("timeout %v", c.Timeout)
	}
	resp, err := c.Get(srv.URL + "/acme/acme/directory")
	if err != nil {
		t.Fatalf("private directory: %v", err)
	}
	_ = resp.Body.Close()

	plain, err := acmeHTTPClient(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := plain.Get(srv.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("a directory with an unknown root was trusted")
	}

	cfg.UpstreamTrust.PrivateCAFile = filepath.Join(t.TempDir(), "missing.pem")
	if _, err := acmeHTTPClient(cfg); err == nil || !strings.Contains(err.Error(), "upstream_trust.private_ca_file") {
		t.Fatalf("missing root file: %v", err)
	}
}

// TestDNSProviders covers FR-CRT-02 (section 5.14, ADR-0045 decision 7):
// pki.acme.dns_providers registers "google-cloud-dns" with a service
// account key file; nothing configured registers nothing, and an unknown
// name or a partial or unreadable configuration stops the start.
func TestDNSProviders(t *testing.T) {
	ctx := t.Context()
	got, err := dnsProviders(ctx, ACMEConfig{})
	if err != nil || len(got) != 0 {
		t.Fatalf("empty configuration: %v %v", got, err)
	}
	one := func(name string, p DNSProviderConfig) ACMEConfig {
		return ACMEConfig{DNSProviders: map[string]DNSProviderConfig{name: p}}
	}
	if _, err := dnsProviders(ctx, one("route53", DNSProviderConfig{Project: "p", ManagedZone: "z"})); err == nil || !strings.Contains(err.Error(), "unknown provider") {
		t.Fatalf("unknown provider: %v", err)
	}
	if _, err := dnsProviders(ctx, one(googleCloudDNS, DNSProviderConfig{Project: "p"})); err == nil || !strings.Contains(err.Error(), "managed_zone") {
		t.Fatalf("partial configuration: %v", err)
	}
	missing := DNSProviderConfig{Project: "p", ManagedZone: "z", CredentialsFile: filepath.Join(t.TempDir(), "missing.json")}
	if _, err := dnsProviders(ctx, one(googleCloudDNS, missing)); err == nil || !strings.Contains(err.Error(), "dns_providers.google-cloud-dns") {
		t.Fatalf("missing credentials file: %v", err)
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	sa, _ := json.Marshal(map[string]string{
		"type": "service_account", "project_id": "p", "private_key_id": "k1", "private_key": string(keyPEM),
		"client_email": "dns@p.iam.gserviceaccount.com", "client_id": "1", "token_uri": "https://oauth2.example.invalid/token",
	})
	file := filepath.Join(t.TempDir(), "sa.json")
	if err := os.WriteFile(file, sa, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = dnsProviders(ctx, one(googleCloudDNS, DNSProviderConfig{Project: "p", ManagedZone: "z", CredentialsFile: file}))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got[googleCloudDNS]; !ok || len(got) != 1 {
		t.Fatalf("providers %v", got)
	}
}

// TestACMEConfigKeys covers the configuration keys of ADR-0045 decision 7:
// pki.acme.dns_providers.<name> and pki.acme.dns_propagation_delay load
// from the YAML file, whose unknown keys are refused.
func TestACMEConfigKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "controlplane.yaml")
	yaml := "pki:\n  acme:\n    dns_propagation_delay: 30s\n    dns_providers:\n      google-cloud-dns:\n        project: p\n        managed_zone: z\n        credentials_file: /var/run/secrets/dns/key.json\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	noEnv := func(string) (string, bool) { return "", false }
	cfg := defaultConfig()
	if err := config.Load(path, config.EnvPrefix, noEnv, cfg); err != nil {
		t.Fatal(err)
	}
	want := DNSProviderConfig{Project: "p", ManagedZone: "z", CredentialsFile: "/var/run/secrets/dns/key.json"}
	if cfg.PKI.ACME.DNSPropagationDelay != 30*time.Second || cfg.PKI.ACME.DNSProviders[googleCloudDNS] != want {
		t.Fatalf("pki.acme = %+v", cfg.PKI.ACME)
	}
	if err := os.WriteFile(path, []byte("pki:\n  acme:\n    google_cloud_dns:\n      project: p\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := config.Load(path, config.EnvPrefix, noEnv, defaultConfig()); err == nil {
		t.Fatal("an unknown pki.acme key was accepted")
	}
}

// TestDataPlaneChallengesTLSALPN01Only covers ADR-0053 decision 1
// (FR-CRT-01): the data plane publisher offers TLS-ALPN-01 and refuses
// HTTP-01, so createCertificate answers challenge_not_available for it.
func TestDataPlaneChallengesTLSALPN01Only(t *testing.T) {
	p := dataPlaneChallenges{}
	if !p.Supports(pki.ChallengeTLSALPN01) || p.Supports(pki.ChallengeHTTP01) {
		t.Fatal("supported challenge types")
	}
	if err := p.Present(t.Context(), pki.Challenge{Type: pki.ChallengeHTTP01, Host: "a.example.org"}); err == nil {
		t.Fatal("http-01 presented")
	}
}
