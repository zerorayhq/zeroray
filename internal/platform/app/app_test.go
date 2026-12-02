package app

import (
	"crypto/tls"
	"testing"

	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// TestServerTLS covers NFR-SEC-01: listeners built from configuration use
// TLS 1.3, and require client certificates when a client CA is configured.
func TestServerTLS(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	dir := t.TempDir()
	certFile, keyFile := mtlstest.WriteFiles(t, dir, ca.Issue(t, mtlstest.Options{DNSNames: []string{"x"}, Server: true}))

	plain, err := ServerTLS(config.TLS{CertFile: certFile, KeyFile: keyFile}, nil)
	if err != nil || plain.MinVersion != tls.VersionTLS13 || plain.ClientAuth != tls.NoClientCert {
		t.Fatalf("server TLS: %+v %v", plain, err)
	}
	mutual, err := ServerTLS(config.TLS{CertFile: certFile, KeyFile: keyFile, ClientCAFile: ca.WriteCA(t, dir)}, mtls.AllowRoles(mtls.RoleRay))
	if err != nil || mutual.MinVersion != tls.VersionTLS13 || mutual.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("mutual TLS: %+v %v", mutual, err)
	}
	if _, err := ServerTLS(config.TLS{CertFile: certFile + ".missing", KeyFile: keyFile}, nil); err == nil {
		t.Fatal("missing certificate accepted")
	}
}

func TestConfigPath(t *testing.T) {
	env := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
	}
	if p, err := ConfigPath("x", []string{"-config", "/a.yaml"}, env(map[string]string{"ZERORAY_CONFIG": "/b.yaml"})); err != nil || p != "/a.yaml" {
		t.Fatalf("flag: %q %v", p, err)
	}
	if p, err := ConfigPath("x", nil, env(map[string]string{"ZERORAY_CONFIG": "/b.yaml"})); err != nil || p != "/b.yaml" {
		t.Fatalf("env: %q %v", p, err)
	}
	if _, err := ConfigPath("x", []string{"-bogus"}, env(nil)); err == nil {
		t.Fatal("unknown flag accepted")
	}
}
