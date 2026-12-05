package deploy_test

// Tests of the single-node installer's own certificate (TLS_CERT_FILE,
// TLS_KEY_FILE, TLS_CA_FILE; ADR-0058 amendment of 2026-12-05): the front
// serves it instead of Let's Encrypt, and the control plane trusts the
// private root for the identity provider (controlplane.extraRootCAs). The
// nightly single-node job installs this way on the GitHub runner, where
// no public DNS name exists (FR-IDN-01, NFR-OPS-01).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, name string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour * 30),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// leaf writes a certificate for names signed by ca and its key; returns the paths.
func (ca testCA) leaf(t *testing.T, dir, base string, validFor time.Duration, names ...string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(validFor),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	c, k := filepath.Join(dir, base+".crt"), filepath.Join(dir, base+".key")
	write(t, c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	write(t, k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
	return c, k
}

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestSingleNodeOwnCertificateChecks_NFR_OPS_01: the installer refuses an
// own certificate that would not work before it changes anything.
func TestSingleNodeOwnCertificateChecks_NFR_OPS_01(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not found")
	}
	dir := t.TempDir()
	ca, other := newTestCA(t, "Test root"), newTestCA(t, "Other root")
	caFile, otherFile := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "other.crt")
	write(t, caFile, ca.pem)
	write(t, otherFile, other.pem)
	wild, wildKey := ca.leaf(t, dir, "wild", 30*24*time.Hour, "*.zeroray.test")
	narrow, narrowKey := ca.leaf(t, dir, "narrow", 30*24*time.Hour, "portal.zeroray.test", "admin.zeroray.test", "keycloak.zeroray.test")
	short, shortKey := ca.leaf(t, dir, "short", time.Hour, "*.zeroray.test")
	for _, tc := range []struct {
		name, cert, key, ca, apps, want string
	}{
		{"wildcard with root", wild, wildKey, caFile, "wiki=http://10.0.0.2:80 jump=ssh://10.0.0.3:22", "TLS: own certificate"},
		{"publicly trusted, no root", wild, wildKey, "", "", "TLS: own certificate"},
		{"names without the application", narrow, narrowKey, caFile, "wiki=http://10.0.0.2:80", "does not cover wiki.zeroray.test"},
		{"names, remote application only", narrow, narrowKey, caFile, "jump=ssh://10.0.0.3:22", "TLS: own certificate"},
		{"key of another certificate", wild, narrowKey, caFile, "", "does not belong"},
		{"other root", wild, wildKey, otherFile, "", "does not chain to TLS_CA_FILE"},
		{"expires today", short, shortKey, caFile, "", "expires within a day"},
		{"certificate only", wild, "", "", "", "set TLS_CERT_FILE and TLS_KEY_FILE together"},
		{"root only", "", "", caFile, "", "set TLS_CERT_FILE and TLS_KEY_FILE together"},
		{"not a certificate", wildKey, wildKey, "", "", "is not a PEM certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := runSourced(t, "", `DOMAIN=zeroray.test; check_tls_files && echo checked`,
				"TLS_CERT_FILE="+tc.cert, "TLS_KEY_FILE="+tc.key, "TLS_CA_FILE="+tc.ca, "APPS="+tc.apps)
			if !strings.Contains(r.out, tc.want) {
				t.Errorf("want %q in\n%s", tc.want, r.out)
			}
			if ok := strings.Contains(r.out, "checked"); ok != strings.HasPrefix(tc.want, "TLS:") {
				t.Errorf("accepted = %v\n%s", ok, r.out)
			}
		})
	}
	// Without any of them, Let's Encrypt as before.
	if r, _ := runSourced(t, "", `DOMAIN=zeroray.test; check_tls_files && echo checked`); strings.TrimSpace(r.out) != "checked" {
		t.Errorf("no own certificate: %s", r.out)
	}
}

// TestSingleNodeOwnCertificateFront_FR_IDN_01: with an own certificate the
// front's routers use the TLS store's default certificate, no Let's
// Encrypt resolver remains, and the Keycloak root redirect (#166) stays.
func TestSingleNodeOwnCertificateFront_FR_IDN_01(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, "Test root")
	cert, key := ca.leaf(t, dir, "wild", 30*24*time.Hour, "*.zeroray.test")
	r, state := runSourced(t, "v1.31.5+k3s1", `DOMAIN=zeroray.test
KEYCLOAK_URL=https://keycloak.$DOMAIN OIDC_ISSUER=https://keycloak.$DOMAIN/realms/$REALM ADMIN_HOST=admin.$DOMAIN
KEYCLOAK_ACCOUNT_URL=$OIDC_ISSUER/account/
install_front`, "STUB_LB=1", "TLS_CERT_FILE="+cert, "TLS_KEY_FILE="+key, "APPS=wiki=http://10.0.0.2:80")
	if !strings.Contains(r.out, "LoadBalancer Services already use ports") {
		t.Fatalf("install_front did not stop where the test expects\n%s", r.out)
	}
	raw, err := os.ReadFile(filepath.Join(state, "state", "front-dynamic.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "certResolver") {
		t.Errorf("front routes still use Let's Encrypt\n%s", raw)
	}
	var cfg struct {
		HTTP struct {
			Routers map[string]struct {
				TLS map[string]any `yaml:"tls"`
			} `yaml:"routers"`
		} `yaml:"http"`
		TLS struct {
			Certificates []map[string]string `yaml:"certificates"`
			Stores       map[string]struct {
				DefaultCertificate map[string]string `yaml:"defaultCertificate"`
			} `yaml:"stores"`
		} `yaml:"tls"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("front routes: %v\n%s", err, raw)
	}
	for _, name := range []string{"keycloak", "keycloak-root", "admin", "dp-portal", "dp-wiki"} {
		rt, ok := cfg.HTTP.Routers[name]
		if !ok || rt.TLS == nil {
			t.Errorf("router %s missing or without TLS", name)
		}
	}
	if got := cfg.TLS.Stores["default"].DefaultCertificate["certFile"]; got != "/tls/tls.crt" {
		t.Errorf("default certificate = %q", got)
	}
	if len(cfg.TLS.Certificates) != 1 || cfg.TLS.Certificates[0]["keyFile"] != "/tls/tls.key" {
		t.Errorf("certificates = %v", cfg.TLS.Certificates)
	}
	if !strings.Contains(r.calls, "create secret tls front-tls") {
		t.Errorf("the front's certificate Secret was not created\n%s", r.calls)
	}
	// Without it: Let's Encrypt routers, and a Secret of an earlier own
	// certificate goes.
	r, state = runSourced(t, "v1.31.5+k3s1", `DOMAIN=zeroray.test
KEYCLOAK_URL=https://keycloak.$DOMAIN OIDC_ISSUER=https://keycloak.$DOMAIN/realms/$REALM ADMIN_HOST=admin.$DOMAIN
KEYCLOAK_ACCOUNT_URL=$OIDC_ISSUER/account/
install_front`, "STUB_LB=1")
	raw, _ = os.ReadFile(filepath.Join(state, "state", "front-dynamic.yaml"))
	if strings.Count(string(raw), "tls: {certResolver: le}") != 4 || strings.Contains(string(raw), "defaultCertificate") {
		t.Errorf("Let's Encrypt routes changed\n%s", raw)
	}
	if !strings.Contains(r.calls, "delete secret front-tls --ignore-not-found") {
		t.Errorf("a stale own certificate stays\n%s", r.calls)
	}
	script, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy/single-node/install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`--set-file "controlplane.extraRootCAs.pem=$TLS_CA_FILE"`,
		`${TLS_CA_FILE:+--cacert "$TLS_CA_FILE"} --resolve "keycloak.$DOMAIN:443:$node_ip"`,
		`configmap/front-backend-ca secret/front-tls`} {
		if !strings.Contains(string(script), want) {
			t.Errorf("install.sh does not contain %q", want)
		}
	}
}

// TestControlPlaneExtraRootCAs_FR_IDN_01: controlplane.extraRootCAs adds a
// root to the control plane's system trust (identity provider behind a
// private CA) without replacing the image's bundle.
func TestControlPlaneExtraRootCAs_FR_IDN_01(t *testing.T) {
	root := repoRoot(t)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	write(t, caFile, newTestCA(t, "Test root").pem)
	base := []string{"-f", filepath.Join(root, "deploy/helm/zeroray/values-single-node.yaml"), "--set", "baseDomain=zeroray.test",
		"--set-file", "keycloak.bundled.realmTemplate=" + filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl")}

	objs, err := render(t, base...)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := controlplaneEnv(t, objs)["SSL_CERT_DIR"]; ok {
		t.Error("SSL_CERT_DIR set without extra roots")
	}

	objs, err = render(t, append(base, "--set-file", "controlplane.extraRootCAs.pem="+caFile)...)
	if err != nil {
		t.Fatal(err)
	}
	if got := str(controlplaneEnv(t, objs)["SSL_CERT_DIR"], "value"); got != "/etc/zeroray/extra-roots" {
		t.Errorf("SSL_CERT_DIR = %q", got)
	}
	if _, ok := controlplaneEnv(t, objs)["SSL_CERT_FILE"]; ok {
		t.Error("SSL_CERT_FILE would replace the image's bundle")
	}
	cm := find(t, objs, "ConfigMap", cpNS, "zeroray-controlplane")
	if !strings.Contains(str(cm, "data", "extra-roots.crt"), "BEGIN CERTIFICATE") {
		t.Error("the root is not in the control plane ConfigMap")
	}
	spec := podSpec(find(t, objs, "Deployment", cpNS, "zeroray-controlplane"))
	mounted := false
	for _, m := range list(list(spec, "containers")[0], "volumeMounts") {
		if str(m, "name") == "extra-roots" && str(m, "mountPath") == "/etc/zeroray/extra-roots" {
			mounted = true
		}
	}
	if !mounted {
		t.Error("extra roots not mounted in the control plane container")
	}

	objs, err = render(t, append(base, "--set", "controlplane.extraRootCAs.configMap=corp-roots", "--set", "controlplane.extraRootCAs.key=roots.pem")...)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range list(podSpec(find(t, objs, "Deployment", cpNS, "zeroray-controlplane")), "volumes") {
		if str(v, "name") == "extra-roots" && str(v, "configMap", "name") == "corp-roots" &&
			str(list(v, "configMap", "items")[0], "key") == "roots.pem" {
			found = true
		}
	}
	if !found {
		t.Error("extraRootCAs.configMap is not mounted")
	}

	if _, err := render(t, append(base, "--set-file", "controlplane.extraRootCAs.pem="+caFile, "--set", "controlplane.extraRootCAs.configMap=x")...); err == nil ||
		!strings.Contains(err.Error(), "not both") {
		t.Errorf("pem and configMap together: %v", err)
	}
	if _, err := render(t, append(base, "--set", "controlplane.extraRootCAs.pem=nonsense")...); err == nil ||
		!strings.Contains(err.Error(), "no PEM certificate") {
		t.Errorf("no PEM: %v", err)
	}
}
