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
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	pem    []byte
	keyPEM []byte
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
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})}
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
	// Public roots as the control plane image has them: one directory
	// with the test root (trusted), one without it.
	publicWith, publicWithout := filepath.Join(dir, "public-with"), filepath.Join(dir, "public-without")
	for _, d := range []string{publicWith, publicWithout} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(publicWith, "Test_root.crt"), ca.pem)
	write(t, filepath.Join(publicWithout, "Other_root.crt"), other.pem)
	// The host's default certificate directory (update-ca-certificates
	// links a company root into /etc/ssl/certs by hash): openssl reads it
	// as SSL_CERT_DIR even with -CAfile unless told not to.
	hostDir := filepath.Join(dir, "host-certs")
	if err := os.MkdirAll(hostDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(hostDir, "company.pem"), ca.pem)
	if out, err := exec.Command("openssl", "rehash", hostDir).CombinedOutput(); err != nil {
		t.Fatalf("rehash: %v %s", err, out)
	}
	// A root file that also holds the CA's private key.
	caWithKey := filepath.Join(dir, "ca-with-key.pem")
	write(t, caWithKey, append(append([]byte{}, ca.pem...), ca.keyPEM...))
	// The certificate's key, encrypted with a passphrase.
	encKey := filepath.Join(dir, "wild-enc.key")
	if out, err := exec.Command("openssl", "pkey", "-in", wildKey, "-aes256", "-passout", "pass:test-only", "-out", encKey).CombinedOutput(); err != nil {
		t.Fatalf("encrypt key: %v %s", err, out)
	}
	for _, tc := range []struct {
		name, cert, key, ca, apps, want string
		env                             []string
	}{
		{"wildcard with root", wild, wildKey, caFile, "wiki=http://10.0.0.2:80 jump=ssh://10.0.0.3:22", "TLS: own certificate", nil},
		// Without TLS_CA_FILE the control plane gets no extra root: a
		// privately signed certificate would break every login (review of
		// #212), so it is refused before anything changes.
		{"private root, no TLS_CA_FILE", wild, wildKey, "", "", "not publicly trusted", []string{"PUBLIC_ROOTS_DIR=" + publicWithout}},
		// A company root in the host's store (update-ca-certificates; openssl
		// reads SSL_CERT_FILE as its default store) is not enough: the
		// control plane image trusts only the public roots (re-review of #212).
		{"company root in the host store only", wild, wildKey, "", "", "not publicly trusted",
			[]string{"SSL_CERT_FILE=" + caFile, "PUBLIC_ROOTS_DIR=" + publicWithout}},
		{"company root in the host directory only", wild, wildKey, "", "", "not publicly trusted",
			[]string{"SSL_CERT_DIR=" + hostDir, "PUBLIC_ROOTS_DIR=" + publicWithout}},
		{"other root, chain in the host directory", wild, wildKey, otherFile, "", "does not chain to TLS_CA_FILE",
			[]string{"SSL_CERT_DIR=" + hostDir}},
		// A certificate that chains to a public root needs no TLS_CA_FILE.
		{"public root, no TLS_CA_FILE", wild, wildKey, "", "", "TLS: own certificate", []string{"PUBLIC_ROOTS_DIR=" + publicWith}},
		{"no public roots on the host", wild, wildKey, "", "", "no public root certificates", []string{"PUBLIC_ROOTS_DIR=" + filepath.Join(dir, "missing")}},
		{"root file with a private key", wild, wildKey, caWithKey, "", "contains a private key", nil},
		{"encrypted key", wild, encKey, caFile, "", "encrypted with a passphrase", nil},
		{"names without the application", narrow, narrowKey, caFile, "wiki=http://10.0.0.2:80", "does not cover wiki.zeroray.test", nil},
		{"names, remote application only", narrow, narrowKey, caFile, "jump=ssh://10.0.0.3:22", "TLS: own certificate", nil},
		{"key of another certificate", wild, narrowKey, caFile, "", "does not belong", nil},
		{"other root", wild, wildKey, otherFile, "", "does not chain to TLS_CA_FILE", nil},
		{"expires today", short, shortKey, caFile, "", "expires within a day", nil},
		{"certificate only", wild, "", "", "", "set TLS_CERT_FILE and TLS_KEY_FILE together", nil},
		{"root only", "", "", caFile, "", "set TLS_CERT_FILE and TLS_KEY_FILE together", nil},
		{"not a certificate", wildKey, wildKey, "", "", "is not a PEM certificate", nil},
		{"TLS_CA_DROP not a switch", wild, wildKey, caFile, "", "TLS_CA_DROP must be 1, 0 or empty", []string{"TLS_CA_DROP=yes"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := append([]string{"TLS_CERT_FILE=" + tc.cert, "TLS_KEY_FILE=" + tc.key, "TLS_CA_FILE=" + tc.ca, "APPS=" + tc.apps}, tc.env...)
			r, _ := runSourced(t, "", `DOMAIN=zeroray.test; check_tls_files && echo checked`, env...)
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
	for _, want := range []string{`--set-file "controlplane.extraRootCAs.pem=$STATE_DIR/front-root-ca.crt"`,
		"disable_break_glass\nverify_front\nsummary",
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
	withKey := filepath.Join(dir, "ca-with-key.pem")
	ca := newTestCA(t, "Key root")
	write(t, withKey, append(append([]byte{}, ca.pem...), ca.keyPEM...))
	if _, err := render(t, append(base, "--set-file", "controlplane.extraRootCAs.pem="+withKey)...); err == nil ||
		!strings.Contains(err.Error(), "private key") {
		t.Errorf("pem with a private key: %v", err)
	}
	if _, err := render(t, append(base, "--set", "controlplane.extraRootCAs.pem=nonsense")...); err == nil ||
		!strings.Contains(err.Error(), "no PEM certificate") {
		t.Errorf("no PEM: %v", err)
	}
}

// TestSingleNodeVerifyFront_FR_IDN_01: before it prints "done", the
// installer checks portal, Admin API and issuer through the front at the
// node's address, with the run's root when TLS_CA_FILE is set, and names
// what does not answer (review of #212).
func TestSingleNodeVerifyFront_FR_IDN_01(t *testing.T) {
	const fake = `kubectl() { echo "${NODE_IP-10.0.0.9}"; }
curl() {
  echo "curl $*" >> "$STUB_LOG"
  case "$*" in
    *admin.zeroray.test*) echo "${ADMIN_CODE:-200}" ;;
    *portal.zeroray.test*) echo 302 ;;
    *) echo 200 ;;
  esac
}
DOMAIN=zeroray.test ADMIN_HOST=admin.$DOMAIN OIDC_ISSUER=https://keycloak.$DOMAIN/realms/$REALM PUBLIC_IP=10.0.0.9
verify_front && echo verified`
	r, _ := runSourced(t, "", fake, "TLS_CERT_FILE=/x/tls.crt", "TLS_CA_FILE=/x/ca.crt")
	if !strings.Contains(r.out, "verified") {
		t.Fatalf("all answering: not verified\n%s", r.out)
	}
	for _, want := range []string{"--cacert /x/ca.crt --capath /", "/empty-capath --resolve portal.zeroray.test:443:",
		"https://admin.zeroray.test/api/admin/v1/auth/login-options",
		"https://keycloak.zeroray.test/realms/zeroray-dev/.well-known/openid-configuration"} {
		if !strings.Contains(r.calls, want) {
			t.Errorf("no check with %q\n%s", want, r.calls)
		}
	}
	roots := t.TempDir()
	write(t, filepath.Join(roots, "Public.crt"), newTestCA(t, "Public root").pem)
	r, _ = runSourced(t, "", fake, "ADMIN_CODE=502", "VERIFY_FRONT_SECONDS=0", "PUBLIC_ROOTS_DIR="+roots)
	if strings.Contains(r.out, "verified") || !strings.Contains(r.out, "https://admin.zeroray.test/api/admin/v1/auth/login-options (HTTP 502)") {
		t.Errorf("admin 502 on the Let's Encrypt path:\n%s", r.out)
	}
	// A status other than 000 came through a verified handshake: no
	// certificate or Let's Encrypt hint for it (issue #225).
	if strings.Contains(r.out, "HTTP 000") || strings.Contains(r.out, "Let's Encrypt") ||
		!strings.Contains(r.out, "kubectl -n zeroray-front logs deploy/front") {
		t.Errorf("admin 502 got the hint for HTTP 000:\n%s", r.out)
	}
	// Without TLS_CA_FILE: the public roots, not the host's store.
	if !strings.Contains(r.calls, "public-roots.crt --capath ") {
		t.Errorf("without TLS_CA_FILE the check does not use the public roots\n%s", r.calls)
	}
	// The portal accepts 2xx and 3xx only.
	r, _ = runSourced(t, "", strings.Replace(fake, "echo 302", "echo 404", 1), "VERIFY_FRONT_SECONDS=0", "TLS_CA_FILE=/x/ca.crt")
	if !strings.Contains(r.out, "https://portal.zeroray.test/ (HTTP 404)") {
		t.Errorf("portal 404 accepted:\n%s", r.out)
	}
	r, _ = runSourced(t, "", fake, "NODE_IP=", "TLS_CA_FILE=/x/ca.crt")
	if !strings.Contains(r.out, "reports no InternalIP") || strings.Contains(r.out, "verified") {
		t.Errorf("empty node address:\n%s", r.out)
	}
}

// TestSingleNodeVerifyFrontAdminAllow_FR_IDN_01: with ADMIN_ALLOW the front
// refuses the admin host to the node's own address, which the check uses;
// that 403 came through a handshake verified against the expected root, so
// the check passes (issue #225). HTTP 000 (no connection or an untrusted
// certificate) still fails, with the Let's Encrypt hint only then, and
// without ADMIN_ALLOW a 403 from the admin host still fails.
func TestSingleNodeVerifyFrontAdminAllow_FR_IDN_01(t *testing.T) {
	const fake = `kubectl() { echo 10.0.0.9; }
curl() {
  echo "curl $*" >> "$STUB_LOG"
  case "$*" in
    *admin.zeroray.test*) echo "${ADMIN_CODE:-403}"; [ "${ADMIN_CODE:-403}" != 000 ] || return 60 ;;
    *portal.zeroray.test*) echo 302 ;;
    *) echo 200 ;;
  esac
}
DOMAIN=zeroray.test ADMIN_HOST=admin.$DOMAIN OIDC_ISSUER=https://keycloak.$DOMAIN/realms/$REALM PUBLIC_IP=203.0.113.9
verify_front && echo verified`
	roots := t.TempDir()
	write(t, filepath.Join(roots, "Public.crt"), newTestCA(t, "Public root").pem)
	pub := "PUBLIC_ROOTS_DIR=" + roots

	r, _ := runSourced(t, "", fake, "ADMIN_ALLOW=198.51.100.0/24", "VERIFY_FRONT_SECONDS=0", pub)
	if !strings.Contains(r.out, "verified") {
		t.Fatalf("ADMIN_ALLOW and admin 403 through a verified handshake: not verified\n%s", r.out)
	}
	if !strings.Contains(r.out, "refuses the node's own address 10.0.0.9 (HTTP 403), as ADMIN_ALLOW asks") {
		t.Errorf("the refused admin host is not reported\n%s", r.out)
	}
	// The trust store stays isolated (#212): only the expected roots.
	if !strings.Contains(r.calls, "public-roots.crt --capath ") || !strings.Contains(r.calls, "/empty-capath --resolve admin.zeroray.test:443:10.0.0.9 ") {
		t.Errorf("the admin check does not use only the expected roots\n%s", r.calls)
	}

	r, _ = runSourced(t, "", fake, "ADMIN_ALLOW=198.51.100.0/24", "ADMIN_CODE=200", "VERIFY_FRONT_SECONDS=0", pub)
	if !strings.Contains(r.out, "verified") || strings.Contains(r.out, "refuses") {
		t.Errorf("ADMIN_ALLOW covering the node and admin 200:\n%s", r.out)
	}

	r, _ = runSourced(t, "", fake, "ADMIN_ALLOW=198.51.100.0/24", "ADMIN_CODE=000", "VERIFY_FRONT_SECONDS=0", pub)
	if strings.Contains(r.out, "verified") ||
		!strings.Contains(r.out, "https://admin.zeroray.test/api/admin/v1/auth/login-options (HTTP 000)") ||
		!strings.Contains(r.out, "HTTP 000: no connection or an untrusted certificate; are ports 80 and 443 of 203.0.113.9 reachable for Let's Encrypt?") {
		t.Errorf("ADMIN_ALLOW and admin 000:\n%s", r.out)
	}

	r, _ = runSourced(t, "", fake, "ADMIN_ALLOW=198.51.100.0/24", "ADMIN_CODE=000", "VERIFY_FRONT_SECONDS=0",
		"TLS_CERT_FILE=/x/tls.crt", "TLS_CA_FILE=/x/ca.crt")
	if strings.Contains(r.out, "verified") || strings.Contains(r.out, "Let's Encrypt") ||
		!strings.Contains(r.out, "HTTP 000: no connection or an untrusted certificate; check TLS_CERT_FILE and TLS_CA_FILE") {
		t.Errorf("own certificate and admin 000:\n%s", r.out)
	}

	for _, code := range []string{"502", "401"} {
		r, _ = runSourced(t, "", fake, "ADMIN_ALLOW=198.51.100.0/24", "ADMIN_CODE="+code, "VERIFY_FRONT_SECONDS=0", pub)
		if strings.Contains(r.out, "verified") || !strings.Contains(r.out, "login-options (HTTP "+code+")") || strings.Contains(r.out, "Let's Encrypt") {
			t.Errorf("ADMIN_ALLOW and admin %s:\n%s", code, r.out)
		}
	}

	r, _ = runSourced(t, "", fake, "VERIFY_FRONT_SECONDS=0", pub)
	if strings.Contains(r.out, "verified") || !strings.Contains(r.out, "login-options (HTTP 403)") || strings.Contains(r.out, "Let's Encrypt") {
		t.Errorf("no ADMIN_ALLOW and admin 403 accepted:\n%s", r.out)
	}
}

// TestSingleNodeKeepsExtraRoots_FR_IDN_01: a rerun without TLS_CA_FILE
// does not silently drop the root an earlier run gave the control plane
// (re-review of #212); TLS_CA_DROP=1, TLS_CA_FILE or RESET=1 lets it run.
func TestSingleNodeKeepsExtraRoots_FR_IDN_01(t *testing.T) {
	const snippet = `HELM=helm_fake
helm_fake() { echo "helm $*" >> "$STUB_LOG"; echo "${VALUES:-{\}}"; }
check_extra_roots && echo allowed`
	had := `{"controlplane":{"extraRootCAs":{"pem":"-----BEGIN CERTIFICATE-----"}}}`
	for _, tc := range []struct {
		name  string
		env   []string
		allow bool
	}{
		{"root in the release, none given", []string{"VALUES=" + had}, false},
		{"root given again", []string{"VALUES=" + had, "TLS_CA_FILE=/x/ca.crt"}, true},
		{"drop confirmed", []string{"VALUES=" + had, "TLS_CA_DROP=1"}, true},
		{"reset", []string{"VALUES=" + had, "RESET=1"}, true},
		{"no root in the release", []string{`VALUES={"controlplane":{}}`}, true},
		{"no release yet", []string{"VALUES=null"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := runSourced(t, "", snippet, tc.env...)
			if got := strings.Contains(r.out, "allowed"); got != tc.allow {
				t.Errorf("allowed = %v, want %v\n%s", got, tc.allow, r.out)
			}
			if !tc.allow && !strings.Contains(r.out, "give TLS_CA_FILE again") {
				t.Errorf("refusal does not say what to do\n%s", r.out)
			}
		})
	}
	script, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy/single-node/install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), "install_helm\ncheck_extra_roots\n") {
		t.Error("check_extra_roots does not run right after install_helm, before anything changes in the cluster")
	}
}
