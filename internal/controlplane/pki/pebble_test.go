package pki

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// pebbleVersion pins the Pebble test ACME server (MPL-2.0). It runs as a
// separate process built at test time; nothing of it is linked into
// ZeroRay binaries.
const pebbleVersion = "v2.10.3"

var (
	pebbleOnce sync.Once
	pebbleDir  string
	pebbleErr  error
)

// pebbleBinaries returns a directory with the pebble and
// pebble-challtestsrv binaries. ZERORAY_PEBBLE_DIR points at prebuilt
// ones; otherwise they are built once into the user cache with go install.
// Without them the test is skipped locally and fails in CI.
func pebbleBinaries(t *testing.T) string {
	t.Helper()
	pebbleOnce.Do(func() {
		if d := os.Getenv("ZERORAY_PEBBLE_DIR"); d != "" {
			pebbleDir = d
			return
		}
		cache, err := os.UserCacheDir()
		if err != nil {
			cache = os.TempDir()
		}
		dir := filepath.Join(cache, "zeroray-pebble-"+pebbleVersion)
		if _, err := os.Stat(filepath.Join(dir, "pebble-challtestsrv")); err == nil {
			pebbleDir = dir
			return
		}
		cmd := exec.Command("go", "install",
			"github.com/letsencrypt/pebble/v2/cmd/pebble@"+pebbleVersion,
			"github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@"+pebbleVersion)
		cmd.Env = append(os.Environ(), "GOBIN="+dir, "GOFLAGS=", "GOWORK=off")
		cmd.Dir = os.TempDir()
		if out, err := cmd.CombinedOutput(); err != nil {
			pebbleErr = fmt.Errorf("build pebble: %w: %s", err, out)
			return
		}
		pebbleDir = dir
	})
	if pebbleErr != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(pebbleErr)
		}
		t.Skip(pebbleErr)
	}
	return pebbleDir
}

// pebble is a running Pebble ACME server with pebble-challtestsrv as its
// DNS server. HTTP-01 and TLS-ALPN-01 validations connect to 127.0.0.1 on
// httpPort and tlsPort, where the test's challenge publisher listens.
type pebble struct {
	directory string
	client    *http.Client
	mgmt      string // challtestsrv management URL
	pebbleAPI string // pebble management URL
	httpPort  int
	tlsPort   int
}

// freePorts returns n distinct local ports that are free for TCP and UDP
// (Pebble's DNS server listens on both). The listeners stay open until all
// n ports are chosen, so no two of them are the same: closing each one at
// once let a later pick return an earlier port (#204).
func freePorts(t *testing.T, n int) []int {
	t.Helper()
	var closers []func() error
	defer func() {
		for _, c := range closers {
			_ = c()
		}
	}()
	ports := make([]int, 0, n)
	for len(ports) < n {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closers = append(closers, l.Close)
		port := l.Addr().(*net.TCPAddr).Port
		u, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			continue // taken for UDP: keep the TCP listener open and pick again
		}
		closers = append(closers, u.Close)
		ports = append(ports, port)
	}
	return ports
}

func startPebble(t *testing.T) *pebble {
	t.Helper()
	bin := pebbleBinaries(t)
	dir := t.TempDir()

	// The TLS certificate of Pebble's own API.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pebble"}, DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600)
	leaf, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	ports := freePorts(t, 6)
	p := &pebble{httpPort: ports[0], tlsPort: ports[1]}
	dnsPort, mgmtPort, wfePort, apiPort := ports[2], ports[3], ports[4], ports[5]
	cfg := map[string]any{"pebble": map[string]any{
		"listenAddress":                  fmt.Sprintf("127.0.0.1:%d", wfePort),
		"managementListenAddress":        fmt.Sprintf("127.0.0.1:%d", apiPort),
		"certificate":                    certFile,
		"privateKey":                     keyFile,
		"httpPort":                       p.httpPort,
		"tlsPort":                        p.tlsPort,
		"ocspResponderURL":               "",
		"externalAccountBindingRequired": false,
		"retryAfter":                     map[string]any{"authz": 1, "order": 1},
		"keyAlgorithm":                   "ecdsa",
		"profiles":                       map[string]any{"default": map[string]any{"description": "test", "validityPeriod": 7776000}},
	}}
	b, _ := json.Marshal(cfg)
	cfgFile := filepath.Join(dir, "pebble.json")
	if err := os.WriteFile(cfgFile, b, 0o600); err != nil {
		t.Fatal(err)
	}

	start := func(name string, env []string, args ...string) {
		cmd := exec.Command(filepath.Join(bin, name), args...)
		cmd.Env = append(os.Environ(), env...)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			if t.Failed() {
				t.Logf("%s output:\n%s", name, out.String())
			}
		})
	}
	start("pebble-challtestsrv", nil,
		"-defaultIPv4", "127.0.0.1", "-defaultIPv6", "",
		"-dnsserver", fmt.Sprintf("127.0.0.1:%d", dnsPort), "-management", fmt.Sprintf("127.0.0.1:%d", mgmtPort),
		"-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "")
	start("pebble", []string{"PEBBLE_VA_NOSLEEP=1", "PEBBLE_AUTHZREUSE=0", "PEBBLE_WFE_NONCEREJECT=0"},
		"-config", cfgFile, "-dnsserver", fmt.Sprintf("127.0.0.1:%d", dnsPort))

	p.client = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
	p.directory = fmt.Sprintf("https://127.0.0.1:%d/dir", wfePort)
	p.mgmt = fmt.Sprintf("http://127.0.0.1:%d", mgmtPort)
	p.pebbleAPI = fmt.Sprintf("https://127.0.0.1:%d", apiPort)
	deadline := time.Now().Add(20 * time.Second)
	for {
		r1, err1 := p.client.Get(p.directory)
		r2, err2 := http.Post(p.mgmt+"/clear-txt", "application/json", strings.NewReader(`{"host":"ready.test."}`))
		if err1 == nil && err2 == nil && r1.StatusCode == 200 && r2.StatusCode == 200 {
			_ = r1.Body.Close()
			_ = r2.Body.Close()
			break
		}
		for _, r := range []*http.Response{r1, r2} {
			if r != nil {
				_ = r.Body.Close()
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("pebble did not start: %v %v", err1, err2)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return p
}

// root returns Pebble's current issuing root, to verify issued chains.
func (p *pebble) root(t *testing.T) *x509.CertPool {
	t.Helper()
	resp, err := p.client.Get(p.pebbleAPI + "/roots/0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		t.Fatalf("pebble root: %s", b)
	}
	return pool
}

// mockDNS is the mock DNS-01 provider of the WS11 acceptance criteria: it
// writes TXT records into pebble-challtestsrv, which Pebble uses as its DNS
// server.
type mockDNS struct {
	mgmt string
	mu   sync.Mutex
	log  []string
}

func (m *mockDNS) post(ctx context.Context, path string, body map[string]string) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.mgmt+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("challtestsrv %s: %s", path, resp.Status)
	}
	return nil
}

func (m *mockDNS) Present(ctx context.Context, fqdn, value string) error {
	m.mu.Lock()
	m.log = append(m.log, "present "+fqdn)
	m.mu.Unlock()
	return m.post(ctx, "/set-txt", map[string]string{"host": fqdn, "value": value})
}

func (m *mockDNS) CleanUp(ctx context.Context, fqdn, _ string) error {
	m.mu.Lock()
	m.log = append(m.log, "cleanup "+fqdn)
	m.mu.Unlock()
	return m.post(ctx, "/clear-txt", map[string]string{"host": fqdn})
}

// testPublisher stands in for the data planes: it serves HTTP-01 responses
// on the HTTP port and TLS-ALPN-01 certificates on the TLS port that Pebble
// validates against.
type testPublisher struct {
	mu      sync.Mutex
	http01  map[string]string           // token -> key authorization
	alpn    map[string]*tls.Certificate // host -> certificate
	present []string
	cleaned []string
}

func newTestPublisher(t *testing.T, p *pebble) *testPublisher {
	t.Helper()
	tp := &testPublisher{http01: map[string]string{}, alpn: map[string]*tls.Certificate{}}
	hl, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p.httpPort))
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.URL.Path, "/.well-known/acme-challenge/")
		tp.mu.Lock()
		ka, found := tp.http01[tok]
		tp.mu.Unlock()
		if !ok || !found {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, ka)
	})}
	go func() { _ = hs.Serve(hl) }()
	tl, err := tls.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p.tlsPort), &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"acme-tls/1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			tp.mu.Lock()
			defer tp.mu.Unlock()
			if c, ok := tp.alpn[hello.ServerName]; ok && len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == "acme-tls/1" {
				return c, nil
			}
			return nil, fmt.Errorf("no challenge for %q", hello.ServerName)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}()
		}
	}()
	t.Cleanup(func() { _ = hs.Close(); _ = tl.Close() })
	return tp
}

func (tp *testPublisher) Present(_ context.Context, ch Challenge) error {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	switch ch.Type {
	case ChallengeHTTP01:
		tp.http01[ch.Token] = ch.KeyAuthorization
	case ChallengeTLSALPN01:
		// Like a data plane replica: the validation certificate comes from
		// host and key authorization alone (ADR-0053 decision 3), so Pebble
		// accepting it proves that the key authorization is right.
		if !ch.ExpiresAt.After(time.Now()) {
			return fmt.Errorf("challenge for %s expires at %s", ch.Host, ch.ExpiresAt)
		}
		c, err := tlsALPN01Certificate(ch.Host, ch.KeyAuthorization)
		if err != nil {
			return err
		}
		tp.alpn[ch.Host] = c
	default:
		return fmt.Errorf("unexpected challenge %s", ch.Type)
	}
	tp.present = append(tp.present, ch.Type+" "+ch.Host)
	return nil
}

// presented reports whether a challenge "<type> <host>" was presented.
func (tp *testPublisher) presented(entry string) bool {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	return slices.Contains(tp.present, entry)
}

// sameMultiset reports whether a and b hold the same entries, each the same
// number of times.
func sameMultiset(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	n := map[string]int{}
	for _, s := range a {
		n[s]++
	}
	for _, s := range b {
		n[s]--
		if n[s] < 0 {
			return false
		}
	}
	return true
}

func (tp *testPublisher) CleanUp(_ context.Context, ch Challenge) error {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	delete(tp.http01, ch.Token)
	delete(tp.alpn, ch.Host)
	tp.cleaned = append(tp.cleaned, ch.Type+" "+ch.Host)
	return nil
}

// tlsALPN01Certificate builds an RFC 8737 validation certificate for host
// from the key authorization: one dNSName and the critical
// id-pe-acmeIdentifier extension holding the DER OCTET STRING of the
// SHA-256 digest.
func tlsALPN01Certificate(host, keyAuthorization string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(keyAuthorization))
	value, err := asn1.Marshal(sum[:])
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}, Critical: true, Value: value}}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
