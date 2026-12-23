package siem

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// Real syslog receivers of TestRealReceiverTLS_FR_AUD_04, upstream images
// pinned by digest. Their configurations are testdata/receivers/, the
// examples of docs/operations/siem-integration.md.
const (
	syslogNGImage = "docker.io/balabit/syslog-ng:4.10.1@sha256:e33caf68a522bdebf0a822b6446176a0c2555a4d32b1da1e16f996315ba27c8a"
	// rsyslog-collector is the upstream image with the OpenSSL network
	// stream driver (the general-purpose rsyslog/rsyslog image has no TLS).
	rsyslogImage = "docker.io/rsyslog/rsyslog-collector:2026-10@sha256:d94de0a13a02bd243423808bdc85ba256814ee0edaace4b0fb1498ca70966341"

	// receiverLog is where both configurations write one event per line.
	receiverLog = "/var/log/zeroray/siem.log"
	// receiverName is the DNS name in the receiver's certificate.
	receiverName = "siem.test"
)

// realReceiver is a syslog daemon in a container with a TLS listener.
type realReceiver struct {
	c      testcontainers.Container
	host   string
	port   int
	caPEM  string
	logOut func() string
}

// testCA is a throwaway CA for one test run (no key is committed).
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newTestCA(t *testing.T, name string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert: cert, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

// server issues a TLS server certificate for receiverName; it returns the
// certificate and the PKCS #8 key in PEM.
func (ca testCA) server(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: receiverName},
		DNSNames:  []string{receiverName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}))
}

// startRealReceiver runs image with the configuration testdata/receivers/conf
// mounted at confPath and the receiver's TLS files under /etc/zeroray-siem/.
func startRealReceiver(t *testing.T, image, conf, confPath string, cmd []string) *realReceiver {
	t.Helper()
	if !pgtest.DockerAvailable() {
		if os.Getenv("CI") != "" {
			t.Fatal("Docker is required in CI for the syslog receiver test")
		}
		t.Skip("Docker is not available; skipping the syslog receiver test")
	}
	cfg, err := os.ReadFile(filepath.Join("testdata", "receivers", conf))
	if err != nil {
		t.Fatal(err)
	}
	ca := newTestCA(t, "zeroray-siem-test-ca")
	certPEM, keyPEM := ca.server(t)
	file := func(content, path string, mode int64) testcontainers.ContainerFile {
		return testcontainers.ContainerFile{Reader: strings.NewReader(content), ContainerFilePath: path, FileMode: mode}
	}
	ctx := context.Background()
	c, err := testcontainers.Run(ctx, image,
		testcontainers.WithEntrypoint(cmd[0]),
		testcontainers.WithCmd(cmd[1:]...),
		testcontainers.WithExposedPorts("6514/tcp"),
		testcontainers.WithFiles(
			file(string(cfg), confPath, 0o644),
			file(ca.pem, "/etc/zeroray-siem/ca.crt", 0o644),
			file(certPEM, "/etc/zeroray-siem/server.crt", 0o644),
			file(keyPEM, "/etc/zeroray-siem/server.key", 0o600),
		),
		testcontainers.WithWaitStrategyAndDeadline(2*time.Minute,
			wait.ForListeningPort("6514/tcp").WithStartupTimeout(2*time.Minute)),
	)
	if err != nil {
		if os.Getenv("CI") == "" && strings.Contains(err.Error(), "Too Many Requests") {
			t.Skipf("receiver image pull is rate limited outside CI: %v", err)
		}
		t.Fatalf("start %s: %v", image, err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(c) })
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	mp, err := c.MappedPort(ctx, "6514/tcp")
	if err != nil {
		t.Fatal(err)
	}
	r := &realReceiver{c: c, host: host, port: int(mp.Num()), caPEM: ca.pem}
	r.logOut = func() string {
		rc, err := c.Logs(ctx)
		if err != nil {
			return err.Error()
		}
		defer func() { _ = rc.Close() }()
		b, _ := io.ReadAll(io.LimitReader(rc, 8<<10))
		return string(b)
	}
	return r
}

// lines returns the receiver's output file, one event per line (nil while
// the file does not exist yet).
func (r *realReceiver) lines(t *testing.T) []string {
	t.Helper()
	rc, err := r.c.CopyFileFromContainer(context.Background(), receiverLog)
	if err != nil {
		return nil
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

// destination is a TLS destination for the receiver; caPEM and serverName
// override the receiver's own.
func (r *realReceiver) destination(name string, format adminapi.SiemDestinationCreateFormat, caPEM, serverName string) adminapi.SiemDestinationCreate {
	port := r.port
	b := adminapi.SiemDestinationCreate{Name: name, Host: r.host, Port: &port, Format: format}
	b.Tls = &struct {
		CaBundlePem *string `json:"ca_bundle_pem,omitempty"`
		ServerName  *string `json:"server_name,omitempty"`
	}{CaBundlePem: &caPEM, ServerName: &serverName}
	return b
}

// TestRealReceiverTLS_FR_AUD_04 delivers the export to real syslog daemons
// over TLS (issue #266), with the receiver configurations that the SIEM
// integration guide shows: CEF and key-value lines arrive complete and in
// chain order and parse, the signed checkpoint arrives, and the receiver's
// file anchors the stored chain with the same comparison as controlplane
// audit verify-anchors (FR-AUD-03, ADR-0081), while a changed copy does
// not. Destinations with a CA that did not issue the receiver's certificate
// or with another server name deliver nothing (NFR-SEC-01).
func TestRealReceiverTLS_FR_AUD_04(t *testing.T) {
	c := startCluster(t)
	receivers := []struct {
		name, image, conf, confPath string
		cmd                         []string
	}{
		{"syslog-ng", syslogNGImage, "syslog-ng.conf", "/etc/zeroray-siem/syslog-ng.conf",
			[]string{"/usr/sbin/syslog-ng", "-F", "-f", "/etc/zeroray-siem/syslog-ng.conf"}},
		{"rsyslog", rsyslogImage, "rsyslog.conf", "/etc/zeroray-siem/rsyslog.conf",
			[]string{"rsyslogd", "-n", "-f", "/etc/zeroray-siem/rsyslog.conf"}},
	}
	for _, rc := range receivers {
		t.Run(rc.name, func(t *testing.T) {
			r := startRealReceiver(t, rc.image, rc.conf, rc.confPath, rc.cmd)
			e := c.newEnv(t, nil)
			signer := newVectorSigner(t)
			signerTime := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
			cpStore, err := audit.New(e.app, audit.Options{
				Signer: signer, Now: func() time.Time { return signerTime },
				TrustAnchors: func(context.Context) (*x509.CertPool, error) { return signer.roots, nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			e.create(t, r.destination("soc-kv", "kv", r.caPEM, receiverName))
			e.create(t, r.destination("soc-cef", "cef", r.caPEM, receiverName))
			other := newTestCA(t, "another-ca")
			wrongCA := e.create(t, r.destination("wrong-ca", "kv", other.pem, receiverName))
			wrongName := e.create(t, r.destination("wrong-name", "kv", r.caPEM, "other.test"))
			e.run(t)

			ids := e.appendAccess(t, 20)
			cpID, written, err := cpStore.WriteCheckpoint(t.Context())
			if err != nil || !written {
				t.Fatalf("checkpoint: %v %v", written, err)
			}
			ids = append(ids, e.appendAccess(t, 5)...)

			var kvIDs, cefIDs []string
			var kvCheckpoint, cefCheckpoint string
			collect := func() bool {
				kvIDs, cefIDs, kvCheckpoint, cefCheckpoint = nil, nil, "", ""
				for _, line := range r.lines(t) {
					if i := strings.Index(line, "CEF:0|"); i >= 0 {
						rec, err := parseCEF(line[i:])
						if err != nil {
							t.Fatalf("CEF line does not parse: %v: %s", err, line)
						}
						if rec.header[4] == "system.checkpoint" {
							cefCheckpoint = line
						} else if rec.ext["cat"] == "access" {
							cefIDs = append(cefIDs, rec.ext["externalId"])
						}
						continue
					}
					i := strings.Index(line, `id="`)
					if i < 0 {
						continue
					}
					kv, err := parseKV(line[i:])
					if err != nil {
						t.Fatalf("key-value line does not parse: %v: %s", err, line)
					}
					if kv["class"] == "system" && kv["action"] == "checkpoint" {
						kvCheckpoint = line
					} else if kv["hash"] == "" || kv["prev_hash"] == "" {
						t.Fatalf("key-value line without the chain hashes: %s", line)
					} else if kv["class"] == "access" {
						kvIDs = append(kvIDs, kv["id"])
					}
				}
				return len(kvIDs) >= len(ids) && len(cefIDs) >= len(ids) && kvCheckpoint != "" && cefCheckpoint != ""
			}
			deadline := time.Now().Add(30 * time.Second)
			for !collect() {
				if time.Now().After(deadline) {
					t.Fatalf("receiver holds %d key-value and %d CEF events of %d, checkpoint kv %t cef %t; receiver log:\n%s",
						len(kvIDs), len(cefIDs), len(ids), kvCheckpoint != "", cefCheckpoint != "", r.logOut())
				}
				time.Sleep(200 * time.Millisecond)
			}
			// The access events in chain order (the receiver also holds the
			// audit events of the destination changes and delivery failures).
			// At least once: a redelivery may repeat events, never skip or
			// reorder them.
			for format, got := range map[string][]string{"kv": kvIDs, "cef": cefIDs} {
				if d := firstOccurrences(got); !slices.Equal(d, ids) {
					t.Errorf("%s events at the receiver, in order:\n%v\nwant\n%v", format, d, ids)
				}
			}
			if !strings.Contains(kvCheckpoint, `id="`+cpID+`"`) || !strings.Contains(cefCheckpoint, "externalId="+cpID) {
				t.Errorf("checkpoint %s missing: kv %q cef %q", cpID, kvCheckpoint, cefCheckpoint)
			}

			// The receiver's whole file as the external copy (ADR-0081): the
			// comparison picks out the checkpoints of both formats.
			copyOf := strings.Join(r.lines(t), "\n")
			rep := verifyAnchors(t, cpStore, copyOf)
			if !rep.Valid || rep.Checked != 1 || rep.Anchored != 1 || rep.NewestAnchoredID != cpID {
				t.Fatalf("anchor report for the receiver's copy: %+v", rep)
			}
			// A copy whose checkpoint hash differs does not anchor the chain.
			hash := hashOf(t, kvCheckpoint)
			bad := verifyAnchors(t, cpStore, strings.ReplaceAll(copyOf, hash, strings.Repeat("0", 64)))
			if bad.Valid || len(bad.Mismatches) == 0 {
				t.Fatalf("anchor report for a changed copy: %+v", bad)
			}

			// NFR-SEC-01: the export verifies the receiver's certificate.
			for _, d := range []adminapi.SiemDestination{wrongCA, wrongName} {
				waitFor(t, 30*time.Second, d.Name+" reports a certificate error", func() bool {
					g, err := e.svc.GetSiemDestination(t.Context(), adminapi.GetSiemDestinationRequestObject{Id: *d.Id})
					if err != nil {
						t.Fatal(err)
					}
					b := g.(adminapi.GetSiemDestination200JSONResponse).Body
					if b.Delivery != nil && b.Delivery.LastEventId != nil {
						t.Fatalf("%s delivered up to %s despite a certificate the export must refuse", d.Name, *b.Delivery.LastEventId)
					}
					return b.Delivery != nil && b.Delivery.LastError != nil && strings.Contains(*b.Delivery.LastError, "certificate")
				})
			}
		})
	}
}

func verifyAnchors(t *testing.T, s *audit.Store, copyOf string) audit.AnchorReport {
	t.Helper()
	ext, dups, err := audit.ParseExternalCheckpoints(strings.NewReader(copyOf))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := s.VerifyAnchors(t.Context(), ext, dups)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// hashOf is the hash member of a key-value line.
func hashOf(t *testing.T, line string) string {
	t.Helper()
	kv, err := parseKV(line[strings.Index(line, `id="`):])
	if err != nil || len(kv["hash"]) != 64 {
		t.Fatal(errors.Join(err, fmt.Errorf("no hash in %s", line)))
	}
	return kv["hash"]
}

// firstOccurrences keeps the first delivery of each event ID: a redelivery
// after a reconnect may repeat a whole batch (1 2 3 1 2 3 4), which at least
// once allows; the first deliveries must still be complete and in order.
func firstOccurrences(got []string) []string {
	seen := make(map[string]bool, len(got))
	out := make([]string, 0, len(got))
	for _, id := range got {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}
