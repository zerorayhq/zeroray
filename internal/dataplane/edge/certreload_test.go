package edge_test

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// servedSerial returns the serial number of the certificate a new
// connection for host gets.
func (h *harness) servedSerial(host string) string {
	h.t.Helper()
	c, err := tls.Dial("tcp", h.addr, &tls.Config{RootCAs: h.ca.Pool, ServerName: host, MinVersion: tls.VersionTLS13})
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	return c.ConnectionState().PeerCertificates[0].SerialNumber.String()
}

// TestCertificateDeltaServedOnNewConnections covers FR-CRT-01 and the WS4
// criterion "certificate changes are served on new connections within 30
// seconds without restart": a configuration delta that replaces a server
// certificate is used for the next handshake.
func TestCertificateDeltaServedOnNewConnections(t *testing.T) {
	h := newHarness(t)
	before := h.servedSerial(crmHost)
	cert := h.ca.Issue(t, mtlstest.Options{DNSNames: []string{baseDomain, "*." + baseDomain}, Server: true})
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	h.config <- &edgev1.WatchConfigResponse{Revision: 2, Update: &edgev1.WatchConfigResponse_Delta{Delta: &edgev1.ConfigDelta{Changes: []*edgev1.ConfigChange{{
		Change: &edgev1.ConfigChange_UpsertServerCertificate{UpsertServerCertificate: &edgev1.ServerCertificate{
			CertificateId: certID, DnsNames: []string{baseDomain, "*." + baseDomain}, CertificateChain: cert.Certificate,
			PrivateKey: keyDER, NotAfter: timestamppb.New(cert.Leaf.NotAfter),
		}},
	}}}}}
	want := cert.Leaf.SerialNumber.String()
	if want == before {
		t.Fatal("test certificate has the old serial")
	}
	waitFor(t, 30*time.Second, func() bool { return h.servedSerial(crmHost) == want })
}

// TestStaticCertificateFileReload covers FR-CRT-01 (Kubernetes secret
// source): when the mounted certificate files change, new connections get
// the new certificate without a restart.
func TestStaticCertificateFileReload(t *testing.T) {
	dir := t.TempDir()
	var kp *mtls.FileKeyPair
	h := newHarness(t, func(h *harness, o *edge.Options) {
		first := h.ca.Issue(h.t, mtlstest.Options{DNSNames: []string{baseDomain, "*." + baseDomain}, Server: true})
		certFile, keyFile := mtlstest.WriteFiles(h.t, dir, first)
		var err error
		if kp, err = mtls.NewFileKeyPair(certFile, keyFile); err != nil {
			h.t.Fatal(err)
		}
		kp.CheckInterval = 50 * time.Millisecond
		h.staticCert = &first // the snapshot carries no server certificates
		o.StaticCertificate = kp.Current
	})
	before := h.servedSerial(portalHost)
	next := h.ca.Issue(t, mtlstest.Options{DNSNames: []string{baseDomain, "*." + baseDomain}, Server: true})
	mtlstest.WriteFiles(t, dir, next)
	future := time.Now().Add(time.Minute)
	for _, f := range []string{"tls.crt", "tls.key"} {
		if err := os.Chtimes(filepath.Join(dir, f), future, future); err != nil {
			t.Fatal(err)
		}
	}
	want := next.Leaf.SerialNumber.String()
	if want == before {
		t.Fatal("test certificate has the old serial")
	}
	waitFor(t, 30*time.Second, func() bool { return h.servedSerial(portalHost) == want })
}
