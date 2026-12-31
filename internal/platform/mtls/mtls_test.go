package mtls_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

var (
	cpID   = mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}
	dpID   = mtls.ID{Role: mtls.RoleDataPlane, Name: "dp-1"}
	connID = mtls.ID{Role: mtls.RoleRay, Name: "4f1c2a9e-0b7d-4f43-9d55-3f0d2c1e8a77"}
)

func static(c tls.Certificate) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &c, nil }
}

func staticClient(c *tls.Certificate) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if c == nil {
			return &tls.Certificate{}, nil
		}
		return c, nil
	}
}

// handshake runs one TLS handshake over TCP and returns the client and server
// errors and the negotiated version.
func handshake(t *testing.T, server, client *tls.Config) (version uint16, clientErr, serverErr error) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", server)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		done <- c.(*tls.Conn).Handshake()
	}()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), client)
	if err == nil {
		version = c.ConnectionState().Version
		// TLS 1.3 client certificate failures surface on the first read.
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, rerr := c.Read(make([]byte, 1))
		if rerr != nil && !errors.Is(rerr, os.ErrDeadlineExceeded) && !strings.Contains(rerr.Error(), "EOF") {
			err = rerr
		}
		_ = c.Close()
	}
	return version, err, <-done
}

type fixture struct {
	ca, otherCA      *mtlstest.CA
	cpServer, dpCert tls.Certificate
}

func newFixture(t *testing.T) fixture {
	ca := mtlstest.NewCA(t, "zeroray-test-ca")
	return fixture{
		ca:       ca,
		otherCA:  mtlstest.NewCA(t, "rogue-ca"),
		cpServer: ca.Issue(t, mtlstest.Options{URIs: []*url.URL{cpID.URL()}, Server: true}),
		dpCert:   ca.Issue(t, mtlstest.Options{URIs: []*url.URL{dpID.URL()}, Client: true}),
	}
}

// TestMutualTLS13 covers NFR-SEC-01: component links negotiate TLS 1.3 with
// mutual authentication and identity checks.
func TestMutualTLS13(t *testing.T) {
	f := newFixture(t)
	srv, err := mtls.MutualServerConfig(static(f.cpServer), f.ca.Pool, mtls.AllowRoles(mtls.RoleDataPlane))
	if err != nil {
		t.Fatal(err)
	}
	cli, err := mtls.MutualClientConfig(staticClient(&f.dpCert), f.ca.Pool, mtls.AllowID(cpID))
	if err != nil {
		t.Fatal(err)
	}
	v, cerr, serr := handshake(t, srv, cli)
	if cerr != nil || serr != nil {
		t.Fatalf("handshake failed: client %v, server %v", cerr, serr)
	}
	if v != tls.VersionTLS13 {
		t.Fatalf("negotiated %x, want TLS 1.3", v)
	}
}

// TestRejections covers NFR-SEC-01 and the identity rules of section 8.2.
func TestRejections(t *testing.T) {
	f := newFixture(t)
	connCert := f.ca.Issue(t, mtlstest.Options{URIs: []*url.URL{connID.URL()}, Client: true})
	rogueDP := f.otherCA.Issue(t, mtlstest.Options{URIs: []*url.URL{dpID.URL()}, Client: true})
	noURI := f.ca.Issue(t, mtlstest.Options{DNSNames: []string{"dp-1"}, Client: true})
	foreignTD := f.ca.Issue(t, mtlstest.Options{URIs: []*url.URL{{Scheme: "spiffe", Host: "example.org", Path: "/dataplane/dp-1"}}, Client: true})
	rogueServer := f.otherCA.Issue(t, mtlstest.Options{URIs: []*url.URL{cpID.URL()}, Server: true})
	dpServer := f.ca.Issue(t, mtlstest.Options{URIs: []*url.URL{dpID.URL()}, Server: true})

	srvAllowDP, _ := mtls.MutualServerConfig(static(f.cpServer), f.ca.Pool, mtls.AllowRoles(mtls.RoleDataPlane))
	cases := map[string]struct {
		server     *tls.Config
		clientCert *tls.Certificate
		expect     mtls.Authorizer
		maxVersion uint16
	}{
		"wrong role":           {srvAllowDP, &connCert, mtls.AllowID(cpID), 0},
		"untrusted client CA":  {srvAllowDP, &rogueDP, mtls.AllowID(cpID), 0},
		"no client cert":       {srvAllowDP, nil, mtls.AllowID(cpID), 0},
		"no URI SAN":           {srvAllowDP, &noURI, mtls.AllowID(cpID), 0},
		"foreign trust domain": {srvAllowDP, &foreignTD, mtls.AllowID(cpID), 0},
		"untrusted server CA": {func() *tls.Config {
			c, _ := mtls.MutualServerConfig(static(rogueServer), f.ca.Pool, mtls.AllowRoles(mtls.RoleDataPlane))
			return c
		}(), &f.dpCert, mtls.AllowID(cpID), 0},
		"unexpected server identity": {func() *tls.Config {
			c, _ := mtls.MutualServerConfig(static(dpServer), f.ca.Pool, mtls.AllowRoles(mtls.RoleDataPlane))
			return c
		}(), &f.dpCert, mtls.AllowID(cpID), 0},
		"TLS 1.2 client": {srvAllowDP, &f.dpCert, mtls.AllowID(cpID), tls.VersionTLS12},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cli, err := mtls.MutualClientConfig(staticClient(tc.clientCert), f.ca.Pool, tc.expect)
			if err != nil {
				t.Fatal(err)
			}
			if tc.maxVersion != 0 {
				cli.MinVersion, cli.MaxVersion = tc.maxVersion, tc.maxVersion
			}
			_, cerr, serr := handshake(t, tc.server, cli)
			if cerr == nil && serr == nil {
				t.Fatal("handshake succeeded, want rejection")
			}
		})
	}
}

// TestServerConfigTLS13Only covers NFR-SEC-01 for user-facing listeners.
func TestServerConfigTLS13Only(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	cert := ca.Issue(t, mtlstest.Options{DNSNames: []string{"portal.example.test"}, Server: true})
	srv := mtls.ServerConfig(static(cert))
	ok := &tls.Config{RootCAs: ca.Pool, ServerName: "portal.example.test", MinVersion: tls.VersionTLS12}
	if v, cerr, _ := handshake(t, srv, ok); cerr != nil || v != tls.VersionTLS13 {
		t.Fatalf("got %v %x", cerr, v)
	}
	old := &tls.Config{RootCAs: ca.Pool, ServerName: "portal.example.test", MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	if _, cerr, _ := handshake(t, srv, old); cerr == nil {
		t.Fatal("TLS 1.2 accepted by user-facing server")
	}
}

// TestLegacyTargetClientConfig covers the TLS 1.2 exception of NFR-SEC-01.
func TestLegacyTargetClientConfig(t *testing.T) {
	ca := mtlstest.NewCA(t, "private-acme-root")
	cert := ca.Issue(t, mtlstest.Options{DNSNames: []string{"legacy.internal.test"}, Server: true})
	legacy := &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12}
	cli := mtls.LegacyTargetClientConfig("legacy.internal.test", ca.Pool)
	if v, cerr, _ := handshake(t, legacy, cli); cerr != nil || v != tls.VersionTLS12 {
		t.Fatalf("got %v %x", cerr, v)
	}
	cbc := &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}}
	if _, cerr, _ := handshake(t, cbc, cli); cerr == nil {
		t.Fatal("non-AEAD suite accepted toward legacy target")
	}
}

func TestParseID(t *testing.T) {
	id, err := mtls.ParseID("spiffe://zeroray/ray/" + connID.Name)
	if err != nil || id != connID || id.String() != "spiffe://zeroray/ray/"+connID.Name {
		t.Fatalf("got %v %v", id, err)
	}
	for _, bad := range []string{
		"https://zeroray/ray/a",
		"spiffe://other/ray/a",
		"spiffe://zeroray/admin/a",
		"spiffe://zeroray/ray",
		"spiffe://zeroray/ray/a/b",
		"spiffe://zeroray/ray/a?x=1",
		"spiffe://zeroray:443/ray/a",
		"spiffe://zeroray/ray/.hidden",
		"spiffe://zeroray/ray/a%20b",
	} {
		if _, err := mtls.ParseID(bad); err == nil {
			t.Errorf("ParseID(%q) succeeded", bad)
		}
	}
}

func TestFileKeyPairReload(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	dir := t.TempDir()
	first := ca.Issue(t, mtlstest.Options{URIs: []*url.URL{dpID.URL()}, Server: true})
	certFile, keyFile := mtlstest.WriteFiles(t, dir, first)
	kp, err := mtls.NewFileKeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	kp.CheckInterval = 0
	if c, _ := kp.GetCertificate(nil); c.Leaf.SerialNumber.Cmp(first.Leaf.SerialNumber) != 0 {
		t.Fatal("first certificate not served")
	}
	second := ca.Issue(t, mtlstest.Options{URIs: []*url.URL{dpID.URL()}, Server: true})
	mtlstest.WriteFiles(t, dir, second)
	future := time.Now().Add(time.Minute)
	_ = os.Chtimes(certFile, future, future)
	if c, _ := kp.GetClientCertificate(nil); c.Leaf.SerialNumber.Cmp(second.Leaf.SerialNumber) != 0 {
		t.Fatal("rotated certificate not picked up")
	}
	pool, err := mtls.LoadCertPool(ca.WriteCA(t, dir))
	if err != nil || pool == nil {
		t.Fatal(err)
	}
	if _, err := mtls.LoadCertPool(certFile + ".missing"); err == nil {
		t.Fatal("missing CA file accepted")
	}
}

// TestSignerIsNotATLSPeer covers NFR-SEC-03 and ADR-0003 decision 5: the grant
// signer certificate (spiffe://zeroray/signer/grant, document signing EKU
// only) verifies as signer but is refused as TLS client and server, even when
// the authorizer would accept its role.
func TestSignerIsNotATLSPeer(t *testing.T) {
	f := newFixture(t)
	signer := f.ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.SignerID.URL()}, ExtraEKUs: []asn1.ObjectIdentifier{mtls.OIDExtKeyUsageSigning}, Ed25519: true})
	if pub, err := mtls.VerifySigner([]*x509.Certificate{signer.Leaf}, f.ca.Pool); err != nil || len(pub) != 32 {
		t.Fatalf("VerifySigner: %v", err)
	}
	// A signer identity that also carries TLS usages would pass chain
	// verification; the role check still refuses it.
	signerWithTLS := f.ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.SignerID.URL()}, Client: true, Server: true})

	allowAll := mtls.AllowRoles(mtls.RoleControlPlane, mtls.RoleDataPlane, mtls.RoleRay, mtls.RoleSigner)
	for name, cert := range map[string]tls.Certificate{"signing EKU only": signer, "signer role with TLS EKUs": signerWithTLS} {
		t.Run("client "+name, func(t *testing.T) {
			srv, _ := mtls.MutualServerConfig(static(f.cpServer), f.ca.Pool, allowAll)
			cli, _ := mtls.MutualClientConfig(staticClient(&cert), f.ca.Pool, mtls.AllowID(cpID))
			if _, cerr, serr := handshake(t, srv, cli); cerr == nil && serr == nil {
				t.Fatal("signer accepted as TLS client")
			}
		})
		t.Run("server "+name, func(t *testing.T) {
			srv, _ := mtls.MutualServerConfig(static(cert), f.ca.Pool, mtls.AllowRoles(mtls.RoleDataPlane))
			cli, _ := mtls.MutualClientConfig(staticClient(&f.dpCert), f.ca.Pool, allowAll)
			if _, cerr, serr := handshake(t, srv, cli); cerr == nil && serr == nil {
				t.Fatal("signer accepted as TLS server")
			}
		})
	}

	// VerifySigner refuses certificates that are not the signer.
	for name, c := range map[string]tls.Certificate{
		"TLS usages":         signerWithTLS,
		"control plane":      f.ca.Issue(t, mtlstest.Options{URIs: []*url.URL{cpID.URL()}, ExtraEKUs: []asn1.ObjectIdentifier{mtls.OIDExtKeyUsageSigning}, Ed25519: true}),
		"ECDSA key":          f.ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.SignerID.URL()}, ExtraEKUs: []asn1.ObjectIdentifier{mtls.OIDExtKeyUsageSigning}}),
		"untrusted CA":       f.otherCA.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.SignerID.URL()}, ExtraEKUs: []asn1.ObjectIdentifier{mtls.OIDExtKeyUsageSigning}, Ed25519: true}),
		"no extended usages": f.ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.SignerID.URL()}, Ed25519: true}),
	} {
		if _, err := mtls.VerifySigner([]*x509.Certificate{c.Leaf}, f.ca.Pool); err == nil {
			t.Errorf("VerifySigner accepted %s", name)
		}
	}
}

// TestControlPlaneReplicaIdentity covers section 5.4 and IF-4: data planes pin
// the control plane by role, so every replica
// spiffe://zeroray/controlplane/<replica> is accepted.
func TestControlPlaneReplicaIdentity(t *testing.T) {
	id, err := mtls.ParseID("spiffe://zeroray/controlplane/controlplane-1")
	if err != nil || id.Role != mtls.RoleControlPlane {
		t.Fatalf("got %v %v", id, err)
	}
	if err := mtls.AllowRoles(mtls.RoleControlPlane)(id); err != nil {
		t.Fatal(err)
	}
	if _, err := mtls.ParseID("spiffe://zeroray/controlplane"); err == nil {
		t.Fatal("identity without replica name accepted")
	}
}

// TestVerifySignerAt checks that the signer chain is validated at the given
// time (ADR-0094: a RayRevocation verifies at its issued_at, NFR-SEC-03).
func TestVerifySignerAt_NFR_SEC_03(t *testing.T) {
	f := newFixture(t)
	signer := f.ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.SignerID.URL()}, ExtraEKUs: []asn1.ObjectIdentifier{mtls.OIDExtKeyUsageSigning}, Ed25519: true})
	chain := []*x509.Certificate{signer.Leaf}
	if _, err := mtls.VerifySignerAt(chain, f.ca.Pool, time.Time{}); err != nil {
		t.Fatalf("zero time (now): %v", err)
	}
	if _, err := mtls.VerifySignerAt(chain, f.ca.Pool, signer.Leaf.NotBefore.Add(time.Second)); err != nil {
		t.Fatalf("inside the validity: %v", err)
	}
	for name, at := range map[string]time.Time{
		"before not_before": signer.Leaf.NotBefore.Add(-time.Second),
		"after not_after":   signer.Leaf.NotAfter.Add(time.Second),
	} {
		if _, err := mtls.VerifySignerAt(chain, f.ca.Pool, at); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestRootEndorsementIdentity checks that an endorsement signer certificate
// verifies only where its identity is asked for (ADR-0094, NFR-SEC-03).
func TestRootEndorsementIdentity_NFR_SEC_03(t *testing.T) {
	f := newFixture(t)
	endorser := f.ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.RootEndorsementID.URL()}, ExtraEKUs: []asn1.ObjectIdentifier{mtls.OIDExtKeyUsageSigning}, Ed25519: true})
	chain := []*x509.Certificate{endorser.Leaf}
	if _, err := mtls.VerifySigner(chain, f.ca.Pool); err == nil {
		t.Fatal("VerifySigner accepted an endorsement certificate")
	}
	if _, err := mtls.VerifySignerIdentity(chain, f.ca.Pool, time.Time{}, mtls.RootEndorsementID); err != nil {
		t.Fatalf("endorsement identity refused: %v", err)
	}
	signer := f.ca.Issue(t, mtlstest.Options{URIs: []*url.URL{mtls.SignerID.URL()}, ExtraEKUs: []asn1.ObjectIdentifier{mtls.OIDExtKeyUsageSigning}, Ed25519: true})
	if _, err := mtls.VerifySignerIdentity([]*x509.Certificate{signer.Leaf}, f.ca.Pool, time.Time{}, mtls.RootEndorsementID); err == nil {
		t.Fatal("grant signer accepted as endorsement")
	}
}
