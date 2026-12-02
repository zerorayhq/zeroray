package pki

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

type fakeSecrets struct {
	mu      sync.Mutex
	secrets map[string][2][]byte
}

func (f *fakeSecrets) ReadTLSSecret(_ context.Context, ns, name string) ([]byte, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.secrets[ns+"/"+name]
	if !ok {
		return nil, nil, errors.New("not found")
	}
	return s[0], s[1], nil
}

func (f *fakeSecrets) set(ref string, crt, key []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.secrets == nil {
		f.secrets = map[string][2][]byte{}
	}
	f.secrets[ref] = [2][]byte{crt, key}
}

func testServerCert(t testing.TB, host string, notAfter time.Time) (crtPEM, keyPEM []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := randomSerial()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: notAfter.Add(-90 * 24 * time.Hour), NotAfter: notAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

// tlsPairFromSnapshot checks that a ServerCertificate from the snapshot is
// a usable TLS key pair, as the data plane loads it.
func tlsPairFromSnapshot(t *testing.T, chain [][]byte, key []byte) *x509.Certificate {
	t.Helper()
	var crt []byte
	for _, d := range chain {
		crt = append(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	pair, err := tls.X509KeyPair(crt, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	if err != nil {
		t.Fatalf("snapshot certificate is not a valid key pair: %v", err)
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	return leaf
}

// TestSelfSignedCertificate covers FR-CRT-01 (self-signed source) and
// NFR-SEC-04: the key is stored sealed, the snapshot source returns a valid
// key pair, and changes publish a configuration revision.
func TestSelfSignedCertificate(t *testing.T) {
	e := newEnv(t)
	h := e.s.AdminHandlers()
	before := e.notify.count()
	resp, err := h.CreateCertificate(e.ctx, adminapi.CreateCertificateRequestObject{Body: &adminapi.CertificateCreate{
		Name: "dev", Source: SourceSelfSigned, Hostnames: []string{"portal.access.example.com", "*.access.example.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	created := resp.(adminapi.CreateCertificate201JSONResponse).Body
	if *created.Status != "valid" || created.NotAfter == nil || created.CertificatePem == nil {
		t.Fatalf("created %+v", created)
	}
	if e.notify.count() == before {
		t.Fatal("creation did not publish a revision")
	}
	snap, err := e.s.ServerCertificates(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap) != 1 || snap[0].GetCertificateId() != created.Id.String() {
		t.Fatalf("snapshot %v", snap)
	}
	leaf := tlsPairFromSnapshot(t, snap[0].GetCertificateChain(), snap[0].GetPrivateKey())
	if err := leaf.VerifyHostname("crm.access.example.com"); err != nil {
		t.Fatal(err)
	}
	var sealed []byte
	if err := e.db.QueryRow(e.ctx, `SELECT private_key_sealed FROM certificates`).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, snap[0].GetPrivateKey()) {
		t.Fatal("private key stored in plain text")
	}

	// Renewal through the Admin API replaces the key.
	etag := *created.Etag
	rr, err := h.RenewCertificate(e.ctx, adminapi.RenewCertificateRequestObject{Id: *created.Id, Params: adminapi.RenewCertificateParams{IfMatch: &etag}})
	if err != nil {
		t.Fatal(err)
	}
	renewed := rr.(adminapi.RenewCertificate202JSONResponse).Body
	if *renewed.CertificatePem == *created.CertificatePem || *renewed.Etag == etag {
		t.Fatal("renewal did not replace the certificate")
	}
	if _, err := h.RenewCertificate(e.ctx, adminapi.RenewCertificateRequestObject{Id: *created.Id, Params: adminapi.RenewCertificateParams{IfMatch: &etag}}); err == nil {
		t.Fatal("stale If-Match accepted")
	}

	// Two thirds into its life the renewal job replaces it.
	e.clock.Add(61 * 24 * time.Hour)
	if err := e.s.RenewDueCertificates(e.ctx); err != nil {
		t.Fatal(err)
	}
	got, _ := e.s.GetCertificate(e.ctx, created.Id.String())
	if *got.CertificatePem == *renewed.CertificatePem {
		t.Fatal("renewal job did not renew a due certificate")
	}

	// kubernetes_secret is never created here.
	for _, src := range []adminapi.CertificateCreateSource{SourceKubernetesSecret} {
		r, err := h.CreateCertificate(e.ctx, adminapi.CreateCertificateRequestObject{Body: &adminapi.CertificateCreate{Name: "x", Source: src, Hostnames: []string{"a.example.com"}}})
		if _, ok := r.(adminapi.CreateCertificate422ApplicationProblemPlusJSONResponse); err != nil || !ok {
			t.Fatalf("source %s: %v %T, want 422", src, err, r)
		}
	}
	if _, err := h.CreateCertificate(e.ctx, adminapi.CreateCertificateRequestObject{Body: &adminapi.CertificateCreate{Name: "x", Source: SourceSelfSigned, Hostnames: []string{"Bad_Host"}}}); err == nil {
		t.Fatal("invalid host name accepted")
	}
}

// TestKubernetesSecretCertificate covers FR-CRT-01 (Kubernetes secret
// source), the rejection of a key that does not match its certificate, and
// the 14-day expiry warning of the WS11 acceptance criteria.
func TestKubernetesSecretCertificate(t *testing.T) {
	secrets := &fakeSecrets{}
	e := newEnv(t, func(_ *Config, d *Deps) { d.Secrets = secrets })
	crt, key := testServerCert(t, "portal.access.example.com", e.clock.Now().Add(60*24*time.Hour))
	secrets.set("zeroray/portal-tls", crt, key)
	if err := e.s.SyncKubernetesSecrets(e.ctx, []string{"zeroray/portal-tls"}); err != nil {
		t.Fatal(err)
	}
	page, err := e.s.ListCertificates(e.ctx, contractsListAll)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || *page.Items[0].SecretRef != "zeroray/portal-tls" || *page.Items[0].Status != "valid" {
		t.Fatalf("certificates %+v", page.Items)
	}
	snap, _ := e.s.ServerCertificates(e.ctx)
	if len(snap) != 1 {
		t.Fatalf("snapshot has %d certificates", len(snap))
	}
	tlsPairFromSnapshot(t, snap[0].GetCertificateChain(), snap[0].GetPrivateKey())

	// The secret is rotated with a mismatched key: rejected, the last good
	// certificate stays in the snapshot, the row shows the failure.
	crt2, _ := testServerCert(t, "portal.access.example.com", e.clock.Now().Add(80*24*time.Hour))
	_, otherKey := testServerCert(t, "other.example.com", e.clock.Now().Add(80*24*time.Hour))
	secrets.set("zeroray/portal-tls", crt2, otherKey)
	if err := e.s.SyncKubernetesSecrets(e.ctx, []string{"zeroray/portal-tls"}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched key: %v", err)
	}
	got, _ := e.s.GetCertificate(e.ctx, page.Items[0].Id.String())
	if *got.Status != "failed" || got.LastError == nil {
		t.Fatalf("status %s", *got.Status)
	}
	if snap2, _ := e.s.ServerCertificates(e.ctx); len(snap2) != 1 || !bytes.Equal(snap2[0].GetPrivateKey(), snap[0].GetPrivateKey()) {
		t.Fatal("last good certificate not kept")
	}

	// Under 14 days before expiry the certificate is expiring.
	secrets.set("zeroray/portal-tls", crt, key)
	if err := e.s.SyncKubernetesSecrets(e.ctx, []string{"zeroray/portal-tls"}); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(47 * 24 * time.Hour)
	exp, err := e.s.ExpiringCertificates(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(exp) != 1 || *exp[0].Status != "expiring" {
		t.Fatalf("expiring %+v", exp)
	}

	// Helm-managed entries cannot be deleted through the Admin API, and a
	// secret removed from the configuration disappears.
	h := e.s.AdminHandlers()
	if _, err := h.DeleteCertificate(e.ctx, adminapi.DeleteCertificateRequestObject{Id: *exp[0].Id, Params: adminapi.DeleteCertificateParams{IfMatch: *exp[0].Etag}}); err == nil {
		t.Fatal("kubernetes_secret certificate deleted through the Admin API")
	}
	if err := e.s.SyncKubernetesSecrets(e.ctx, nil); err != nil {
		t.Fatal(err)
	}
	if page, _ := e.s.ListCertificates(e.ctx, contractsListAll); len(page.Items) != 0 {
		t.Fatal("removed secret still listed")
	}
}

// TestParseChainAndKey covers the acceptance criterion "an uploaded chain
// with a mismatched key is rejected" for the shared parser.
func TestParseChainAndKey(t *testing.T) {
	crt, key := testServerCert(t, "a.example.com", time.Now().Add(time.Hour))
	if _, _, err := parseChainAndKey(crt, key); err != nil {
		t.Fatal(err)
	}
	_, other := testServerCert(t, "b.example.com", time.Now().Add(time.Hour))
	if _, _, err := parseChainAndKey(crt, other); err == nil {
		t.Fatal("mismatched key accepted")
	}
	if _, _, err := parseChainAndKey([]byte("junk"), key); err == nil {
		t.Fatal("junk chain accepted")
	}
}

// TestNoPrivateKeyInDatabase covers FR-CRT-04 and NFR-SEC-04 (WS11
// acceptance criterion "no CA, signer or master private key is stored
// outside the PKCS#11 token"): after enrollment, join, signing, rotation and
// server certificates, the database holds none of the key material, and
// server certificate keys only sealed.
func TestNoPrivateKeyInDatabase(t *testing.T) {
	secrets := &fakeSecrets{}
	e := newEnv(t, func(_ *Config, d *Deps) { d.Secrets = secrets })
	enrollRay(t, e)
	_, tok := mustToken(t, e, TokenKindDataPlane, nil, time.Hour)
	if _, err := e.s.Join(e.ctx, joinRequest(tok, "dataplane-0", newRayKeys(t)), "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Sign(e.ctx, "x.Y", []byte("p")); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(25 * time.Hour)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	crt, key := testServerCert(t, "portal.access.example.com", e.clock.Now().Add(60*24*time.Hour))
	secrets.set("ns/tls", crt, key)
	if err := e.s.SyncKubernetesSecrets(e.ctx, []string{"ns/tls"}); err != nil {
		t.Fatal(err)
	}
	keyDER, _ := pem.Decode(key)

	mem := e.keys.(*MemoryKeyStore)
	needles := map[string][]byte{"server certificate key": keyDER.Bytes}
	for _, l := range mem.Labels() {
		needles[l] = mem.PrivateKeyBytes(l)
	}
	if len(needles) < 4 {
		t.Fatalf("expected CA and two signer keys, have %d labels", len(needles)-1)
	}
	dump := dumpDatabase(t, e)
	for name, n := range needles {
		if len(n) < 16 {
			t.Fatalf("%s: no key bytes", name)
		}
		if strings.Contains(dump, hex.EncodeToString(n)) || strings.Contains(dump, string(n)) {
			t.Fatalf("private key material of %s found in the database", name)
		}
	}
}

// dumpDatabase renders every row of every table in the public schema as
// text (bytea as hex).
func dumpDatabase(t *testing.T, e *env) string {
	t.Helper()
	rows, err := e.db.Query(e.ctx, `SELECT tablename FROM pg_tables WHERE schemaname = 'public'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		tables = append(tables, n)
	}
	rows.Close()
	var b strings.Builder
	for _, tbl := range tables {
		r, err := e.db.Query(e.ctx, `SELECT t::text FROM `+tbl+` t`)
		if err != nil {
			t.Fatal(err)
		}
		for r.Next() {
			var s string
			_ = r.Scan(&s)
			b.WriteString(strings.ReplaceAll(s, `\x`, ""))
			b.WriteByte('\n')
		}
		r.Close()
	}
	return strings.ToLower(b.String())
}
