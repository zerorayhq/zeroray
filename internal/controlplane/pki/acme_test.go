package pki

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"golang.org/x/crypto/acme"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// acmeEnv is a PKI service whose ACME client talks to Pebble. Background
// orders are recorded instead of started, so tests run them explicitly.
func acmeEnv(t *testing.T, p *pebble, opts ...func(*Config, *Deps)) (*env, *[]uuid.UUID) {
	t.Helper()
	kicked := &[]uuid.UUID{}
	e := newEnv(t, append([]func(*Config, *Deps){func(c *Config, _ *Deps) {
		if p != nil {
			c.ACMEHTTPClient = p.client
		}
	}}, opts...)...)
	e.s.acmeKick = func(id uuid.UUID) { *kicked = append(*kicked, id) }
	// Pebble issues certificates for the real time.
	e.clock.mu.Lock()
	e.clock.t = time.Now()
	e.clock.mu.Unlock()
	return e, kicked
}

type acmeBody = struct {
	AccountEmail *openapi_types.Email                     `json:"account_email,omitempty"`
	Challenge    *adminapi.CertificateCreateAcmeChallenge `json:"challenge,omitempty"`
	DirectoryUrl string                                   `json:"directory_url"`
	DnsProvider  *string                                  `json:"dns_provider,omitempty"`
}

func createACMECert(t *testing.T, e *env, hosts []string, a *acmeBody) (adminapi.Certificate, error) {
	t.Helper()
	r, err := e.s.AdminHandlers().CreateCertificate(e.ctx, adminapi.CreateCertificateRequestObject{Body: &adminapi.CertificateCreate{
		Name: "acme", Source: SourceACME, Hostnames: hosts, Acme: a}})
	if err != nil {
		return adminapi.Certificate{}, err
	}
	created, ok := r.(adminapi.CreateCertificate201JSONResponse)
	if !ok {
		t.Fatalf("create: %T", r)
	}
	return created.Body, nil
}

func challenge(c string) *adminapi.CertificateCreateAcmeChallenge {
	v := adminapi.CertificateCreateAcmeChallenge(c)
	return &v
}

// verifyServed checks that the snapshot carries the certificate as a valid
// key pair that chains to Pebble's root for host.
func verifyServed(t *testing.T, e *env, p *pebble, id string, host string) *x509.Certificate {
	t.Helper()
	snap, err := e.s.ServerCertificates(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range snap {
		if sc.GetCertificateId() != id {
			continue
		}
		leaf := tlsPairFromSnapshot(t, sc.GetCertificateChain(), sc.GetPrivateKey())
		inter := x509.NewCertPool()
		for _, d := range sc.GetCertificateChain()[1:] {
			c, _ := x509.ParseCertificate(d)
			inter.AddCert(c)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: p.root(t), Intermediates: inter}); err != nil {
			t.Fatalf("issued chain does not verify for %s: %v", host, err)
		}
		return leaf
	}
	t.Fatalf("certificate %s not in the snapshot", id)
	return nil
}

// TestACMEDNS01Wildcard covers FR-CRT-02 and the WS11 acceptance criterion:
// a wildcard certificate for the base domain is obtained and renewed with
// DNS-01 against Pebble with a mock DNS provider. It also covers FR-CRT-01
// (ACME source), renewal at two thirds of the lifetime, a host name change
// that requests a new order, and NFR-SEC-04 for the account key.
func TestACMEDNS01Wildcard(t *testing.T) {
	p := startPebble(t)
	dns := &mockDNS{mgmt: p.mgmt}
	e, kicked := acmeEnv(t, p, func(_ *Config, d *Deps) { d.DNSProviders = map[string]DNSProvider{"mock": dns} })
	h := e.s.AdminHandlers()
	hosts := []string{"access.example.com", "*.access.example.com"}
	created, err := createACMECert(t, e, hosts, &acmeBody{DirectoryUrl: p.directory, Challenge: challenge(ChallengeDNS01),
		DnsProvider: ptr("mock"), AccountEmail: ptr(openapi_types.Email("pki@example.com"))})
	if err != nil {
		t.Fatal(err)
	}
	if *created.Status != "pending" || created.Acme == nil || created.Acme.DirectoryUrl != p.directory || *created.Acme.DnsProvider != "mock" {
		t.Fatalf("created %+v", created)
	}
	if len(*kicked) != 1 || (*kicked)[0] != *created.Id {
		t.Fatalf("creation did not start an order: %v", *kicked)
	}

	before := e.notify.count()
	if err := e.s.RenewDueCertificates(e.ctx); err != nil {
		t.Fatal(err)
	}
	got, _ := e.s.GetCertificate(e.ctx, created.Id.String())
	if *got.Status != "valid" || got.LastError != nil {
		t.Fatalf("after order: status %s, error %v", *got.Status, got.LastError)
	}
	first := verifyServed(t, e, p, created.Id.String(), "crm.access.example.com")
	verifyServed(t, e, p, created.Id.String(), "access.example.com")
	if e.notify.count() == before || len(e.audit.find("certificate_issue", "success")) != 1 {
		t.Fatal("issue did not publish a revision or was not audited")
	}
	if len(dns.log) == 0 {
		t.Fatal("mock DNS provider was not used")
	}
	var accounts, sealedLen int
	if err := e.db.QueryRow(e.ctx, `SELECT count(*), max(length(key_sealed)) FROM acme_accounts`).Scan(&accounts, &sealedLen); err != nil || accounts != 1 || sealedLen == 0 {
		t.Fatalf("acme accounts %d %v", accounts, err)
	}

	// Not due: the job leaves it alone.
	if err := e.s.RenewDueCertificates(e.ctx); err != nil {
		t.Fatal(err)
	}
	if l := verifyServed(t, e, p, created.Id.String(), "access.example.com"); l.SerialNumber.Cmp(first.SerialNumber) != 0 {
		t.Fatal("certificate renewed before it was due")
	}

	// Two thirds into its 90-day life, the job renews it with the same
	// account.
	e.clock.Add(61 * 24 * time.Hour)
	if err := e.s.RenewDueCertificates(e.ctx); err != nil {
		t.Fatal(err)
	}
	second := verifyServed(t, e, p, created.Id.String(), "crm.access.example.com")
	if second.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatal("due certificate was not renewed")
	}
	if len(e.audit.find("certificate_renew", "success")) != 1 {
		t.Fatal("renewal not audited")
	}
	if err := e.db.QueryRow(e.ctx, `SELECT count(*) FROM acme_accounts`).Scan(&accounts); err != nil || accounts != 1 {
		t.Fatalf("renewal registered a new account: %d", accounts)
	}

	// A host name change requests a new order; the old certificate keeps
	// serving until it is issued.
	got, _ = e.s.GetCertificate(e.ctx, created.Id.String())
	newHosts := []string{"access.example.com", "*.access.example.com", "portal.example.net"}
	ur, err := h.UpdateCertificate(e.ctx, adminapi.UpdateCertificateRequestObject{Id: *created.Id,
		Params: adminapi.UpdateCertificateParams{IfMatch: *got.Etag}, Body: &adminapi.CertificateUpdate{Hostnames: &newHosts}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ur.(adminapi.UpdateCertificate200JSONResponse); !ok || len(*kicked) != 2 {
		t.Fatalf("update %T, kicked %d", ur, len(*kicked))
	}
	verifyServed(t, e, p, created.Id.String(), "crm.access.example.com")
	if err := e.s.RenewDueCertificates(e.ctx); err != nil {
		t.Fatal(err)
	}
	verifyServed(t, e, p, created.Id.String(), "portal.example.net")

	// The Admin API renewal starts a new order in the background (202).
	got, _ = e.s.GetCertificate(e.ctx, created.Id.String())
	rr, err := h.RenewCertificate(e.ctx, adminapi.RenewCertificateRequestObject{Id: *created.Id})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := rr.(adminapi.RenewCertificate202JSONResponse); !ok || len(*kicked) != 3 {
		t.Fatalf("renew %T, kicked %d", rr, len(*kicked))
	}
	before3 := verifyServed(t, e, p, created.Id.String(), "portal.example.net")
	if err := e.s.renewACME(e.ctx, *created.Id, true); err != nil {
		t.Fatal(err)
	}
	if verifyServed(t, e, p, created.Id.String(), "portal.example.net").SerialNumber.Cmp(before3.SerialNumber) == 0 {
		t.Fatal("requested renewal did not issue a new certificate")
	}
	_ = got
}

// TestACMEHTTP01AndTLSALPN01 covers the WS11 acceptance criterion "ACME
// issuance and renewal pass against Pebble for HTTP-01 and TLS-ALPN-01"
// (FR-CRT-01) with a challenge publisher standing in for the data planes.
func TestACMEHTTP01AndTLSALPN01(t *testing.T) {
	p := startPebble(t)
	e, _ := acmeEnv(t, p, func(_ *Config, d *Deps) { d.Challenges = newTestPublisher(t, p) })
	pub := e.s.challenges.(*testPublisher)
	for _, tc := range []struct{ challenge, host string }{
		{ChallengeHTTP01, "app1.example.org"},
		{ChallengeTLSALPN01, "app2.example.org"},
	} {
		t.Run(tc.challenge, func(t *testing.T) {
			created, err := createACMECert(t, e, []string{tc.host}, &acmeBody{DirectoryUrl: p.directory, Challenge: challenge(tc.challenge)})
			if err != nil {
				t.Fatal(err)
			}
			if err := e.s.renewACME(e.ctx, *created.Id, false); err != nil {
				t.Fatal(err)
			}
			if !pub.presented(tc.challenge + " " + tc.host) {
				t.Fatalf("no %s challenge presented for %s", tc.challenge, tc.host)
			}
			first := verifyServed(t, e, p, created.Id.String(), tc.host)
			if err := e.s.renewACME(e.ctx, *created.Id, true); err != nil {
				t.Fatal(err)
			}
			if verifyServed(t, e, p, created.Id.String(), tc.host).SerialNumber.Cmp(first.SerialNumber) == 0 {
				t.Fatal("renewal did not issue a new certificate")
			}
		})
	}
	// The renewals may present no challenge (a still valid authorization is
	// reused) or present one again (the CA retries a validation), so the
	// count is not fixed. Every presented challenge must be cleaned up.
	pub.mu.Lock()
	defer pub.mu.Unlock()
	if len(pub.present) < 2 || !sameMultiset(pub.present, pub.cleaned) || len(pub.http01) != 0 || len(pub.alpn) != 0 {
		t.Fatalf("challenges presented %v, cleaned %v", pub.present, pub.cleaned)
	}
}

// challengeLog records in dns.log when the ACME client asks Pebble to
// validate a challenge, between the record changes of the mock provider.
type challengeLog struct {
	next http.RoundTripper
	dns  *mockDNS
}

func (c challengeLog) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/chalZ/") {
		c.dns.mu.Lock()
		c.dns.log = append(c.dns.log, "validate")
		c.dns.mu.Unlock()
	}
	return c.next.RoundTrip(r)
}

// TestACMEDNS01SharedRecord covers FR-CRT-02: a wildcard and its base name
// are validated through the same TXT record, so both values are published
// before the CA validates either and stay until it validated both. A
// resolver of the CA may otherwise answer the second validation from its
// cache with the first value only.
func TestACMEDNS01SharedRecord(t *testing.T) {
	p := startPebble(t)
	dns := &mockDNS{mgmt: p.mgmt}
	e, _ := acmeEnv(t, p, func(c *Config, d *Deps) {
		d.DNSProviders = map[string]DNSProvider{"mock": dns}
		hc := *p.client
		hc.Transport = challengeLog{next: hc.Transport, dns: dns}
		c.ACMEHTTPClient = &hc
	})
	if _, err := createACMECert(t, e, []string{"shared.example.com", "*.shared.example.com"},
		&acmeBody{DirectoryUrl: p.directory, DnsProvider: ptr("mock")}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.RenewDueCertificates(e.ctx); err != nil {
		t.Fatal(err)
	}
	const rr = "_acme-challenge.shared.example.com."
	want := []string{"present " + rr, "present " + rr, "validate", "validate", "cleanup " + rr, "cleanup " + rr}
	if !slices.Equal(dns.log, want) {
		t.Fatalf("order of DNS changes and validations:\n got %q\nwant %q", dns.log, want)
	}
}

// secondFailsDNS publishes the first record and reports an error for the
// second one although the provider wrote it, as after a timeout.
type secondFailsDNS struct {
	mu   sync.Mutex
	n    int
	live map[string]bool
}

func (f *secondFailsDNS) Present(_ context.Context, fqdn, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	f.live[fqdn+value] = true
	if f.n == 2 {
		return errors.New("timed out")
	}
	return nil
}

func (f *secondFailsDNS) CleanUp(ctx context.Context, fqdn, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.live, fqdn+value)
	return ctx.Err()
}

// TestACMEDNS01CleanUpAfterFailure covers FR-CRT-02: when publishing one of
// several records fails, the order fails and no value stays in the zone.
func TestACMEDNS01CleanUpAfterFailure(t *testing.T) {
	p := startPebble(t)
	dns := &secondFailsDNS{live: map[string]bool{}}
	e, _ := acmeEnv(t, p, func(_ *Config, d *Deps) { d.DNSProviders = map[string]DNSProvider{"mock": dns} })
	if _, err := createACMECert(t, e, []string{"left.example.com", "*.left.example.com"},
		&acmeBody{DirectoryUrl: p.directory, DnsProvider: ptr("mock")}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.RenewDueCertificates(e.ctx); err == nil {
		t.Fatal("failed order not reported")
	}
	if dns.n != 2 || len(dns.live) != 0 {
		t.Fatalf("%d records published, left behind: %v", dns.n, dns.live)
	}
}

type failingDNS struct{ calls atomic.Int32 }

func (f *failingDNS) Present(context.Context, string, string) error {
	f.calls.Add(1)
	return errors.New("provider unavailable")
}
func (f *failingDNS) CleanUp(context.Context, string, string) error { return nil }

// TestACMEFailureAndBackoff covers FR-CRT-01: a failed first order marks the
// certificate failed with the error and an audit event, the job backs off,
// an administrator renewal retries at once, and a lease held by another
// replica keeps the order exclusive.
func TestACMEFailureAndBackoff(t *testing.T) {
	p := startPebble(t)
	bad := &failingDNS{}
	e, _ := acmeEnv(t, p, func(_ *Config, d *Deps) { d.DNSProviders = map[string]DNSProvider{"bad": bad} })
	created, err := createACMECert(t, e, []string{"fail.example.com"}, &acmeBody{DirectoryUrl: p.directory, DnsProvider: ptr("bad")})
	if err != nil {
		t.Fatal(err)
	}
	if created.Acme.Challenge == nil || *created.Acme.Challenge != ChallengeDNS01 {
		t.Fatalf("default challenge %v", created.Acme.Challenge)
	}
	if err := e.s.RenewDueCertificates(e.ctx); err == nil {
		t.Fatal("failed order not reported")
	}
	got, _ := e.s.GetCertificate(e.ctx, created.Id.String())
	if *got.Status != "failed" || got.LastError == nil {
		t.Fatalf("after failure: %s %v", *got.Status, got.LastError)
	}
	if len(e.audit.find("certificate_failure", "failure")) != 1 {
		t.Fatal("failure not audited")
	}
	calls := bad.calls.Load()
	if err := e.s.RenewDueCertificates(e.ctx); err != nil {
		t.Fatalf("back-off not respected: %v", err)
	}
	if bad.calls.Load() != calls {
		t.Fatal("order retried during back-off")
	}
	e.clock.Add(acmeBackoffBase + time.Second)
	_ = e.s.RenewDueCertificates(e.ctx)
	if bad.calls.Load() == calls {
		t.Fatal("order not retried after back-off")
	}
	var failures int
	_ = e.db.QueryRow(e.ctx, `SELECT acme_failures FROM certificates WHERE id = $1`, *created.Id).Scan(&failures)
	if failures != 2 {
		t.Fatalf("failures %d", failures)
	}

	// Another replica holds the lease: nothing happens here.
	if _, err := e.db.Exec(e.ctx, `UPDATE certificates SET acme_lease_until = $2 WHERE id = $1`, *created.Id, e.clock.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	calls = bad.calls.Load()
	if err := e.s.renewACME(e.ctx, *created.Id, true); err != nil || bad.calls.Load() != calls {
		t.Fatalf("order ran under another replica's lease: %v", err)
	}
}

// TestACMEValidation covers the IF-1 validation of ACME settings
// (FR-CRT-01, FR-CRT-02, ADR-0045).
func TestACMEValidation(t *testing.T) {
	e, kicked := acmeEnv(t, nil, func(_ *Config, d *Deps) { d.DNSProviders = map[string]DNSProvider{"mock": &mockDNS{}} })
	dir := "https://acme.example.com/directory"
	for _, tc := range []struct {
		name  string
		hosts []string
		a     *acmeBody
		code  string
	}{
		{"no settings", []string{"a.example.com"}, nil, "acme_required"},
		{"http directory", []string{"a.example.com"}, &acmeBody{DirectoryUrl: "http://acme.example.com/dir", DnsProvider: ptr("mock")}, "invalid_directory_url"},
		{"no provider", []string{"a.example.com"}, &acmeBody{DirectoryUrl: dir}, "dns_provider_required"},
		{"unknown provider", []string{"a.example.com"}, &acmeBody{DirectoryUrl: dir, DnsProvider: ptr("route53")}, "dns_provider_unknown"},
		{"no publisher", []string{"a.example.com"}, &acmeBody{DirectoryUrl: dir, Challenge: challenge(ChallengeHTTP01)}, "challenge_not_available"},
		{"bad challenge", []string{"a.example.com"}, &acmeBody{DirectoryUrl: dir, Challenge: challenge("tls-sni-01")}, "invalid_challenge"},
		{"provider on http-01", []string{"a.example.com"}, &acmeBody{DirectoryUrl: dir, Challenge: challenge(ChallengeHTTP01), DnsProvider: ptr("mock")}, "field_not_applicable"},
	} {
		if _, err := createACMECert(t, e, tc.hosts, tc.a); problemCode(err) != tc.code {
			t.Errorf("%s: %v, want %s", tc.name, err, tc.code)
		}
	}
	e.s.challenges = &testPublisher{}
	if _, err := createACMECert(t, e, []string{"*.example.com"}, &acmeBody{DirectoryUrl: dir, Challenge: challenge(ChallengeTLSALPN01)}); problemCode(err) != "wildcard_needs_dns01" {
		t.Errorf("wildcard with tls-alpn-01: %v", err)
	}
	// The data plane publisher answers TLS-ALPN-01 only (ADR-0053 decision
	// 1): HTTP-01 stays refused (FR-CRT-01).
	e.s.challenges = alpnOnlyPublisher{&testPublisher{}}
	if _, err := createACMECert(t, e, []string{"a.example.com"}, &acmeBody{DirectoryUrl: dir, Challenge: challenge(ChallengeHTTP01)}); problemCode(err) != "challenge_not_available" {
		t.Errorf("http-01 with a TLS-ALPN-01 publisher: %v", err)
	}
	// A connected data plane without the capability: refused at create
	// time, as IF-1 createCertificate promises (ADR-0053 decision 5).
	e.s.challenges = notReadyPublisher{alpnOnlyPublisher: alpnOnlyPublisher{&testPublisher{}}, reason: "data plane replicas dp-old do not answer them"}
	_, err := createACMECert(t, e, []string{"a.example.com"}, &acmeBody{DirectoryUrl: dir, Challenge: challenge(ChallengeTLSALPN01)})
	if problemCode(err) != "challenge_not_available" || !strings.Contains(err.Error(), "dp-old") {
		t.Errorf("tls-alpn-01 while a data plane lacks the capability: %v", err)
	}
	if len(*kicked) != 0 {
		t.Fatal("invalid settings started an order")
	}
	// Upload fields do not apply to ACME.
	r, err := e.s.AdminHandlers().CreateCertificate(e.ctx, adminapi.CreateCertificateRequestObject{Body: &adminapi.CertificateCreate{
		Name: "x", Source: SourceACME, Hostnames: []string{"a.example.com"}, CertificatePem: ptr("x"),
		Acme: &acmeBody{DirectoryUrl: dir, DnsProvider: ptr("mock")}}})
	if _, ok := r.(adminapi.CreateCertificate422ApplicationProblemPlusJSONResponse); err != nil || !ok {
		t.Fatalf("certificate_pem on acme: %T %v", r, err)
	}
}

// TestACMEAndUploadAsRuntimeRole covers ADR-0006 and NFR-SEC-04 for the new
// sources (FR-CRT-01, FR-CRT-02): upload, an ACME order with account
// registration, a failed order and a requested renewal all run as the
// runtime role zeroray_app, and neither the ACME account key nor any
// issued or uploaded certificate key appears in the database in plain text.
func TestACMEAndUploadAsRuntimeRole(t *testing.T) {
	p := startPebble(t)
	dns := &mockDNS{mgmt: p.mgmt}
	e, _ := acmeEnv(t, p, func(_ *Config, d *Deps) {
		d.DB = appPool(t, d.DB)
		d.DNSProviders = map[string]DNSProvider{"mock": dns, "bad": &failingDNS{}}
	})
	var role string
	if err := e.s.db.QueryRow(e.ctx, `SELECT current_user`).Scan(&role); err != nil || role != appRole {
		t.Fatalf("service pool runs as %q (%v), want %s", role, err, appRole)
	}
	host := "upload.access.example.com"
	crt, key := testServerCert(t, host, e.clock.Now().Add(60*24*time.Hour))
	if _, err := e.s.createUpload(e.ctx, "up", []string{host}, ptr(string(crt)), ptr(string(key))); err != nil {
		t.Fatal(err)
	}
	created, err := createACMECert(t, e, []string{"rt.example.com"}, &acmeBody{DirectoryUrl: p.directory, DnsProvider: ptr("mock")})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.RenewDueCertificates(e.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.requestACMERenewal(e.ctx, *created.Id); err != nil {
		t.Fatal(err)
	}
	if err := e.s.renewACME(e.ctx, *created.Id, false); err != nil {
		t.Fatal(err)
	}
	failed, err := createACMECert(t, e, []string{"rt-fail.example.com"}, &acmeBody{DirectoryUrl: p.directory, DnsProvider: ptr("bad")})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.renewACME(e.ctx, *failed.Id, true); err == nil {
		t.Fatal("failing provider did not fail the order")
	}

	// Needles: the uploaded key, every key in the snapshot, and the ACME
	// account key opened through the envelope.
	keyBlock, _ := pem.Decode(key)
	needles := map[string][]byte{"uploaded key": keyBlock.Bytes}
	snap, err := e.s.ServerCertificates(e.ctx)
	if err != nil || len(snap) != 2 {
		t.Fatalf("snapshot %d %v", len(snap), err)
	}
	for _, sc := range snap {
		needles["certificate key "+sc.GetCertificateId()] = sc.GetPrivateKey()
	}
	var accID uuid.UUID
	var sealed []byte
	if err := e.db.QueryRow(e.ctx, `SELECT id, key_sealed FROM acme_accounts`).Scan(&accID, &sealed); err != nil {
		t.Fatal(err)
	}
	accKey, err := e.s.openAccountKey(e.ctx, accID, sealed)
	if err != nil {
		t.Fatal(err)
	}
	accDER, _ := x509.MarshalPKCS8PrivateKey(accKey)
	accRaw, _ := accKey.Bytes()
	needles["acme account key"] = accDER
	needles["acme account scalar"] = accRaw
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

// alpnOnlyPublisher is a publisher that serves TLS-ALPN-01 only, like the
// control plane's data plane publisher (ADR-0053).
type alpnOnlyPublisher struct{ *testPublisher }

func (alpnOnlyPublisher) Supports(t string) bool { return t == ChallengeTLSALPN01 }

// notReadyPublisher reports that the data planes cannot answer now. calls,
// when set, counts the readiness queries; err, when set, fails them.
type notReadyPublisher struct {
	alpnOnlyPublisher
	reason string
	calls  *int
	err    error
}

func (p notReadyPublisher) NotReady(context.Context, string) (string, error) {
	if p.calls != nil {
		*p.calls++
	}
	return p.reason, p.err
}

// TestACMEUpdateReadiness covers IF-1 updateCertificate with source acme
// (FR-CRT-01, ADR-0076 decision 5): the data plane readiness is asked on
// create and when the challenge type or host names change, so a rename
// keeps working during a data plane rolling upgrade.
func TestACMEUpdateReadiness(t *testing.T) {
	e, _ := acmeEnv(t, nil, func(_ *Config, d *Deps) { d.DNSProviders = map[string]DNSProvider{"mock": &mockDNS{}} })
	dir := "https://acme.example.com/directory"
	calls := 0
	e.s.challenges = notReadyPublisher{alpnOnlyPublisher: alpnOnlyPublisher{&testPublisher{}}, calls: &calls}
	alpn, err := createACMECert(t, e, []string{"a.example.com"}, &acmeBody{DirectoryUrl: dir, Challenge: challenge(ChallengeTLSALPN01)})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("create asked readiness %d times, want 1", calls)
	}
	dns, err := createACMECert(t, e, []string{"b.example.com"}, &acmeBody{DirectoryUrl: dir, DnsProvider: ptr("mock")})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("dns-01 create asked readiness: %d", calls)
	}
	update := func(c adminapi.Certificate, body string) (adminapi.Certificate, error) {
		t.Helper()
		var b adminapi.CertificateUpdate
		if err := json.Unmarshal([]byte(body), &b); err != nil {
			t.Fatal(err)
		}
		got, _ := e.s.GetCertificate(e.ctx, c.Id.String())
		r, err := e.s.AdminHandlers().UpdateCertificate(e.ctx, adminapi.UpdateCertificateRequestObject{Id: *c.Id,
			Params: adminapi.UpdateCertificateParams{IfMatch: *got.Etag}, Body: &b})
		if err != nil {
			return adminapi.Certificate{}, err
		}
		ok, isOK := r.(adminapi.UpdateCertificate200JSONResponse)
		if !isOK {
			t.Fatalf("%s: %T", body, r)
		}
		return ok.Body, nil
	}

	// A data plane without the capability joins; its readiness query
	// would also fail. A rename and an account change still pass.
	e.s.challenges = notReadyPublisher{alpnOnlyPublisher: alpnOnlyPublisher{&testPublisher{}},
		reason: "data plane replicas dp-old do not answer them", calls: &calls, err: errors.New("database down")}
	if _, err := update(alpn, `{"name":"renamed"}`); err != nil {
		t.Errorf("rename while a data plane lacks the capability: %v", err)
	}
	if _, err := update(alpn, `{"acme":{"account_email":"ops@example.com"}}`); err != nil {
		t.Errorf("account change while a data plane lacks the capability: %v", err)
	}
	if calls != 1 {
		t.Errorf("rename or account change asked readiness: %d", calls)
	}

	// Changing the challenge type or the host names asks again and is
	// refused.
	e.s.challenges = notReadyPublisher{alpnOnlyPublisher: alpnOnlyPublisher{&testPublisher{}},
		reason: "data plane replicas dp-old do not answer them", calls: &calls}
	if _, err := update(dns, `{"acme":{"challenge":"tls-alpn-01","dns_provider":null}}`); problemCode(err) != "challenge_not_available" || !strings.Contains(err.Error(), "dp-old") {
		t.Errorf("challenge change to tls-alpn-01: %v", err)
	}
	if _, err := update(alpn, `{"hostnames":["c.example.com"]}`); problemCode(err) != "challenge_not_available" {
		t.Errorf("host name change on tls-alpn-01: %v", err)
	}
	if calls != 3 {
		t.Errorf("readiness queries %d, want 3", calls)
	}
}

// TestACMEAuthorizationIdentifiers covers IF-2 AcmeChallenge.host
// (FR-CRT-01, NFR-SEC-01): only DNS identifiers that name one of the
// certificate's host names are published; anything else the CA returns is
// refused before the data planes answer for it.
func TestACMEAuthorizationIdentifiers(t *testing.T) {
	hosts := []string{"app.example.org", "*.example.org"}
	for _, tc := range []struct {
		name         string
		authz        acme.Authorization
		domain, host string
	}{
		{"host", acme.Authorization{Identifier: acme.AuthzID{Type: "dns", Value: "App.Example.org"}}, "app.example.org", "app.example.org"},
		{"wildcard", acme.Authorization{Identifier: acme.AuthzID{Type: "dns", Value: "example.org"}, Wildcard: true}, "example.org", "*.example.org"},
		{"other host", acme.Authorization{Identifier: acme.AuthzID{Type: "dns", Value: "evil.example.net"}}, "", ""},
		{"base without wildcard flag", acme.Authorization{Identifier: acme.AuthzID{Type: "dns", Value: "example.org"}}, "", ""},
		{"ip identifier", acme.Authorization{Identifier: acme.AuthzID{Type: "ip", Value: "app.example.org"}}, "", ""},
		{"empty", acme.Authorization{Identifier: acme.AuthzID{Type: "dns"}}, "", ""},
	} {
		domain, host, err := authorizationHost(&tc.authz, hosts)
		if tc.domain == "" {
			if err == nil {
				t.Errorf("%s: accepted as %s", tc.name, host)
			}
			continue
		}
		if err != nil || domain != tc.domain || host != tc.host {
			t.Errorf("%s: %q %q %v", tc.name, domain, host, err)
		}
	}
}
