package pki

import (
	"encoding/json"
	"testing"

	openapi_types "github.com/oapi-codegen/runtime/types"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// TestACMEUpdateNullClears_FR_ADM_06 covers issue #190 (RFC 7396,
// ADR-0075): null clears acme.account_email, and null for
// acme.dns_provider makes the move from dns-01 to http-01 possible, which
// failed before because the provider could not be removed.
func TestACMEUpdateNullClears_FR_ADM_06(t *testing.T) {
	e, _ := acmeEnv(t, nil, func(_ *Config, d *Deps) { d.DNSProviders = map[string]DNSProvider{"mock": &mockDNS{}} })
	e.s.challenges = &testPublisher{}
	email := openapi_types.Email("pki@example.com")
	created, err := createACMECert(t, e, []string{"a.example.com"},
		&acmeBody{DirectoryUrl: "https://acme.example.com/directory", DnsProvider: ptr("mock"), AccountEmail: &email})
	if err != nil {
		t.Fatal(err)
	}
	update := func(etag, body string) adminapi.Certificate {
		t.Helper()
		var b adminapi.CertificateUpdate
		if err := json.Unmarshal([]byte(body), &b); err != nil {
			t.Fatal(err)
		}
		r, err := e.s.AdminHandlers().UpdateCertificate(e.ctx, adminapi.UpdateCertificateRequestObject{Id: *created.Id,
			Params: adminapi.UpdateCertificateParams{IfMatch: etag}, Body: &b})
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		ok, isOK := r.(adminapi.UpdateCertificate200JSONResponse)
		if !isOK {
			t.Fatalf("%s: %T", body, r)
		}
		return ok.Body
	}
	got := update(*created.Etag, `{"name":"acme 2"}`)
	if got.Acme == nil || got.Acme.AccountEmail == nil || got.Acme.DnsProvider == nil {
		t.Fatalf("absent members must be kept: %+v", got.Acme)
	}
	got = update(*got.Etag, `{"acme":{"account_email":null}}`)
	if got.Acme == nil || got.Acme.AccountEmail != nil || got.Acme.DnsProvider == nil || *got.Acme.DnsProvider != "mock" {
		t.Fatalf("account_email null: %+v", got.Acme)
	}
	got = update(*got.Etag, `{"acme":{"challenge":"http-01","dns_provider":null}}`)
	if got.Acme == nil || got.Acme.DnsProvider != nil || got.Acme.Challenge == nil || string(*got.Acme.Challenge) != ChallengeHTTP01 {
		t.Fatalf("dns_provider null: %+v", got.Acme)
	}
}
