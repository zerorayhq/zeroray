package oas

import (
	"net/http"
	"strings"
	"testing"
)

// TestMergePatchNullValidation_FR_ADM_06 runs merge patches with null
// members through the runtime request validator that the Admin API uses
// (Document.ValidateRequest), for the update operations whose handlers
// live outside WS1 and whose package tests do not validate requests:
// null is accepted where it clears an optional member and rejected (422 at
// the server) where the contract says the member cannot be cleared (issue
// #190, ADR-0075).
func TestMergePatchNullValidation_FR_ADM_06(t *testing.T) {
	doc, err := Load(Admin)
	if err != nil {
		t.Fatal(err)
	}
	const id = "0190a5c4-1234-7abc-8def-0123456789ab"
	cases := []struct {
		op, path, body string
		valid          bool
	}{
		{"updateIdentityProvider", "/identity-providers/", `{"admin_client":null}`, true},
		{"updateIdentityProvider", "/identity-providers/", `{"email_domains":null,"person_id_claim":null}`, true},
		{"updateIdentityProvider", "/identity-providers/", `{"entra":null}`, false},
		{"updateIdentityProvider", "/identity-providers/", `{"display_name":null}`, false},
		{"updateIdentityProvider", "/identity-providers/", `{"claims":null}`, false},
		{"updateAdminRoleMapping", "/admin-role-mappings/", `{"group_display_name":null}`, true},
		{"updateAdminRoleMapping", "/admin-role-mappings/", `{"role":null}`, false},
		{"updateSiemDestination", "/siem-destinations/", `{"tls":null,"classes":null}`, true},
		{"updateSiemDestination", "/siem-destinations/", `{"tls":{"ca_bundle_pem":null,"server_name":null}}`, true},
		{"updateSiemDestination", "/siem-destinations/", `{"host":null}`, false},
		{"updateWebhookEndpoint", "/webhook-endpoints/", `{"ca_bundle_pem":null,"inbound_client_identity":null,"inbound_client_ca_pem":null}`, true},
		{"updateWebhookEndpoint", "/webhook-endpoints/", `{"timeout_ms":null}`, false},
		{"updateCertificate", "/certificates/", `{"acme":{"account_email":null,"dns_provider":null}}`, true},
		{"updateCertificate", "/certificates/", `{"acme":{"challenge":null}}`, false},
		{"updateCertificate", "/certificates/", `{"acme":null}`, false},
		{"updatePolicy", "/policies/", `{"description":null}`, true},
		{"updatePolicy", "/policies/", `{"document":null}`, false},
	}
	for _, c := range cases {
		t.Run(c.op+" "+c.body, func(t *testing.T) {
			op, ok := doc.Operation(c.op)
			if !ok {
				t.Fatalf("no operation %s", c.op)
			}
			r, err := http.NewRequest(http.MethodPatch, "https://cp.example.com/api/admin/v1"+c.path+id, strings.NewReader(c.body))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Content-Type", "application/merge-patch+json")
			r.Header.Set("If-Match", `"r1"`)
			r.Header.Set("Authorization", "Bearer test-only")
			_, other := doc.ValidateRequest(op, r)
			if c.valid && len(other) > 0 {
				t.Fatalf("want valid: %v", other)
			}
			if !c.valid && len(other) == 0 {
				t.Fatal("want invalid, got valid")
			}
		})
	}
}
