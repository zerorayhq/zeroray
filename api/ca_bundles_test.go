package api

import (
	"fmt"
	"testing"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// TestWebhookInboundClientCA checks the IF-1 change of #119 (ADR-0041,
// FR-POL-05): every webhook endpoint schema carries the optional client CA
// bundle for verdicts pushed over mutual TLS, next to the expected identity.
func TestWebhookInboundClientCA(t *testing.T) {
	doc := loadYAMLDoc(t, "admin.yaml")
	for _, schema := range []string{"WebhookEndpoint", "WebhookEndpointCreate", "WebhookEndpointUpdate"} {
		props := dig(t, doc, "components", "schemas", schema, "properties").(map[string]any)
		for _, name := range []string{"inbound_client_identity", "inbound_client_ca_pem"} {
			p, ok := props[name].(map[string]any)
			// The update takes null to clear the member (issue #190).
			nullable := schema == "WebhookEndpointUpdate" && fmt.Sprint(p["type"]) == "[string null]"
			if !ok || p["type"] != "string" && !nullable {
				t.Errorf("%s.%s: missing or not a string", schema, name)
			}
		}
		if req, ok := dig(t, doc, "components", "schemas", schema).(map[string]any)["required"].([]any); ok {
			for _, r := range req {
				if r == "inbound_client_ca_pem" {
					t.Errorf("%s: inbound_client_ca_pem must stay optional (additive change)", schema)
				}
			}
		}
	}
}

// TestRayApplicationCACertificates checks the IF-3 change of #120
// (FR-ACC-07): the signed ray configuration carries a per-application
// trust bundle as repeated DER certificates in field 7.
func TestRayApplicationCACertificates(t *testing.T) {
	f := (&tunnelv1.RayApplication{}).ProtoReflect().Descriptor().Fields().ByName("ca_certificates")
	if f == nil {
		t.Fatal("RayApplication has no ca_certificates field")
	}
	if f.Number() != 7 || f.Kind() != protoreflect.BytesKind || f.Cardinality() != protoreflect.Repeated {
		t.Fatalf("ca_certificates: number %d, kind %s, cardinality %s; want 7, bytes, repeated", f.Number(), f.Kind(), f.Cardinality())
	}
}
