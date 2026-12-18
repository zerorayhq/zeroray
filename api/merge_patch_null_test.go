package api

import (
	"encoding/json"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// The tests in this file cover the merge patch null semantics of issue
// #190 (RFC 7396, ADR-0075) in IF-1: which members of the `*Update`
// schemas take null (clear), which reject it, and that a Go client can send
// null for every clearable member without sending members it left unset
// (FR-ADM-06, the OpenTofu provider; FR-ADM-01, the admin UI).

// clearable lists, per update schema, the members that null clears. It is
// the contract of issue #190; TestMergePatchNullableMembersAreListed keeps
// it equal to admin.yaml.
var clearable = map[string][]string{
	"AdminRoleMappingUpdate": {"group_display_name"},
	"ApplicationUpdate": {"description", "http.ca_bundle_pem", "http.tls_server_name", "managed_by",
		"remote.credentials.username", "remote.rdp.domain", "remote.recording.retention_days", "remote.ssh_host_key"},
	"CertificateUpdate":      {"acme.account_email", "acme.dns_provider"},
	"IdentityProviderUpdate": {"admin_client", "email_domains", "person_id_claim"},
	"PolicyUpdate":           {"description", "managed_by"},
	"RayGroupUpdate":         {"description", "managed_by"},
	"RayUpdate":              {"description"},
	"SettingsUpdate":         {"policy.access_approver_idp_id", "upstream_trust.ca_bundle_pem"},
	"SiemDestinationUpdate":  {"classes", "tls", "tls.ca_bundle_pem", "tls.server_name"},
	"WebhookEndpointUpdate":  {"ca_bundle_pem", "inbound_client_ca_pem", "inbound_client_identity"},
}

// nullInstance is {"a":{"b":null}} for "a.b".
func nullInstance(path string) string {
	keys := strings.Split(path, ".")
	s := "null"
	for i := len(keys) - 1; i >= 0; i-- {
		s = `{"` + keys[i] + `":` + s + `}`
	}
	return s
}

type yamlNode = map[string]any

func adminSchemas(t *testing.T) yamlNode {
	t.Helper()
	data, err := os.ReadFile("openapi/admin.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc yamlNode
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc["components"].(yamlNode)["schemas"].(yamlNode)
}

// nullableMembers walks the properties of an update schema and returns the
// paths of members whose type admits null, failing for a nullable member
// that Go clients could not send as null.
func nullableMembers(t *testing.T, schemas yamlNode, name string) []string {
	t.Helper()
	var out []string
	var walk func(node yamlNode, prefix string)
	walk = func(node yamlNode, prefix string) {
		props, _ := node["properties"].(yamlNode)
		for k, v := range props {
			p, _ := v.(yamlNode)
			path := prefix + k
			if ref, ok := p["$ref"].(string); ok {
				// A property reference into a component (as used by
				// ssh_host_key, admin_client and tls).
				parts := strings.Split(strings.TrimPrefix(ref, "#/components/schemas/"), "/")
				target, _ := schemas[parts[0]].(yamlNode)
				for i := 1; i+1 < len(parts) && target != nil; i += 2 {
					target, _ = target[parts[i]].(yamlNode)[parts[i+1]].(yamlNode)
				}
				if target == nil || len(parts) == 1 {
					continue // a whole component such as ResourceId or PolicyDocument
				}
				p = target
			}
			if types, ok := p["type"].([]any); ok && slices.Contains(types, any("null")) {
				out = append(out, path)
				goType, _ := p["x-go-type"].(string)
				if !strings.HasPrefix(goType, "nullable.Nullable[") || p["x-omitempty"] != true || p["x-go-type-skip-optional-pointer"] != true {
					t.Errorf("%s.%s admits null but is not a nullable.Nullable with x-omitempty, so Go clients cannot send null", name, path)
				}
				if d, _ := p["description"].(string); !strings.Contains(d, "`null`") && !strings.Contains(d, "null uses") {
					t.Errorf("%s.%s admits null but its description does not say what null does", name, path)
				}
			}
			walk(p, path+".")
		}
	}
	walk(schemas[name].(yamlNode), "")
	sort.Strings(out)
	return out
}

// TestMergePatchNullableMembersAreListed_FR_ADM_06: the members that admit
// null in every update schema are exactly the clearable list, each is a
// nullable.Nullable in Go and documents what null does.
func TestMergePatchNullableMembersAreListed_FR_ADM_06(t *testing.T) {
	schemas := adminSchemas(t)
	for name := range schemas {
		if !strings.HasSuffix(name, "Update") || name == "SshHostKeyUpdate" || name == "IdentityProviderAdminClientUpdate" || name == "SiemDestinationTlsUpdate" {
			continue
		}
		got := nullableMembers(t, schemas, name)
		want := slices.Clone(clearable[name])
		sort.Strings(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: nullable members %v, want %v (update the clearable list with the contract)", name, got, want)
		}
	}
}

// TestMergePatchNullSchemas_FR_ADM_06 validates instances: null is valid for
// every clearable member and invalid for required members, members with a
// default and objects the resource always has (422 at the server).
func TestMergePatchNullSchemas_FR_ADM_06(t *testing.T) {
	doc := loadModel(t, "openapi/admin.yaml")
	compiled := map[string]*jsonschema.Schema{}
	compile := func(name string) *jsonschema.Schema {
		t.Helper()
		if s, ok := compiled[name]; ok {
			return s
		}
		sp, ok := doc.Components.Schemas.Get(name)
		if !ok {
			t.Fatalf("admin.yaml has no schema %s", name)
		}
		s, err := compileMediaSchema(sp, "merge-patch-"+name+".json")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		compiled[name] = s
		return s
	}
	validate := func(name, instance string) error {
		t.Helper()
		inst, err := jsonschema.UnmarshalJSON(strings.NewReader(instance))
		if err != nil {
			t.Fatal(err)
		}
		return compile(name).Validate(inst)
	}
	for name, paths := range clearable {
		for _, p := range paths {
			if err := validate(name, nullInstance(p)); err != nil {
				t.Errorf("%s %s: null rejected: %v", name, p, err)
			}
		}
	}
	rejected := map[string][]string{
		"AdminRoleMappingUpdate": {"idp_id", "group_id", "role"},
		"ApplicationUpdate": {"name", "slug", "protocol", "target", "target.host", "target.port", "ray_group_id", "enabled",
			"http", "http.tls_verify", "http.request_timeout_seconds", "http.max_request_body_bytes", "http.identity_headers",
			"http.preserve_host", "remote", "remote.clipboard", "remote.file_transfer", "remote.credentials",
			"remote.credentials.mode", "remote.credentials.password", "remote.rdp", "remote.rdp.security",
			"remote.rdp.ignore_certificate", "remote.recording", "remote.recording.mode"},
		"CertificateUpdate":      {"name", "hostnames", "acme", "acme.directory_url", "acme.challenge", "certificate_pem", "private_key_pem"},
		"IdentityProviderUpdate": {"display_name", "issuer", "client_id", "client_secret", "scopes", "claims", "claims.groups", "entra", "entra.tenant_id", "enabled", "admin_client.client_id"},
		"PolicyUpdate":           {"name", "enabled", "document"},
		"RayGroupUpdate":         {"name"},
		"RayUpdate":              {"name"},
		"SettingsUpdate":         {"session", "session.idle_timeout_seconds", "recording.default_retention_days", "recording.notice", "audit.retention_days", "policy.webhook_pending_timeout_seconds", "upstream_trust", "break_glass.enabled"},
		"SiemDestinationUpdate":  {"name", "enabled", "host", "port", "transport", "format"},
		"WebhookEndpointUpdate":  {"name", "url", "hmac_secret", "timeout_ms", "default_ttl_seconds", "inbound_auth"},
	}
	for name, paths := range rejected {
		for _, p := range paths {
			if err := validate(name, nullInstance(p)); err == nil {
				t.Errorf("%s %s: null accepted, want it rejected", name, p)
			}
		}
	}
}

// TestMergePatchNullGoRoundTrip_FR_ADM_06: decoding and re-encoding an
// update keeps an explicit null and never invents a member that was absent,
// for every clearable member.
func TestMergePatchNullGoRoundTrip_FR_ADM_06(t *testing.T) {
	types := map[string]func() any{
		"AdminRoleMappingUpdate": func() any { return &adminapi.AdminRoleMappingUpdate{} },
		"ApplicationUpdate":      func() any { return &adminapi.ApplicationUpdate{} },
		"CertificateUpdate":      func() any { return &adminapi.CertificateUpdate{} },
		"IdentityProviderUpdate": func() any { return &adminapi.IdentityProviderUpdate{} },
		"PolicyUpdate":           func() any { return &adminapi.PolicyUpdate{} },
		"RayGroupUpdate":         func() any { return &adminapi.RayGroupUpdate{} },
		"RayUpdate":              func() any { return &adminapi.RayUpdate{} },
		"SettingsUpdate":         func() any { return &adminapi.SettingsUpdate{} },
		"SiemDestinationUpdate":  func() any { return &adminapi.SiemDestinationUpdate{} },
		"WebhookEndpointUpdate":  func() any { return &adminapi.WebhookEndpointUpdate{} },
	}
	for name, paths := range clearable {
		for _, p := range paths {
			v := types[name]()
			in := nullInstance(p)
			if err := json.Unmarshal([]byte(in), v); err != nil {
				t.Fatalf("%s %s: %v", name, p, err)
			}
			out, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			if string(out) != in {
				t.Errorf("%s: %s re-encoded as %s", name, in, out)
			}
		}
		empty, _ := json.Marshal(types[name]())
		if string(empty) != "{}" {
			t.Errorf("%s: an empty update encodes as %s, want {}", name, empty)
		}
	}
}
