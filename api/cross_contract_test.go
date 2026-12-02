package api

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// The tests in this file keep the contracts mutually consistent where one
// value is defined in several files: identifier patterns, problem types and
// the reason enums that the Edge API, the REST APIs and the audit schema
// share (ADR-0003, ADR-0005).

var openAPIDocs = []string{"admin.yaml", "portal.yaml", "webhook.yaml", "enroll.yaml"}

// dig walks nested maps by key.
func dig(t *testing.T, v any, path ...string) any {
	t.Helper()
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("%s: not an object", strings.Join(path, "."))
		}
		if v, ok = m[k]; !ok {
			t.Fatalf("%s: missing %q", strings.Join(path, "."), k)
		}
	}
	return v
}

func loadYAMLDoc(t *testing.T, name string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("openapi", name))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return doc
}

func loadJSONDoc(t *testing.T, name string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("schema", name))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return doc
}

func stringList(t *testing.T, v any) []string {
	t.Helper()
	list, ok := v.([]any)
	if !ok {
		t.Fatalf("not a list: %v", v)
	}
	out := make([]string, len(list))
	for i, e := range list {
		out[i] = e.(string)
	}
	return out
}

// protoEnumNames returns an enum's value names without the UNSPECIFIED value,
// with the enum prefix stripped and lowercased.
func protoEnumNames(t *testing.T, files *protoregistry.Files, name protoreflect.FullName, prefix string) []string {
	t.Helper()
	d, err := files.FindDescriptorByName(name)
	if err != nil {
		t.Fatal(err)
	}
	vals := d.(protoreflect.EnumDescriptor).Values()
	var out []string
	for i := 0; i < vals.Len(); i++ {
		n := string(vals.Get(i).Name())
		if !strings.HasPrefix(n, prefix) {
			t.Fatalf("%s: value %s lacks prefix %s", name, n, prefix)
		}
		n = strings.ToLower(strings.TrimPrefix(n, prefix))
		if n != "unspecified" {
			out = append(out, n)
		}
	}
	return out
}

func sameSet(t *testing.T, what string, got, want []string) {
	t.Helper()
	g, w := slices.Clone(got), slices.Clone(want)
	slices.Sort(g)
	slices.Sort(w)
	if !slices.Equal(g, w) {
		t.Errorf("%s:\n  got  %v\n  want %v", what, g, w)
	}
}

// TestResourceIDPatternIsShared covers ADR-0005 decision 8: every contract
// uses the same UUIDv7 resource ID pattern, and the platform generator
// produces matching IDs.
func TestResourceIDPatternIsShared(t *testing.T) {
	audit := loadJSONDoc(t, "audit-event.json")
	want := dig(t, audit, "$defs", "resource_id", "pattern").(string)
	got := map[string]string{
		"policy.json $defs.resource_id":   dig(t, loadJSONDoc(t, "policy.json"), "$defs", "resource_id", "pattern").(string),
		"audit-event.json properties.id":  dig(t, audit, "properties", "id", "pattern").(string),
		"audit-event.json session_id ref": dig(t, audit, "properties", "session_id", "$ref").(string),
	}
	for _, name := range openAPIDocs {
		got[name+" ResourceId"] = dig(t, loadYAMLDoc(t, name), "components", "schemas", "ResourceId", "pattern").(string)
	}
	for where, p := range got {
		if where == "audit-event.json session_id ref" {
			if p != "#/$defs/resource_id" {
				t.Errorf("%s = %s", where, p)
			}
			continue
		}
		if p != want {
			t.Errorf("%s = %s, want %s", where, p, want)
		}
	}
	re := regexp.MustCompile(want)
	for range 100 {
		if id := logging.NewRequestID(); !re.MatchString(id) {
			t.Fatalf("generated ID %s does not match the resource ID pattern", id)
		}
	}
}

// TestRequestIDPatternIsShared covers ADR-0005 decision 9 and observability.md
// section 4.1: one request ID pattern in every contract, enforced by the
// platform logging package.
func TestRequestIDPatternIsShared(t *testing.T) {
	want := dig(t, loadJSONDoc(t, "audit-event.json"), "properties", "request_id", "pattern").(string)
	for _, name := range openAPIDocs {
		if p := dig(t, loadYAMLDoc(t, name), "components", "schemas", "RequestId", "pattern").(string); p != want {
			t.Errorf("%s RequestId = %s, want %s", name, p, want)
		}
	}
	re := regexp.MustCompile(want)
	for _, id := range []string{"req-7f3a9c30", logging.NewRequestID(), "a", strings.Repeat("x", 128), "", strings.Repeat("x", 129), "has space", "line\nbreak", "slash/", "ümlaut"} {
		if re.MatchString(id) != logging.ValidRequestID(id) {
			t.Errorf("pattern and logging.ValidRequestID disagree on %q", id)
		}
	}
}

// TestProblemTypesAreShared covers ADR-0005 decision 10: every REST contract
// constrains problem types to the URN form that internal/platform/problem
// produces.
func TestProblemTypesAreShared(t *testing.T) {
	var want string
	for _, name := range openAPIDocs {
		p := dig(t, loadYAMLDoc(t, name), "components", "schemas", "Problem", "properties", "type", "pattern").(string)
		if want == "" {
			want = p
		}
		if p != want {
			t.Errorf("%s Problem.type pattern = %s, want %s", name, p, want)
		}
	}
	re := regexp.MustCompile(want)
	for _, k := range []problem.Kind{
		problem.KindInvalidArgument, problem.KindUnauthenticated, problem.KindPermissionDenied, problem.KindNotFound,
		problem.KindConflict, problem.KindPreconditionFailed, problem.KindTooManyRequests, problem.KindUnavailable,
		problem.KindDeadlineExceeded, problem.KindNotImplemented, problem.KindInternal,
	} {
		if typ := problem.TypeBase + k.TypeName(); !re.MatchString(typ) {
			t.Errorf("problem type %s does not match %s", typ, want)
		}
	}
}

// TestReasonEnumsAreShared covers FR-AUD-01 and FR-ACC-04: the Edge API
// enums and the audit, portal and admin enums list the same values, so no
// component can emit a reason another one cannot represent.
func TestReasonEnumsAreShared(t *testing.T) {
	files := loadProtoFiles(t)
	audit := loadJSONDoc(t, "audit-event.json")

	revocation := protoEnumNames(t, files, "zeroray.edge.v1.RevocationReason", "REVOCATION_REASON_")
	sameSet(t, "RevocationReason vs audit revocation_reason", revocation, stringList(t, dig(t, audit, "$defs", "revocation_reason", "enum")))

	deny := protoEnumNames(t, files, "zeroray.edge.v1.DenyReason", "DENY_REASON_")
	sameSet(t, "DenyReason vs audit deny_reason", deny, stringList(t, dig(t, audit, "$defs", "deny_reason", "enum")))
	portal := dig(t, loadYAMLDoc(t, "portal.yaml"), "components", "schemas", "AccessProblem", "allOf").([]any)
	sameSet(t, "DenyReason vs portal AccessProblem.reason", deny, stringList(t, dig(t, portal[1], "properties", "reason", "enum")))
	admin := stringList(t, dig(t, loadYAMLDoc(t, "admin.yaml"), "components", "schemas", "EvaluationResult", "properties", "reason", "enum"))
	sameSet(t, "DenyReason plus allowed vs admin EvaluationResult.reason", append(slices.Clone(deny), "allowed"), admin)

	closeReasons := protoEnumNames(t, files, "zeroray.edge.v1.RecordingCloseReason", "RECORDING_CLOSE_REASON_")
	sameSet(t, "RecordingCloseReason vs audit session_end_reason", closeReasons, stringList(t, dig(t, audit, "$defs", "session_end_reason", "enum")))
	sameSet(t, "RecordingCloseReason vs IF-7 close code table", closeReasons, closeCodeTableReasons(t))

	var denied []any
	for _, prm := range dig(t, loadYAMLDoc(t, "portal.yaml"), "paths", "/.zeroray/denied", "get", "parameters").([]any) {
		if dig(t, prm, "name") == "reason" {
			denied = dig(t, prm, "schema", "enum").([]any)
		}
	}
	sameSet(t, "DenyReason vs portal /.zeroray/denied reason", deny, stringList(t, denied))

	// Every IF-5 rejection code has a StreamRejectCode of the same name.
	reject := protoEnumNames(t, files, "zeroray.tunnel.v1.StreamRejectCode", "STREAM_REJECT_CODE_")
	for code := range grantRejects {
		if !slices.Contains(reject, code) {
			t.Errorf("IF-5 rejection code %s has no StreamRejectCode", code)
		}
	}
}

// closeCodeTableReasons returns the audit session_end reasons named in the
// close code table of api/spec/remote-channel.md section 5 (IF-7).
func closeCodeTableReasons(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("spec", "remote-channel.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	start := strings.Index(text, "| Code | Name | Sent when | Audit `session_end` reason |")
	if start < 0 {
		t.Fatal("close code table not found in remote-channel.md")
	}
	code := regexp.MustCompile("^\\| `[0-9]{4}` \\|")
	tick := regexp.MustCompile("`([a-z_]+)`")
	seen := map[string]bool{}
	rows := 0
	for _, line := range strings.Split(text[start:], "\n")[2:] {
		if !strings.HasPrefix(line, "|") {
			break
		}
		if !code.MatchString(line) {
			t.Fatalf("unexpected close code row: %s", line)
		}
		rows++
		cells := strings.Split(line, "|")
		for _, m := range tick.FindAllStringSubmatch(cells[len(cells)-2], -1) {
			seen[m[1]] = true
		}
	}
	if rows == 0 {
		t.Fatal("close code table is empty")
	}
	var out []string
	for r := range seen {
		out = append(out, r)
	}
	return out
}

// TestIssueSubjectIsAResource covers ADR-0005 decision 8 for the dashboard
// issues (IF-1): an issue subject names a resource by its ResourceId and a
// type from the IF-8 audit target types.
func TestIssueSubjectIsAResource(t *testing.T) {
	subject := dig(t, loadYAMLDoc(t, "admin.yaml"), "components", "schemas", "Issue", "properties", "subject", "properties")
	if ref := dig(t, subject, "id", "$ref"); ref != "#/components/schemas/ResourceId" {
		t.Errorf("Issue.subject.id = %v, want a ResourceId reference", ref)
	}
	targets := stringList(t, dig(t, loadJSONDoc(t, "audit-event.json"), "$defs", "target", "properties", "type", "enum"))
	for _, typ := range stringList(t, dig(t, subject, "type", "enum")) {
		if !slices.Contains(targets, typ) || slices.Contains([]string{"setting", "grant_key", "audit_log"}, typ) {
			t.Errorf("Issue.subject.type %s is not an audit target type with a resource ID", typ)
		}
	}
}

// TestAdminSchemasAcceptTheJSONSchemaExamples keeps the inline PolicyDocument
// and AuditEvent schemas of admin.yaml compatible with the authoritative
// JSON Schemas (api/schema/policy.json, api/schema/audit-event.json): every
// valid example of the JSON Schema must also validate against the Admin API
// schema. The Admin API schemas stay inline because oapi-codegen cannot
// resolve JSON Schema $defs (ADR-0007).
//
//reqtrace:ignore
func TestAdminSchemasAcceptTheJSONSchemaExamples(t *testing.T) {
	doc := loadModel(t, "openapi/admin.yaml")
	for schemaName, dir := range map[string]string{"PolicyDocument": "policy", "AuditEvent": "audit-event"} {
		sp, ok := doc.Components.Schemas.Get(schemaName)
		if !ok {
			t.Fatalf("admin.yaml has no schema %s", schemaName)
		}
		s, err := compileMediaSchema(sp, "admin-"+schemaName+".json")
		if err != nil {
			t.Fatalf("%s: %v", schemaName, err)
		}
		files, err := filepath.Glob(filepath.Join("schema", "examples", dir, "*.json"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no examples in schema/examples/%s: %v", dir, err)
		}
		checked := 0
		for _, f := range files {
			if strings.HasPrefix(filepath.Base(f), "invalid-") {
				continue
			}
			data, err := os.ReadFile(f) //nolint:gosec // test reads its own fixtures
			if err != nil {
				t.Fatal(err)
			}
			inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
			if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			if err := s.Validate(inst); err != nil {
				t.Errorf("%s is valid under the JSON Schema but not under admin.yaml %s: %v", f, schemaName, err)
			}
			checked++
		}
		if checked == 0 {
			t.Errorf("no valid examples for %s", schemaName)
		}
	}
}
