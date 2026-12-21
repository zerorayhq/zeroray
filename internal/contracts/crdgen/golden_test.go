package crdgen_test

import (
	"bytes"
	"flag"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/zerorayhq/zeroray/internal/contracts/crdgen"
)

var update = flag.Bool("update", false, "rewrite the golden files of TestGoldenRules")

const rulesDir = "testdata/rules"

func generateRules(t *testing.T, admin, coverage string) (*crdgen.Result, error) {
	t.Helper()
	cfg, err := crdgen.ParseConfig([]byte(coverage))
	if err != nil {
		return nil, err
	}
	doc, err := crdgen.ParseDocument([]byte(admin))
	if err != nil {
		return nil, err
	}
	return crdgen.Generate(cfg, doc)
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// goldenName maps a generated path to its golden file; Go sources get a
// .golden suffix so that no tool treats them as code.
func goldenName(p string) string {
	name := path.Base(p)
	if strings.HasSuffix(name, ".go") {
		name += ".golden"
	}
	return filepath.Join(rulesDir, "golden", name)
}

// TestGoldenRules generates testdata/rules/admin.yaml, a resource that
// exercises every conversion rule of ADR-0085 decision 4, and compares the
// manifests and Go types with the golden files (FR-ADM-08). Run with
// -update after an intended change and review the diff.
func TestGoldenRules(t *testing.T) {
	res, err := generateRules(t, readFile(t, filepath.Join(rulesDir, "admin.yaml")), readFile(t, filepath.Join(rulesDir, "coverage.yaml")))
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.MkdirAll(filepath.Join(rulesDir, "golden"), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range res.Files {
		g := goldenName(name)
		if *update {
			if err := os.WriteFile(g, data, 0o600); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(g)
		if err != nil {
			t.Fatalf("%s: %v (run go test -run TestGoldenRules -update)", name, err)
		}
		if !bytes.Equal(data, want) {
			t.Errorf("%s differs from %s (run go test -run TestGoldenRules -update and review the diff)", name, g)
		}
	}

	full := string(res.Files["api/crd/example.test_widgets.yaml"])
	crd, _, _ := strings.Cut(full, "\n            status:")
	var rules []string
	for _, v := range res.Models[0].Spec.Validations {
		rules = append(rules, v.Rule)
	}
	for _, v := range res.Models[0].Spec.Property("valuesFrom").Validations {
		rules = append(rules, v.Rule)
	}
	cel := strings.Join(rules, "\n")
	types := strings.Join(strings.Fields(string(res.Files[crdgen.GoDir+"/types.gen.go"])), " ")
	reg := string(res.Files[crdgen.GoDir+"/register.gen.go"])
	checks := []struct {
		rule, in, want string
		absent         bool
	}{
		{"const becomes a one-value enum in nested members", crd, "enum:\n                        - doc/v1", false},
		{"const becomes a one-value enum at the top level", crd, "kind:\n                  type: string\n                  enum:\n                    - widget/v1", false},
		{"type [T, null] becomes nullable", crd, "size:\n                  type: integer\n                  nullable: true", false},
		{"oneOf with null becomes nullable", crd, "parent:\n                  description: Nullable through oneOf.\n                  type: string\n                  nullable: true", false},
		{"$ref is inlined with its constraints", crd, "name:\n                  description: 'A shared label schema, inlined where referenced. Absent: the name of the custom resource.'\n                  type: string\n                  maxLength: 63", false},
		{"a sibling description replaces the referenced one", crd, "label:\n                  description: A sibling description replaces the referenced one.", false},
		{"ambiguous enum values are quoted", crd, "- \"on\"\n                    - \"off\"\n                    - \"yes\"", false},
		{"default is not copied", crd, "default:", true},
		{"additionalProperties false is dropped", crd, "additionalProperties: false", true},
		{"write-only members are removed", crd, "secret:", true},
		{"nested write-only members are removed", crd, "token:", true},
		{"write-only nullable oneOf members are removed", crd, "pin:", true},
		{"write-only $ref in a nullable oneOf is removed", crd, "passcode:", true},
		{"ID references are replaced", crd, "owner_id", true},
		{"the Ref member replaces the ID reference", crd, "ownerRef:", false},
		{"managed_by is left out", crd, "managed_by", true},
		{"excluded members are left out", crd, "note:", true},
		{"preserve_unknown members keep unknown fields", crd, "document:\n                  description: Kept as it is and validated by the API.\n                  type: object", false},
		{"objects without members keep unknown fields", crd, "settings:\n                  description: Has no declared members, so it keeps whatever it holds.\n                  type: object\n                  x-kubernetes-preserve-unknown-fields: true", false},
		{"objects whose members are all write-only are pruned (nullable type)", crd, "creds:\n                  description: All members are write-only, so nothing set inline is kept.\n                  type: object\n                  nullable: true\n                  x-kubernetes-validations:", false},
		{"objects whose members are all write-only are pruned (nullable oneOf $ref)", crd, "vault:\n                  description: All members of the referenced object are write-only.\n                  type: object\n                  nullable: true\n                  x-kubernetes-validations:", false},
		{"maps keep their value schema", crd, "labels:\n                  type: object\n                  additionalProperties:\n                    type: string", false},
		{"valuesFrom lists the allowed paths", cel, "self.all(k, k in ['label', 'secret', 'pin', 'passcode', 'auth.token', 'creds.key', 'vault.key'])", false},
		{"write-only paths come only from Secrets", cel, "self.all(k, !(k in ['secret', 'pin', 'passcode', 'auth.token', 'creds.key', 'vault.key']) || has(self[k].secretKeyRef))", false},
		{"a non-secret valuesFrom member is exclusive", cel, "!(has(self.valuesFrom) && 'label' in self.valuesFrom && has(self.label))", false},
		{"operator-defaulted members are optional", crd, "required:\n                - kind\n                - ownerRef", false},
		{"status members come from the read schema", full, "serial:\n                  description: Read-only member copied into the status.", false},
		{"readOnly is dropped", full, "readOnly", true},
		{"x- extensions are dropped", full, "x-go-type", true},
		{"optional API scalars are pointers", types, "Size *int64 `json:\"size,omitempty\"`", false},
		{"required API scalars are values", types, "Kind string `json:\"kind\"`", false},
		{"preserved objects are raw JSON", types, "Document *runtime.RawExtension `json:\"document,omitempty\"`", false},
		{"defaults go to the table", reg, "\"count\":        int64(3),", false},
		{"nested defaults go to the table", reg, "\"auth.enabled\": true,", false},
		{"number defaults go to the table", reg, "\"ratio\":        float64(0.5),", false},
		{"clearable members come from the update schema", reg, "var WidgetClearableMembers = []string{\n\t\"label\",\n\t\"parent\",\n\t\"size\",\n\t\"auth\",\n\t\"auth.user\",\n}", false},
		{"deprecated members say so", crd, "description: An old member. Deprecated.", false},
		{"members absent from the update schema are immutable", crd, "kind:\n                  type: string\n                  enum:\n                    - widget/v1\n                  x-kubernetes-validations:\n                    - rule: self == oldSelf\n                      message: immutable (not in WidgetUpdate)", false},
		{"optional immutable members cannot be added or removed", cel, "has(self.mode) == has(oldSelf.mode)", false},
		{"nested members absent from the update schema are immutable", crd, "enabled:\n                      type: boolean\n                      x-kubernetes-validations:\n                        - rule: self == oldSelf", false},
		{"members of the update schema stay mutable", crd, "label:\n                  description: A sibling description replaces the referenced one.\n                  type: string\n                  maxLength: 63\n                  x-kubernetes-validations", true},
		{"write-only valuesFrom paths need their parent object", cel, "!has(self.valuesFrom) || !self.valuesFrom.exists(k, k in ['auth.token']) || (has(self.auth))", false},
	}
	// Adapter kinds (ADR-0085 decision 11): a built-in spec, no status, no
	// status subresource, no condition columns, no Admin API version and no
	// tables.
	adapter := string(res.Files["api/crd/example.test_widgetparameters.yaml"])
	adapterTypes := string(res.Files[crdgen.GoDir+"/types.gen.go"])
	_, adapterType, _ := strings.Cut(adapterTypes, "type WidgetParameters struct {")
	adapterType, _, _ = strings.Cut(adapterType, "}")
	for _, c := range []struct {
		rule, in, want string
		absent         bool
	}{
		{"an adapter kind has no status", adapter, "status:", true},
		{"an adapter kind has no status subresource", adapter, "subresources", true},
		{"an adapter kind has no condition columns", adapter, "Synced", true},
		{"an adapter kind names no Admin API version", adapter, "admin-api-version", true},
		{"an adapter kind keeps its own columns", adapter, "jsonPath: .spec.statusHostname", false},
		{"an adapter kind's Go type has no Status", adapterType, "Status", true},
		{"an adapter kind is registered", reg, "&WidgetParameters{}, &WidgetParametersList{},", false},
		{"an adapter kind has no tables", reg, "WidgetParametersAPIDefaults", true},
	} {
		if strings.Contains(c.in, c.want) == c.absent {
			t.Errorf("rule %q: output contains %q: %t", c.rule, c.want, !c.absent)
		}
	}
	// An object whose declared members were all removed must not keep
	// unknown fields, or an inline secret would be stored (ADR-0085 decision 4).
	for _, m := range []string{"creds", "vault"} {
		p := res.Models[0].Spec.Property(m)
		if p == nil || p.PreserveUnknown || len(p.Properties) != 0 {
			t.Errorf("%s: want an object without properties that prunes unknown fields, got %+v", m, p)
		}
	}
	for _, c := range checks {
		if strings.Contains(c.in, c.want) == c.absent {
			if c.absent {
				t.Errorf("rule %q: output contains %q", c.rule, c.want)
			} else {
				t.Errorf("rule %q: output lacks %q", c.rule, c.want)
			}
		}
	}
}

// TestGeneratorRejects checks that the generator fails instead of guessing on
// schemas the rules do not cover (FR-ADM-08, ADR-0085 decision 4).
func TestGeneratorRejects(t *testing.T) {
	admin := readFile(t, filepath.Join(rulesDir, "admin.yaml"))
	coverage := readFile(t, filepath.Join(rulesDir, "coverage.yaml"))
	cases := []struct {
		name               string
		adminOld, adminNew string
		coverOld, coverNew string
		wantErr            string
	}{
		{name: "ID reference without a Ref member",
			coverOld: "  references:\n  - member: owner_id\n    field: ownerRef\n    type: RayGroupReference\n", coverNew: "",
			wantErr: "owner_id: ID reference needs a Ref member"},
		{name: "unsupported keyword",
			adminOld: "        ratio:\n          type: number", adminNew: "        ratio:\n          allOf: [{type: number}]\n          type: number",
			wantErr: `unsupported schema keyword "allOf"`},
		{name: "required write-only member",
			adminOld: "required: [name, owner_id, kind]", adminNew: "required: [name, owner_id, kind, secret]",
			wantErr: "secret: a required write-only member"},
		{name: "oneOf that is not nullable",
			adminOld: "          - type: 'null'\n          description: Nullable through oneOf.", adminNew: "          - type: integer\n          description: Nullable through oneOf.",
			wantErr: "parent: oneOf is supported only as <schema> or null"},
		{name: "two non-null types",
			adminOld: "type: [integer, 'null']", adminNew: "type: [integer, string]",
			wantErr: "only [T, null] is supported"},
		{name: "write-only member inside a preserved member",
			adminOld: "            schema:\n              type: string\n              const: doc/v1", adminNew: "            schema:\n              type: string\n              const: doc/v1\n            key:\n              type: string\n              writeOnly: true",
			wantErr: "document.key: a write-only member inside a preserve_unknown member"},
		{name: "values_from member that is not a string",
			coverOld: "values_from: [label]", coverNew: "values_from: [size]",
			wantErr: "values_from member size is not a string member"},
		{name: "unknown operator-defaulted member",
			coverOld: "  - member: name\n", coverNew: "  - member: title\n",
			wantErr: "operator_defaulted member title"},
		{name: "unknown status member",
			coverOld: "status_members: [serial, owner_id]", coverNew: "status_members: [serial, color]",
			wantErr: "status member color is not in Widget"},
		{name: "reference to a member that is no ID",
			coverOld: "  - member: owner_id\n", coverNew: "  - member: label\n",
			wantErr: "reference member label is not a ResourceId"},
		{name: "exclusion without a reason",
			coverOld: "exclusions: []", coverNew: "exclusions:\n- resource: /gadgets",
			wantErr: "exclusion /gadgets has no reason"},
		{name: "member exclusion without a reason",
			coverOld: "    reason: Not wanted in the spec.\n", coverNew: "",
			wantErr: "member exclusion note has no reason"},
		{name: "write-only array items",
			adminOld: "          items:\n            $ref: '#/components/schemas/Label'", adminNew: "          items:\n            $ref: '#/components/schemas/Label'\n            writeOnly: true",
			wantErr: "tags[]: a write-only schema is supported only as a member of an object"},
		{name: "write-only map values",
			adminOld: "          additionalProperties:\n            type: string", adminNew: "          additionalProperties:\n            type: string\n            writeOnly: true",
			wantErr: "labels{}: a write-only schema is supported only as a member of an object"},
		{name: "write-only member of array items",
			adminOld: "        ratio:\n", adminNew: "        hdrs:\n          type: array\n          items:\n            type: object\n            properties:\n              pw:\n                type: string\n                writeOnly: true\n        ratio:\n",
			wantErr: "hdrs[].pw: a write-only member inside an array or a map"},
		{name: "write-only member of map values",
			adminOld: "        ratio:\n", adminNew: "        hdrs:\n          type: object\n          additionalProperties:\n            type: object\n            properties:\n              pw:\n                oneOf: [{$ref: '#/components/schemas/Secret'}, {type: 'null'}]\n        ratio:\n",
			wantErr: "hdrs{}.pw: a write-only member inside an array or a map"},
		{name: "write-only member that is not a string",
			adminOld: "        key:\n          type: string\n          writeOnly: True", adminNew: "        key:\n          type: integer\n          writeOnly: True",
			wantErr: "vault.key: a write-only member that is not a string"},
		{name: "nested write-only member that is not a string",
			adminOld: "            token:\n              type: string", adminNew: "            token:\n              type: object",
			wantErr: "auth.token: a write-only member that is not a string"},
		{name: "writeOnly that is not a boolean",
			adminOld: "        secret:\n          type: string\n          writeOnly: true", adminNew: "        secret:\n          type: string\n          writeOnly: 'true'",
			wantErr: "secret: writeOnly: not a boolean"},
		{name: "write-only member of an object open to unknown fields",
			adminOld: "        auth:\n          type: object\n          additionalProperties: false", adminNew: "        auth:\n          type: object\n          additionalProperties: true",
			wantErr: "auth: an object with additionalProperties true cannot have write-only or excluded members"},
		{name: "nullable member with a default",
			adminOld: "          minimum: 1\n          maximum: 10\n", adminNew: "          minimum: 1\n          maximum: 10\n          default: 3\n",
			wantErr: "size: a nullable member with a default"},
		{name: "nullable oneOf member with a default",
			adminOld: "          description: Nullable through oneOf.", adminNew: "          description: Nullable through oneOf.\n          default: x",
			wantErr: "parent: a nullable member with a default"},
		{name: "values_from on a Cluster-scoped kind",
			coverOld: "scope: Namespaced", coverNew: "scope: Cluster",
			wantErr: "a Cluster-scoped kind cannot have values_from or write-only members"},
		{name: "Ref member that is not camelCase Ref",
			coverOld: "field: ownerRef", coverNew: "field: owner_ref",
			wantErr: "must be camelCase and end in Ref"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, c := admin, coverage
			if tc.adminOld != "" {
				if !strings.Contains(a, tc.adminOld) {
					t.Fatalf("test input lacks %q", tc.adminOld)
				}
				a = strings.Replace(a, tc.adminOld, tc.adminNew, 1)
			}
			if tc.coverOld != "" {
				if !strings.Contains(c, tc.coverOld) {
					t.Fatalf("test input lacks %q", tc.coverOld)
				}
				c = strings.Replace(c, tc.coverOld, tc.coverNew, 1)
			}
			_, err := generateRules(t, a, c)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want an error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

// TestGeneratedFilesAreCurrent fails when api/crd or the Go types differ from
// what make generate writes, the same check as make check-generated
// (FR-ADM-08, ADR-0085 decision 4).
func TestGeneratedFilesAreCurrent(t *testing.T) {
	_, _, res, err := crdgen.Load(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range res.Files {
		got, err := os.ReadFile(filepath.Join(repoRoot, name))
		if err != nil {
			t.Errorf("%s: %v (run make generate)", name, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is stale (run make generate)", name)
		}
	}
	var onDisk []string
	for _, pattern := range []string{crdgen.CRDDir + "/zeroray.io_*.yaml", crdgen.GoDir + "/*.gen.go"} {
		m, err := filepath.Glob(filepath.Join(repoRoot, pattern))
		if err != nil {
			t.Fatal(err)
		}
		onDisk = append(onDisk, m...)
	}
	sort.Strings(onDisk)
	for _, p := range onDisk {
		rel, err := filepath.Rel(repoRoot, p)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := res.Files[filepath.ToSlash(rel)]; !ok {
			t.Errorf("%s is not generated any more (run make generate)", rel)
		}
	}
}
