package crdgen_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/zerorayhq/zeroray/internal/contracts/crdgen"
)

// openAPI is admin.yaml read as plain maps, independently of the generator.
type openAPI map[string]any

func loadOpenAPI(t *testing.T) openAPI {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, crdgen.AdminAPIFile))
	if err != nil {
		t.Fatal(err)
	}
	// Decode into a plain map: yaml would give nested maps the named type.
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return openAPI(doc)
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func (d openAPI) ref(ref string) map[string]any {
	var cur any = map[string]any(d)
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		cur = asMap(cur)[part]
	}
	return asMap(cur)
}

// deref follows $ref and, for a nullable oneOf, the non-null alternative.
func (d openAPI) deref(s map[string]any) map[string]any {
	for {
		if r, ok := s["$ref"].(string); ok {
			s = d.ref(r)
			continue
		}
		if alts, ok := s["oneOf"].([]any); ok {
			for _, a := range alts {
				if asMap(a)["type"] != "null" {
					s = asMap(a)
				}
			}
			continue
		}
		return s
	}
}

type mutableOp struct {
	id, method, path, resource string
}

// mutableOperations returns every operation with a required If-Match header:
// the mutable resources of ADR-0085 decision 5.
func (d openAPI) mutableOperations() []mutableOp {
	var out []mutableOp
	for p, item := range asMap(d["paths"]) {
		for method, op := range asMap(item) {
			params, _ := asMap(op)["parameters"].([]any)
			for _, prm := range params {
				pm := asMap(prm)
				if r, ok := pm["$ref"].(string); ok {
					pm = d.ref(r)
				}
				if pm["in"] == "header" && pm["name"] == "If-Match" && pm["required"] == true {
					seg := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 2)[0]
					seg, _, _ = strings.Cut(seg, ":")
					out = append(out, mutableOp{
						id: asMap(op)["operationId"].(string), method: method, path: p, resource: "/" + seg,
					})
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

// crdSpec returns the spec schema of a kind from its generated manifest.
func crdSpec(t *testing.T, cfg *crdgen.Config, k crdgen.Kind) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, crdgen.CRDFile(cfg.Group, k.Plural)))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	versions, _ := asMap(m["spec"])["versions"].([]any)
	if len(versions) != 1 {
		t.Fatalf("%s: want one version", k.Kind)
	}
	root := asMap(asMap(asMap(versions[0])["schema"])["openAPIV3Schema"])
	return asMap(asMap(root["properties"])["spec"])
}

func schemaPath(s map[string]any, path string) map[string]any {
	for _, part := range strings.Split(path, ".") {
		s = asMap(asMap(s["properties"])[part])
		if s == nil {
			return nil
		}
	}
	return s
}

// coverageProblems lists every way in which coverage.yaml and the generated
// CRDs fail to account for Admin API v1 (ADR-0085 decision 5).
func coverageProblems(t *testing.T, cfg *crdgen.Config, doc openAPI) []string {
	t.Helper()
	var problems []string
	ops := doc.mutableOperations()
	byID := map[string]mutableOp{}
	excluded := map[string]bool{}
	for _, e := range cfg.Exclusions {
		excluded[e.Resource] = true
		if strings.TrimSpace(e.Reason) == "" {
			problems = append(problems, "exclusion "+e.Resource+" has no reason")
		}
	}
	for _, op := range ops {
		byID[op.id] = op
		covered := slices.ContainsFunc(cfg.Kinds, func(k crdgen.Kind) bool {
			return k.Resource == op.resource && slices.Contains(k.Operations, op.id)
		})
		if !covered && !excluded[op.resource] {
			problems = append(problems, fmt.Sprintf("mutable operation %s (%s %s) has neither a kind nor an exclusion",
				op.id, strings.ToUpper(op.method), op.path))
		}
	}
	for _, e := range cfg.Exclusions {
		if !slices.ContainsFunc(ops, func(op mutableOp) bool { return op.resource == e.Resource }) {
			problems = append(problems, "exclusion "+e.Resource+" names no mutable resource")
		}
	}
	for _, k := range cfg.Kinds {
		for _, id := range k.Operations {
			op, ok := byID[id]
			switch {
			case !ok:
				problems = append(problems, fmt.Sprintf("kind %s: %s is not a mutable operation", k.Kind, id))
			case op.resource != k.Resource:
				problems = append(problems, fmt.Sprintf("kind %s: %s belongs to %s, not %s", k.Kind, id, op.resource, k.Resource))
			}
		}
		post := asMap(asMap(asMap(doc["paths"])[k.Resource])["post"])
		body := asMap(asMap(asMap(asMap(post["requestBody"])["content"])["application/json"])["schema"])
		if body["$ref"] != "#/components/schemas/"+k.CreateSchema {
			problems = append(problems, fmt.Sprintf("kind %s: POST %s does not take %s; a kind needs a resource", k.Kind, k.Resource, k.CreateSchema))
			continue
		}
		problems = append(problems, memberProblems(t, cfg, k, doc)...)
	}
	return problems
}

// memberProblems checks that every member of the create schema is in the
// spec or left out by a rule of ADR-0085 decision 4, and that the spec has no
// member that is neither from the API nor an operator member.
func memberProblems(t *testing.T, cfg *crdgen.Config, k crdgen.Kind, doc openAPI) []string {
	t.Helper()
	var problems []string
	spec := crdSpec(t, cfg, k)
	refs := map[string]string{}
	for _, r := range k.References {
		refs[r.Member] = r.Field
	}
	excluded := map[string]bool{"managed_by": true}
	for _, e := range k.MemberExclusions {
		excluded[e.Member] = true
	}
	var rules []string
	validations, _ := asMap(asMap(spec["properties"])["valuesFrom"])["x-kubernetes-validations"].([]any)
	for _, v := range validations {
		rules = append(rules, asMap(v)["rule"].(string))
	}
	valuesFromRules := strings.Join(rules, "\n")

	var walk func(s map[string]any, path string)
	walk = func(s map[string]any, path string) {
		for name, raw := range asMap(s["properties"]) {
			p := name
			if path != "" {
				p = path + "." + name
			}
			m := doc.deref(asMap(raw))
			rawMap := asMap(raw)
			writeOnly := m["writeOnly"] == true || rawMap["writeOnly"] == true
			inSpec := schemaPath(spec, p) != nil
			switch {
			case excluded[p]:
				if inSpec {
					problems = append(problems, fmt.Sprintf("kind %s: %s is excluded but in the spec", k.Kind, p))
				}
			case refs[p] != "":
				if inSpec || schemaPath(spec, refs[p]) == nil {
					problems = append(problems, fmt.Sprintf("kind %s: %s must be replaced by %s", k.Kind, p, refs[p]))
				}
			case writeOnly:
				if inSpec || !strings.Contains(valuesFromRules, "'"+p+"'") {
					problems = append(problems, fmt.Sprintf("kind %s: write-only %s must come only from valuesFrom", k.Kind, p))
				}
			case !inSpec:
				problems = append(problems, fmt.Sprintf("kind %s: create member %s is neither in the spec nor excluded by a rule", k.Kind, p))
			case m["type"] == "object" && !slices.Contains(k.PreserveUnknown, p):
				walk(m, p)
			}
		}
	}
	create := doc.ref("#/components/schemas/" + k.CreateSchema)
	walk(create, "")

	operator := map[string]bool{"valuesFrom": true}
	for _, r := range k.References {
		operator[r.Field] = true
	}
	for _, m := range k.OperatorMembers {
		operator[m.Field] = true
	}
	for name := range asMap(spec["properties"]) {
		if _, inAPI := asMap(create["properties"])[name]; !inAPI && !operator[name] {
			problems = append(problems, fmt.Sprintf("kind %s: spec member %s is neither an API nor an operator member", k.Kind, name))
		}
	}
	return problems
}

func loadCoverage(t *testing.T) *crdgen.Config {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, crdgen.CoverageFile))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := crdgen.ParseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// TestCoverage is the CRD counterpart of the provider's TestAdminAPICoverage
// (ADR-0085 decision 5, FR-ADM-08): every mutable Admin API resource has a
// kind or an exclusion with a reason, every kind has a resource, and every
// create schema member is in the spec or left out by a rule of decision 4.
func TestCoverage(t *testing.T) {
	cfg, doc := loadCoverage(t), loadOpenAPI(t)
	for _, p := range coverageProblems(t, cfg, doc) {
		t.Error(p)
	}
}

// TestCoverageDetectsGaps checks that the coverage test notices what ADR-0085
// decision 5 names: a new mutable resource, a kind without a resource and an
// unaccounted operation (FR-ADM-08).
func TestCoverageDetectsGaps(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(cfg *crdgen.Config)
		want   string
	}{
		{"new mutable resource", func(cfg *crdgen.Config) {
			cfg.Exclusions = slices.DeleteFunc(cfg.Exclusions, func(e crdgen.Exclusion) bool { return e.Resource == "/webhook-endpoints" })
		}, "mutable operation updateWebhookEndpoint (PATCH /webhook-endpoints/{id}) has neither a kind nor an exclusion"},
		{"operation not used by the kind", func(cfg *crdgen.Config) {
			cfg.Kinds[0].Operations = slices.DeleteFunc(cfg.Kinds[0].Operations, func(id string) bool { return id == "assignApplicationPolicy" })
		}, "mutable operation assignApplicationPolicy"},
		{"kind without a resource", func(cfg *crdgen.Config) {
			cfg.Kinds[0].Resource = "/gadgets"
		}, "kind Application: POST /gadgets does not take ApplicationCreate"},
		{"operation of another resource", func(cfg *crdgen.Config) {
			cfg.Kinds[0].Operations = append(cfg.Kinds[0].Operations, "updatePolicy")
		}, "kind Application: updatePolicy belongs to /policies"},
		{"exclusion without a reason", func(cfg *crdgen.Config) { cfg.Exclusions[0].Reason = " " }, "has no reason"},
		{"stale exclusion", func(cfg *crdgen.Config) {
			cfg.Exclusions = append(cfg.Exclusions, crdgen.Exclusion{Resource: "/gadgets", Reason: "x"})
		}, "exclusion /gadgets names no mutable resource"},
		{"create member missing from the spec", func(cfg *crdgen.Config) {
			cfg.Kinds[0].MemberExclusions = nil
			cfg.Kinds[0].References = nil
		}, "kind Application: create member ray_group_id is neither in the spec nor excluded by a rule"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, doc := loadCoverage(t), loadOpenAPI(t)
			tc.mutate(cfg)
			problems := strings.Join(coverageProblems(t, cfg, doc), "\n")
			if !strings.Contains(problems, tc.want) {
				t.Fatalf("want a problem containing %q, got:\n%s", tc.want, problems)
			}
		})
	}
}
