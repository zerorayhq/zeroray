package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pb33f/libopenapi"
	highbase "github.com/pb33f/libopenapi/datamodel/high/base"
	v3 "github.com/pb33f/libopenapi/datamodel/high/v3"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The tests in this file check the REST contracts in openapi/ beyond
// structural validity (contracts_test.go): every JSON request and response
// body has at least one example, and every example validates against its
// schema. Non-JSON bodies (binary recording streams, HTML error pages) are
// exempt because JSON Schema cannot describe their content.

// adminRoles are the administration roles of section 5.9 (FR-ADM-02); Access
// Approver is priority L (FR-ADM-05, ADR-0069).
var adminRoles = []string{"System Administrator", "Policy Administrator", "Auditor", "Access Approver"}

func isJSONMedia(mt string) bool {
	mt = strings.TrimSpace(strings.SplitN(mt, ";", 2)[0])
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

// decoder is implemented by the YAML node type libopenapi uses, so the test
// does not import a specific YAML package.
type decoder interface{ Decode(v any) error }

// toJSONValue converts a decoded YAML value into the generic JSON form the
// schema validator expects (map[string]any, []any, json.Number, ...).
func toJSONValue(v any) (any, error) {
	b, err := json.Marshal(normalizeYAML(v))
	if err != nil {
		return nil, err
	}
	return jsonschema.UnmarshalJSON(bytes.NewReader(b))
}

func normalizeYAML(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = normalizeYAML(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[fmt.Sprint(k)] = normalizeYAML(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = normalizeYAML(val)
		}
		return out
	default:
		return v
	}
}

func decodeNode(n any) (any, error) {
	d, ok := n.(decoder)
	if !ok {
		return nil, fmt.Errorf("unexpected YAML node type %T", n)
	}
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	return toJSONValue(v)
}

// compileMediaSchema renders a schema with all $refs inlined and compiles it
// as JSON Schema draft 2020-12 (the OpenAPI 3.1 dialect is a superset whose
// extra keywords are annotations).
func compileMediaSchema(sp *highbase.SchemaProxy, id string) (*jsonschema.Schema, error) {
	node, err := sp.MarshalYAMLInline()
	if err != nil {
		return nil, fmt.Errorf("render schema: %w", err)
	}
	doc, err := decodeNode(node)
	if err != nil {
		return nil, fmt.Errorf("decode schema: %w", err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	if err := c.AddResource(id, doc); err != nil {
		return nil, err
	}
	return c.Compile(id)
}

type mediaBody struct {
	where string // human-readable location, for example "POST /enroll/v1/enroll response 201"
	media string
	mt    *v3.MediaType
}

func operationBodies(prefix string, item *v3.PathItem) []mediaBody {
	var out []mediaBody
	if item == nil {
		return nil
	}
	for method, op := range item.GetOperations().FromOldest() {
		loc := fmt.Sprintf("%s %s", strings.ToUpper(method), prefix)
		if op.RequestBody != nil && op.RequestBody.Content != nil {
			for media, mt := range op.RequestBody.Content.FromOldest() {
				out = append(out, mediaBody{loc + " request", media, mt})
			}
		}
		if op.Responses == nil {
			continue
		}
		add := func(code string, r *v3.Response) {
			if r == nil || r.Content == nil {
				return
			}
			for media, mt := range r.Content.FromOldest() {
				out = append(out, mediaBody{loc + " response " + code, media, mt})
			}
		}
		if op.Responses.Codes != nil {
			for code, r := range op.Responses.Codes.FromOldest() {
				add(code, r)
			}
		}
		add("default", op.Responses.Default)
	}
	return out
}

func loadModel(t *testing.T, path string) *v3.Document {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := libopenapi.NewDocument(data)
	if err != nil {
		t.Fatalf("%s: parse: %v", path, err)
	}
	m, err := doc.BuildV3Model()
	if err != nil {
		t.Fatalf("%s: build model: %v", path, err)
	}
	return &m.Model
}

func allBodies(doc *v3.Document) []mediaBody {
	var bodies []mediaBody
	if doc.Paths != nil && doc.Paths.PathItems != nil {
		for p, item := range doc.Paths.PathItems.FromOldest() {
			bodies = append(bodies, operationBodies(p, item)...)
		}
	}
	if doc.Webhooks != nil {
		for name, item := range doc.Webhooks.FromOldest() {
			bodies = append(bodies, operationBodies("webhook "+name, item)...)
		}
	}
	return bodies
}

// TestOpenAPIExamplesValidate covers the WS0 acceptance criterion that every
// contract has examples (NFR-QA-01 tooling): each JSON body must carry an
// `example` or `examples`, and each example must satisfy the body schema.
func TestOpenAPIExamplesValidate(t *testing.T) {
	files := filesWithExt(t, "openapi", ".yaml", ".yml")
	if len(files) == 0 {
		t.Skip("no OpenAPI documents yet")
	}
	for _, path := range files {
		t.Run(filepath.Base(path), func(t *testing.T) {
			doc := loadModel(t, path)
			bodies := allBodies(doc)
			if len(bodies) == 0 {
				t.Fatalf("%s: no request or response bodies found", path)
			}
			checked := 0
			for i, b := range bodies {
				if !isJSONMedia(b.media) {
					continue
				}
				if b.mt.Schema == nil {
					t.Errorf("%s (%s): JSON body without schema", b.where, b.media)
					continue
				}
				id := fmt.Sprintf("mem://%s/body/%d.json", filepath.Base(path), i)
				s, err := compileMediaSchema(b.mt.Schema, id)
				if err != nil {
					t.Errorf("%s (%s): %v", b.where, b.media, err)
					continue
				}
				examples := map[string]any{}
				if b.mt.Example != nil {
					examples["example"] = b.mt.Example
				}
				if b.mt.Examples != nil {
					for name, ex := range b.mt.Examples.FromOldest() {
						if ex == nil || ex.Value == nil {
							t.Errorf("%s (%s): example %q has no inline value", b.where, b.media, name)
							continue
						}
						examples["examples/"+name] = ex.Value
					}
				}
				if len(examples) == 0 {
					t.Errorf("%s (%s): body schema has no example", b.where, b.media)
					continue
				}
				for name, node := range examples {
					inst, err := decodeNode(node)
					if err != nil {
						t.Errorf("%s (%s) %s: %v", b.where, b.media, name, err)
						continue
					}
					if err := s.Validate(inst); err != nil {
						t.Errorf("%s (%s) %s does not match its schema: %v", b.where, b.media, name, err)
					}
					checked++
				}
			}
			t.Logf("%s: %d examples validated", path, checked)
		})
	}
}

// TestOpenAPIOperationsAreIdentified requires an operationId and a tag on
// every operation, unique per document, so generated clients and fakes have
// stable names.
func TestOpenAPIOperationsAreIdentified(t *testing.T) {
	for _, path := range filesWithExt(t, "openapi", ".yaml", ".yml") {
		t.Run(filepath.Base(path), func(t *testing.T) {
			doc := loadModel(t, path)
			seen := map[string]string{}
			check := func(where string, item *v3.PathItem) {
				for method, op := range item.GetOperations().FromOldest() {
					loc := strings.ToUpper(method) + " " + where
					if op.OperationId == "" {
						t.Errorf("%s: missing operationId", loc)
					} else if prev, dup := seen[op.OperationId]; dup {
						t.Errorf("%s: operationId %q already used by %s", loc, op.OperationId, prev)
					} else {
						seen[op.OperationId] = loc
					}
					if len(op.Tags) == 0 {
						t.Errorf("%s: missing tags", loc)
					}
				}
			}
			if doc.Paths != nil && doc.Paths.PathItems != nil {
				for p, item := range doc.Paths.PathItems.FromOldest() {
					check(p, item)
				}
			}
			if doc.Webhooks != nil {
				for name, item := range doc.Webhooks.FromOldest() {
					check("webhook "+name, item)
				}
			}
		})
	}
}

// TestAdminOperationsDeclareRoles checks that every IF-1 operation lists the
// section 5.9 roles allowed to call it (FR-ADM-02). The WS1 RBAC middleware
// is driven by these lists; an empty list is allowed only on operations that
// need no authentication (login endpoints).
func TestAdminOperationsDeclareRoles(t *testing.T) {
	path := filepath.Join("openapi", "admin.yaml")
	if _, err := os.Stat(path); err != nil {
		t.Skip("admin.yaml not present")
	}
	doc := loadModel(t, path)
	for p, item := range doc.Paths.PathItems.FromOldest() {
		for method, op := range item.GetOperations().FromOldest() {
			loc := strings.ToUpper(method) + " " + p
			node, ok := op.Extensions.Get("x-zeroray-roles")
			if !ok || node == nil {
				t.Errorf("%s: missing x-zeroray-roles", loc)
				continue
			}
			var roles []string
			if err := node.Decode(&roles); err != nil {
				t.Errorf("%s: x-zeroray-roles: %v", loc, err)
				continue
			}
			for _, r := range roles {
				if !slices.Contains(adminRoles, r) {
					t.Errorf("%s: unknown role %q", loc, r)
				}
			}
			public := op.Security != nil && len(op.Security) == 0
			if len(roles) == 0 && !public {
				t.Errorf("%s: authenticated operation allows no role", loc)
			}
			if len(roles) > 0 && public {
				t.Errorf("%s: public operation lists roles", loc)
			}
		}
	}
}

// TestWebhookSignatureVector recomputes the worked HMAC-SHA256 example in
// webhook.yaml (IF-9, FR-POL-05) so the documented signed string and the
// vector cannot drift apart.
func TestWebhookSignatureVector(t *testing.T) {
	path := filepath.Join("openapi", "webhook.yaml")
	if _, err := os.Stat(path); err != nil {
		t.Skip("webhook.yaml not present")
	}
	doc := loadModel(t, path)
	node, ok := doc.Info.Extensions.Get("x-zeroray-signature-test-vector")
	if !ok || node == nil {
		t.Fatal("info.x-zeroray-signature-test-vector missing")
	}
	var v struct {
		Secret     string `yaml:"secret"`
		Timestamp  string `yaml:"timestamp"`
		DeliveryID string `yaml:"delivery_id"`
		Body       string `yaml:"body"`
		Signature  string `yaml:"signature"`
	}
	if err := node.Decode(&v); err != nil {
		t.Fatal(err)
	}
	if v.Secret == "" || v.Timestamp == "" || v.DeliveryID == "" || v.Body == "" {
		t.Fatalf("incomplete vector: %+v", v)
	}
	mac := hmac.New(sha256.New, []byte(v.Secret))
	mac.Write([]byte("zeroray-webhook-v1\n" + v.Timestamp + "\n" + v.DeliveryID + "\n" + v.Body))
	if want := "v1=" + hex.EncodeToString(mac.Sum(nil)); v.Signature != want {
		t.Errorf("signature %q, recomputed %q", v.Signature, want)
	}
}
