package crdgen_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	crdvalidation "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/validation"
	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/defaulting"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/pruning"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"sigs.k8s.io/yaml"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
	"github.com/zerorayhq/zeroray/internal/contracts/crdgen"
)

const repoRoot = "../../.."

// adapterKinds have no Admin API resource and no status (ADR-0085 decision 11).
var adapterKinds = map[string]bool{"ZeroRayIngressParameters": true}

// crd is a generated CRD in the API server's internal form.
type crd struct {
	file       string
	v1         *apiextensionsv1.CustomResourceDefinition
	internal   *apiextensions.CustomResourceDefinition
	structural *structuralschema.Structural
}

func loadCRDs(t *testing.T) map[string]*crd {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(repoRoot, crdgen.CRDDir, "zeroray.io_*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no CRD manifests in %s: %v", crdgen.CRDDir, err)
	}
	out := map[string]*crd{}
	for _, f := range files {
		c := loadCRD(t, f)
		out[c.v1.Spec.Names.Kind] = c
	}
	return out
}

func loadCRD(t *testing.T, f string) *crd {
	t.Helper()
	data, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	v1 := &apiextensionsv1.CustomResourceDefinition{}
	if err := yaml.UnmarshalStrict(data, v1); err != nil {
		t.Fatalf("%s: %v", f, err)
	}
	// The API server defaults a v1 object before it converts and validates it.
	apiextensionsv1.SetObjectDefaults_CustomResourceDefinition(v1)
	internal := &apiextensions.CustomResourceDefinition{}
	if err := apiextensionsv1.Convert_v1_CustomResourceDefinition_To_apiextensions_CustomResourceDefinition(v1, internal, nil); err != nil {
		t.Fatalf("%s: convert: %v", f, err)
	}
	// The internal form moves a schema that all versions share to
	// spec.validation.
	if len(internal.Spec.Versions) != 1 || internal.Spec.Validation == nil {
		t.Fatalf("%s: want exactly one version with a schema", f)
	}
	s, err := structuralschema.NewStructural(internal.Spec.Validation.OpenAPIV3Schema)
	if err != nil {
		t.Fatalf("%s: structural: %v", f, err)
	}
	return &crd{file: f, v1: v1, internal: internal, structural: s}
}

// validateCRD runs the API server's validation of a CustomResourceDefinition.
func validateCRD(t *testing.T, c *crd) {
	t.Helper()
	if errs := crdvalidation.ValidateCustomResourceDefinition(context.Background(), c.internal); len(errs) > 0 {
		t.Fatalf("%s is not a valid CRD:\n%v", c.file, errs.ToAggregate())
	}
	if errs := structuralschema.ValidateStructural(nil, c.structural); len(errs) > 0 {
		t.Fatalf("%s is not structural:\n%v", c.file, errs.ToAggregate())
	}
}

// TestCRDsPassAPIServerValidation runs the API server's own validation of
// CustomResourceDefinitions on every generated manifest: structural schema
// rules, pruning and defaulting constraints, x-kubernetes extensions, CEL
// compilation and cost limits, printer columns (FR-ADM-08, ADR-0085 decision 4).
func TestCRDsPassAPIServerValidation(t *testing.T) {
	crds := loadCRDs(t)
	for kind, c := range crds {
		t.Run(kind, func(t *testing.T) {
			validateCRD(t, c)
			v := c.v1.Spec.Versions[0]
			if c.v1.Spec.Group != v1alpha1.Group || v.Name != v1alpha1.Version || !v.Served || !v.Storage {
				t.Errorf("%s: want served and stored %s/%s", c.file, v1alpha1.Group, v1alpha1.Version)
			}
			if adapterKinds[kind] {
				// Parameters of the Ingress adapter: no Admin API resource,
				// so no status (ADR-0085 decision 11).
				if v.Subresources != nil {
					t.Errorf("%s: an adapter kind has no subresources", c.file)
				}
				if _, ok := c.structural.Properties["status"]; ok {
					t.Errorf("%s: an adapter kind has no status", c.file)
				}
				return
			}
			if v.Subresources == nil || v.Subresources.Status == nil {
				t.Errorf("%s: want the status subresource (ADR-0085 decision 6)", c.file)
			}
			status := c.structural.Properties["status"]
			for _, m := range []string{"id", "etag", "observedGeneration", "lastSyncTime", "conditions"} {
				if _, ok := status.Properties[m]; !ok {
					t.Errorf("%s: status has no %s (ADR-0085 decision 6)", c.file, m)
				}
			}
		})
	}
	for _, k := range []string{"Application", "AccessPolicy", "ClusterAccessPolicy", "RayGroup", "ZeroRayIngressParameters"} {
		if crds[k] == nil {
			t.Errorf("no CRD for kind %s (ADR-0085 decisions 3 and 11)", k)
		}
	}
	for _, k := range []string{"ClusterAccessPolicy", "ZeroRayIngressParameters"} {
		if s := crds[k]; s != nil && s.v1.Spec.Scope != apiextensionsv1.ClusterScoped {
			t.Errorf("%s must be cluster-scoped", k)
		}
	}
	// The golden CRD of testdata/rules exercises every conversion rule, so
	// the API server must accept it too.
	t.Run("golden", func(t *testing.T) {
		c := loadCRD(t, filepath.Join(rulesDir, "golden", "example.test_widgets.yaml"))
		validateCRD(t, c)
		// An object whose members are all write-only prunes what is set
		// inline, so no secret is stored (ADR-0085 decision 4).
		obj := map[string]any{
			"apiVersion": "example.test/v1alpha1", "kind": "Widget",
			"metadata": map[string]any{"name": "w", "namespace": "ns"},
			"spec": map[string]any{
				"kind":     "widget/v1",
				"ownerRef": map[string]any{"name": "g"},
				"creds":    map[string]any{"key": "inline-secret"},
				"vault":    map[string]any{"key": "inline-secret"},
			},
		}
		errs, stored := admit(t, c, obj)
		if len(errs) > 0 {
			t.Fatalf("not admitted: %v", errs)
		}
		spec := stored["spec"].(map[string]any)
		for _, m := range []string{"creds", "vault"} {
			if v, _ := spec[m].(map[string]any); len(v) != 0 {
				t.Errorf("spec.%s keeps %v after pruning, want {}", m, v)
			}
		}
	})
}

// admit runs what the API server does with a custom resource on create:
// prune, default, validate the schema and the CEL rules. It returns the
// errors and the object as stored.
func admit(t *testing.T, c *crd, obj map[string]any) ([]string, map[string]any) {
	t.Helper()
	return admitUpdate(t, c, obj, nil)
}

// admitUpdate is admit for an update from old (nil for a create), so that
// transition rules (oldSelf) run.
func admitUpdate(t *testing.T, c *crd, obj, old map[string]any) ([]string, map[string]any) {
	t.Helper()
	pruning.Prune(obj, c.structural, true)
	defaulting.Default(obj, c.structural)
	validator, _, err := validation.NewSchemaValidator(c.internal.Spec.Validation.OpenAPIV3Schema)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range validation.ValidateCustomResource(nil, obj, validator) {
		out = append(out, e.Error())
	}
	celErrs, _ := cel.NewValidator(c.structural, true, celconfig.PerCallLimit).
		Validate(context.Background(), nil, c.structural, obj, oldObject(old), celconfig.RuntimeCELCostBudget)
	for _, e := range celErrs {
		out = append(out, e.Error())
	}
	return out, obj
}

// oldObject keeps a nil map a nil interface, which the CEL validator treats
// as a create.
func oldObject(old map[string]any) any {
	if old == nil {
		return nil
	}
	return old
}

func readExample(t *testing.T, name string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, crdgen.CRDDir, "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := yaml.Unmarshal(data, &obj); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return obj
}

func clone(t *testing.T, v map[string]any) map[string]any {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestExamplesAreAdmitted checks every example custom resource in
// api/crd/examples: nothing is pruned, the schema and CEL rules accept it, it
// decodes strictly into the Go types, survives a deep copy, and its policy
// documents are valid zeroray.policy/v1 documents (FR-ADM-08).
func TestExamplesAreAdmitted(t *testing.T) {
	crds := loadCRDs(t)
	policy := compilePolicySchema(t)
	files, err := filepath.Glob(filepath.Join(repoRoot, crdgen.CRDDir, "examples", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range files {
		name := filepath.Base(f)
		t.Run(name, func(t *testing.T) {
			obj := readExample(t, name)
			kind, _ := obj["kind"].(string)
			c := crds[kind]
			if c == nil {
				t.Fatalf("no CRD for kind %q", kind)
			}
			seen[kind] = true
			orig := clone(t, obj)
			pruned := clone(t, obj)
			pruning.Prune(pruned, c.structural, true)
			if !reflect.DeepEqual(orig, pruned) {
				t.Fatalf("the API server would prune unknown members of %s", name)
			}
			errs, stored := admit(t, c, obj)
			if len(errs) > 0 {
				t.Fatalf("%s rejected:\n%s", name, strings.Join(errs, "\n"))
			}
			roundTripGo(t, kind, stored)
			if spec, ok := stored["spec"].(map[string]any); ok && spec["document"] != nil {
				doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(mustJSON(t, spec["document"])))
				if err != nil {
					t.Fatal(err)
				}
				if err := policy.Validate(doc); err != nil {
					t.Errorf("%s: document is not a valid zeroray.policy/v1 document: %v", name, err)
				}
			}
		})
	}
	for kind := range crds {
		if !seen[kind] {
			t.Errorf("kind %s has no example in api/crd/examples", kind)
		}
	}
}

func compilePolicySchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	path, err := filepath.Abs(filepath.Join(repoRoot, "api/schema/policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(path, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// roundTripGo decodes the stored object strictly into its Go type, deep
// copies it and checks that the copy encodes to the same JSON and shares no
// memory with the original.
func roundTripGo(t *testing.T, kind string, stored map[string]any) {
	t.Helper()
	var target any
	switch kind {
	case "Application":
		target = &v1alpha1.Application{}
	case "AccessPolicy":
		target = &v1alpha1.AccessPolicy{}
	case "ClusterAccessPolicy":
		target = &v1alpha1.ClusterAccessPolicy{}
	case "RayGroup":
		target = &v1alpha1.RayGroup{}
	case "ZeroRayIngressParameters":
		target = &v1alpha1.ZeroRayIngressParameters{}
	default:
		t.Fatalf("no Go type for %s", kind)
	}
	data := mustJSON(t, stored)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		t.Fatalf("decode into %T: %v", target, err)
	}
	copied := reflect.ValueOf(target).MethodByName("DeepCopy").Call(nil)[0].Interface()
	var a, b any
	if err := json.Unmarshal(mustJSON(t, target), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(mustJSON(t, copied), &b); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("DeepCopy of %s differs", kind)
	}
	var want any
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	// An empty status struct encodes as {}, as with every Kubernetes type.
	if m, ok := a.(map[string]any); ok && reflect.DeepEqual(m["status"], map[string]any{}) {
		delete(m, "status")
	}
	if !reflect.DeepEqual(a, want) {
		t.Errorf("%s does not survive a round trip through its Go type:\n got %s\nwant %s", kind, mustJSON(t, a), data)
	}
}

// TestRaysSchemaRules checks spec.rays of RayGroup on the API server's
// validation (FR-ADM-08, FR-CON-01, ADR-0085 decision 3.4).
func TestRaysSchemaRules(t *testing.T) {
	crds := loadCRDs(t)
	rg := crds["RayGroup"]
	cases := []struct {
		name    string
		mutate  func(rays map[string]any)
		wantErr string
	}{
		{"example accepted", func(map[string]any) {}, ""},
		{"integer quantity accepted", func(r map[string]any) {
			r["resources"] = map[string]any{"requests": map[string]any{"cpu": 1}}
		}, ""},
		{"affinity kept as it is", func(r map[string]any) {
			r["scheduling"] = map[string]any{"affinity": map[string]any{"nodeAffinity": map[string]any{}}}
		}, ""},
		{"replicas required", func(r map[string]any) { delete(r, "replicas") }, "spec.rays.replicas"},
		{"replicas not negative", func(r map[string]any) { r["replicas"] = -1 }, "spec.rays.replicas"},
		{"replicas bounded", func(r map[string]any) { r["replicas"] = 65 }, "spec.rays.replicas"},
		{"data plane URL is https", func(r map[string]any) { r["dataPlaneURL"] = "http://tunnel.example.com" }, "spec.rays.dataPlaneURL"},
		{"data plane URL has no path", func(r map[string]any) { r["dataPlaneURL"] = "https://tunnel.example.com/x" }, "spec.rays.dataPlaneURL"},
		{"quantity pattern", func(r map[string]any) { r["storage"] = map[string]any{"size": "lots"} }, "spec.rays.storage.size"},
		{"data plane CA needs a ConfigMap key", func(r map[string]any) { r["dataPlaneCA"] = map[string]any{} }, "spec.rays.dataPlaneCA.configMapKeyRef"},
		{"pull policy enum", func(r map[string]any) { r["imagePullPolicy"] = "Sometimes" }, "spec.rays.imagePullPolicy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obj := readExample(t, "raygroup-in-cluster.yaml")
			tc.mutate(obj["spec"].(map[string]any)["rays"].(map[string]any))
			errs, _ := admit(t, rg, obj)
			joined := strings.Join(errs, "\n")
			switch {
			case tc.wantErr == "" && len(errs) > 0:
				t.Fatalf("rejected:\n%s", joined)
			case tc.wantErr != "" && !strings.Contains(joined, tc.wantErr):
				t.Fatalf("want an error containing %q, got:\n%s", tc.wantErr, joined)
			}
		})
	}
}

// TestSchemaRules checks the operator members and conversion rules on the
// API server's validation of the Application CRD (FR-ADM-08, ADR-0085
// decisions 3.1 and 4).
func TestSchemaRules(t *testing.T) {
	crds := loadCRDs(t)
	app := crds["Application"]
	cases := []struct {
		name    string
		mutate  func(spec map[string]any)
		wantErr string
	}{
		{"example accepted", func(map[string]any) {}, ""},
		{"recording mode on stays a string", func(s map[string]any) {
			s["protocol"] = "rdp"
			delete(s, "http")
			delete(s, "valuesFrom")
			s["remote"] = map[string]any{"recording": map[string]any{"mode": "on"}}
		}, ""},
		{"nullable member accepts null", func(s map[string]any) {
			s["remote"] = map[string]any{"recording": map[string]any{"retention_days": nil}}
		}, ""},
		{"rayGroupRef with name and id", func(s map[string]any) {
			s["rayGroupRef"] = map[string]any{"name": "a", "id": "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a80"}
		}, "rayGroupRef"},
		{"rayGroupRef empty", func(s map[string]any) { s["rayGroupRef"] = map[string]any{} }, "rayGroupRef"},
		{"rayGroupRef missing", func(s map[string]any) { delete(s, "rayGroupRef") }, "rayGroupRef"},
		{"rayGroupRef id not a ResourceId", func(s map[string]any) {
			s["rayGroupRef"] = map[string]any{"id": "team-a"}
		}, "rayGroupRef.id"},
		{"policyRef kind unknown", func(s map[string]any) {
			s["policyRef"] = map[string]any{"kind": "Policy", "name": "x"}
		}, "policyRef.kind"},
		{"constraint copied: slug pattern", func(s map[string]any) { s["slug"] = "Not_A_Label" }, "spec.slug"},
		{"constraint copied: port maximum", func(s map[string]any) {
			s["target"] = map[string]any{"host": "a", "port": 70000}
		}, "spec.target.port"},
		{"enum copied: protocol", func(s map[string]any) { s["protocol"] = "ftp" }, "spec.protocol"},
		{"valuesFrom key not allowed", func(s map[string]any) {
			s["valuesFrom"] = map[string]any{"target.host": secretRef()}
		}, "valuesFrom keys must be one of"},
		{"write-only member from a ConfigMap", func(s map[string]any) {
			s["valuesFrom"] = map[string]any{"remote.credentials.password": map[string]any{
				"configMapKeyRef": map[string]any{"name": "a", "key": "b"}}}
		}, "write-only members come only from a Secret"},
		{"value source with both refs", func(s map[string]any) {
			s["valuesFrom"] = map[string]any{"remote.credentials.password": map[string]any{
				"secretKeyRef": map[string]any{"name": "a", "key": "b"}, "configMapKeyRef": map[string]any{"name": "a", "key": "b"}}}
		}, "valuesFrom"},
		{"member in spec and valuesFrom", func(s map[string]any) {
			s["http"] = map[string]any{"ca_bundle_pem": "-----BEGIN CERTIFICATE-----"}
		}, "http.ca_bundle_pem is set both in the spec and in valuesFrom"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obj := readExample(t, "application-http.yaml")
			tc.mutate(obj["spec"].(map[string]any))
			errs, _ := admit(t, app, obj)
			joined := strings.Join(errs, "\n")
			switch {
			case tc.wantErr == "" && len(errs) > 0:
				t.Fatalf("rejected:\n%s", joined)
			case tc.wantErr != "" && !strings.Contains(joined, tc.wantErr):
				t.Fatalf("want an error containing %q, got:\n%s", tc.wantErr, joined)
			}
		})
	}

	t.Run("write-only members are not in the spec", func(t *testing.T) {
		obj := readExample(t, "application-ssh.yaml")
		creds := obj["spec"].(map[string]any)["remote"].(map[string]any)["credentials"].(map[string]any)
		creds["password"] = "not-a-real-secret"
		_, stored := admit(t, app, obj)
		got := stored["spec"].(map[string]any)["remote"].(map[string]any)["credentials"].(map[string]any)
		if _, ok := got["password"]; ok {
			t.Fatal("a write-only member was kept in the spec; it must come from valuesFrom")
		}
	})
	t.Run("policyRef kind defaults to AccessPolicy", func(t *testing.T) {
		_, stored := admit(t, app, readExample(t, "application-http.yaml"))
		ref := stored["spec"].(map[string]any)["policyRef"].(map[string]any)
		if ref["kind"] != "AccessPolicy" {
			t.Fatalf("policyRef.kind = %v, want AccessPolicy", ref["kind"])
		}
	})
	t.Run("API defaults are not copied", func(t *testing.T) {
		_, stored := admit(t, app, readExample(t, "application-http.yaml"))
		spec := stored["spec"].(map[string]any)
		if _, ok := spec["enabled"]; ok {
			t.Fatal("enabled was defaulted by the CRD; absent must mean the API's default")
		}
		if v1alpha1.ApplicationAPIDefaults["enabled"] != true {
			t.Fatal("ApplicationAPIDefaults lacks enabled: true from admin.yaml")
		}
	})
	t.Run("name is optional for policy kinds", func(t *testing.T) {
		for _, f := range []string{"accesspolicy.yaml", "clusteraccesspolicy.yaml"} {
			obj := readExample(t, f)
			delete(obj["spec"].(map[string]any), "name")
			if errs, _ := admit(t, crds[obj["kind"].(string)], obj); len(errs) > 0 {
				t.Errorf("%s without name rejected: %v", f, errs)
			}
		}
	})
	t.Run("write-only valuesFrom paths need remote.credentials", func(t *testing.T) {
		obj := readExample(t, "application-ssh.yaml")
		delete(obj["spec"].(map[string]any)["remote"].(map[string]any), "credentials")
		errs, _ := admit(t, app, obj)
		if !strings.Contains(strings.Join(errs, "\n"), "need spec.remote.credentials") {
			t.Fatalf("want a rejection that names spec.remote.credentials, got %v", errs)
		}
	})
	t.Run("members absent from the update schema are immutable", func(t *testing.T) {
		for _, f := range []string{"accesspolicy.yaml", "clusteraccesspolicy.yaml"} {
			c := crds[readExample(t, f)["kind"].(string)]
			old := readExample(t, f)
			if errs, _ := admitUpdate(t, c, readExample(t, f), clone(t, old)); len(errs) > 0 {
				t.Fatalf("%s: unchanged update rejected: %v", f, errs)
			}
			changed := readExample(t, f)
			changed["spec"].(map[string]any)["description"] = "changed"
			if errs, _ := admitUpdate(t, c, changed, clone(t, old)); len(errs) > 0 {
				t.Fatalf("%s: change of a mutable member rejected: %v", f, errs)
			}
			changed = readExample(t, f)
			changed["spec"].(map[string]any)["kind"] = "sub_policy"
			errs, _ := admitUpdate(t, c, changed, clone(t, old))
			if !strings.Contains(strings.Join(errs, "\n"), "immutable (not in PolicyUpdate)") {
				t.Fatalf("%s: want spec.kind immutable, got %v", f, errs)
			}
		}
	})
	t.Run("ray group name is optional", func(t *testing.T) {
		obj := readExample(t, "raygroup.yaml")
		delete(obj["spec"].(map[string]any), "name")
		if errs, _ := admit(t, crds["RayGroup"], obj); len(errs) > 0 {
			t.Fatalf("RayGroup without name rejected: %v", errs)
		}
	})
	t.Run("policy document keeps unknown members", func(t *testing.T) {
		obj := readExample(t, "accesspolicy.yaml")
		root := obj["spec"].(map[string]any)["document"].(map[string]any)["root"].(map[string]any)
		_, stored := admit(t, crds["AccessPolicy"], obj)
		got := stored["spec"].(map[string]any)["document"].(map[string]any)["root"].(map[string]any)
		if !reflect.DeepEqual(root, got) || !slices.Contains(mapKeys(got), "idp") {
			t.Fatalf("document.root was pruned: %v", got)
		}
	})
}

func secretRef() map[string]any {
	return map[string]any{"secretKeyRef": map[string]any{"name": "a", "key": "b"}}
}

func mapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestIngressParametersSchemaRules checks ZeroRayIngressParameters on the API
// server's validation (FR-ADM-09, ADR-0085 decision 11).
func TestIngressParametersSchemaRules(t *testing.T) {
	c := loadCRDs(t)["ZeroRayIngressParameters"]
	cases := []struct {
		name    string
		mutate  func(spec map[string]any)
		wantErr string
	}{
		{"example accepted", func(map[string]any) {}, ""},
		{"empty spec accepted (admits no namespace)", func(s map[string]any) { clear(s) }, ""},
		{"RayGroup of a named namespace", func(s map[string]any) {
			s["defaultRayGroupRef"] = map[string]any{"namespace": "team-a", "name": "edge"}
		}, ""},
		{"external ray group", func(s map[string]any) {
			s["defaultRayGroupRef"] = map[string]any{"id": "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a80"}
		}, ""},
		{"name and id", func(s map[string]any) {
			s["defaultRayGroupRef"] = map[string]any{"name": "edge", "id": "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a80"}
		}, "defaultRayGroupRef"},
		{"neither name nor id", func(s map[string]any) { s["defaultRayGroupRef"] = map[string]any{} }, "defaultRayGroupRef"},
		{"namespace with id", func(s map[string]any) {
			s["defaultRayGroupRef"] = map[string]any{"namespace": "team-a", "id": "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a80"}
		}, "namespace is used only together with name"},
		{"id not a ResourceId", func(s map[string]any) { s["defaultRayGroupRef"] = map[string]any{"id": "edge"} }, "defaultRayGroupRef.id"},
		{"status host name not a DNS name", func(s map[string]any) { s["statusHostname"] = "https://access.example.com" }, "spec.statusHostname"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obj := readExample(t, "zerorayingressparameters.yaml")
			tc.mutate(obj["spec"].(map[string]any))
			errs, _ := admit(t, c, obj)
			joined := strings.Join(errs, "\n")
			switch {
			case tc.wantErr == "" && len(errs) > 0:
				t.Fatalf("rejected:\n%s", joined)
			case tc.wantErr != "" && !strings.Contains(joined, tc.wantErr):
				t.Fatalf("want an error containing %q, got:\n%s", tc.wantErr, joined)
			}
		})
	}
}
