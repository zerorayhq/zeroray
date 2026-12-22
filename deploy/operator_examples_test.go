package deploy_test

// Tests of the examples of the Kubernetes operator guide
// (deploy/kubernetes/operator, docs/manuals/kubernetes-operator.md, issue
// #316). deploy/ci/k3d-operator.sh applies them on k3d; these tests keep
// them parseable, consistent with what that script and the feature tour
// expect, and, with envtest, accepted by a real API server with the
// operator's CRDs.

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const examplesNS = "web-team"

// operatorExamples reads every document of deploy/kubernetes/operator/*.yaml.
func operatorExamples(t *testing.T) map[string][]object {
	t.Helper()
	dir := filepath.Join(repoRoot(t), "deploy/kubernetes/operator")
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no examples in %s: %v", dir, err)
	}
	out := map[string][]object{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		for {
			var o object
			if err := dec.Decode(&o); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				t.Fatalf("%s: %v", filepath.Base(f), err)
			}
			if o != nil {
				out[filepath.Base(f)] = append(out[filepath.Base(f)], o)
			}
		}
	}
	return out
}

// TestOperatorExamples_FR_ADM_08: every example is one object of a known
// kind in the namespace web-team (or cluster-scoped), every file is listed
// in the README, the names match those that deploy/ci/k3d-operator.sh and
// the kit hook of the feature tour use, and the sample values that the k3d
// job replaces are where it looks for them.
func TestOperatorExamples_FR_ADM_08(t *testing.T) {
	examples := operatorExamples(t)
	readme, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy/kubernetes/operator/README.md"))
	if err != nil {
		t.Fatal(err)
	}
	clusterScoped := map[string]bool{"Namespace": true, "ClusterAccessPolicy": true, "ZeroRayIngressParameters": true}
	known := map[string]string{
		"Namespace": "v1", "Application": "zeroray.io/v1alpha1", "AccessPolicy": "zeroray.io/v1alpha1",
		"ClusterAccessPolicy": "zeroray.io/v1alpha1", "RayGroup": "zeroray.io/v1alpha1",
		"ZeroRayIngressParameters": "zeroray.io/v1alpha1", "Ingress": "networking.k8s.io/v1",
	}
	byKind := map[string][]string{}
	for file, objs := range examples {
		if len(objs) != 1 {
			t.Errorf("%s: %d objects, want one per file", file, len(objs))
			continue
		}
		o := objs[0]
		if !strings.Contains(string(readme), "("+file+")") {
			t.Errorf("%s is not listed in deploy/kubernetes/operator/README.md", file)
		}
		want, ok := known[o.kind()]
		if !ok {
			t.Errorf("%s: unexpected kind %q", file, o.kind())
			continue
		}
		if got := str(o, "apiVersion"); got != want {
			t.Errorf("%s: apiVersion %q, want %q", file, got, want)
		}
		if clusterScoped[o.kind()] != (o.ns() == "") {
			t.Errorf("%s: %s %s has namespace %q", file, o.kind(), o.name(), o.ns())
		}
		if o.ns() != "" && o.ns() != examplesNS {
			t.Errorf("%s: namespace %q, want %s (the k3d job watches it)", file, o.ns(), examplesNS)
		}
		byKind[o.kind()] = append(byKind[o.kind()], o.name())
	}
	for kind, names := range map[string][]string{
		"Namespace": {examplesNS}, "RayGroup": {"web"}, "AccessPolicy": {"engineering"},
		"ClusterAccessPolicy": {"web-operations"}, "Application": {"hello", "hello-ops"},
		"ZeroRayIngressParameters": {"zeroray"}, "Ingress": {"hello"},
	} {
		got := slices.Sorted(slices.Values(byKind[kind]))
		if !slices.Equal(got, names) {
			t.Errorf("%s examples are %v, want %v (deploy/ci/k3d-operator.sh, test/e2e/tour/kit/k3d-hook.sh)", kind, got, names)
		}
	}
	for _, f := range []string{"accesspolicy.yaml", "clusteraccesspolicy.yaml"} {
		data, _ := os.ReadFile(filepath.Join(repoRoot(t), "deploy/kubernetes/operator", f))
		if !strings.Contains(string(data), "idp: 0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7f") {
			t.Errorf("%s: the sample identity provider ID that k3d-operator.sh replaces is missing", f)
		}
	}
	for _, f := range []string{"ingress.yaml", "zerorayingressparameters.yaml"} {
		data, _ := os.ReadFile(filepath.Join(repoRoot(t), "deploy/kubernetes/operator", f))
		if !strings.Contains(string(data), "access.example.com") {
			t.Errorf("%s: the sample base domain that k3d-operator.sh replaces is missing", f)
		}
	}
	if get(examples["raygroup.yaml"][0], "spec", "rays", "replicas") == nil {
		t.Error("raygroup.yaml: the example RayGroup must have in-cluster rays (spec.rays)")
	}
}

// TestOperatorExamplesOnAPIServer_FR_ADM_08 creates every example on a real
// API server (envtest) with the operator chart's CRDs, with strict field
// validation as kubectl uses it, so a pruned or unknown member, a schema or
// a CEL rule violation fails here instead of on k3d.
func TestOperatorExamplesOnAPIServer_FR_ADM_08(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("ZERORAY_REQUIRE_ENVTEST") == "1" {
			t.Fatal("KUBEBUILDER_ASSETS is not set but ZERORAY_REQUIRE_ENVTEST=1; export KUBEBUILDER_ASSETS=$(deploy/ci/envtest-assets.sh)")
		}
		t.Skip("KUBEBUILDER_ASSETS is not set; export KUBEBUILDER_ASSETS=$(deploy/ci/envtest-assets.sh)")
	}
	objs := mustRenderOperator(t, "--set", "createNamespace=true", "--set", "adminApi.ca.configMap=admin-ca",
		"--set", "ingress.enabled=true")
	ctx, c := applyOperatorChart(t, objs)
	examples := operatorExamples(t)
	files := slices.Sorted(func(yield func(string) bool) {
		for f := range examples {
			if !yield(f) {
				return
			}
		}
	})
	// The namespace first.
	slices.SortStableFunc(files, func(a, b string) int {
		switch {
		case a == "namespace.yaml":
			return -1
		case b == "namespace.yaml":
			return 1
		}
		return 0
	})
	for _, f := range files {
		for _, o := range examples[f] {
			u := &unstructured.Unstructured{Object: normalize(t, map[string]any(o)).(map[string]any)}
			if err := c.Create(ctx, u, client.FieldValidation("Strict")); err != nil {
				t.Errorf("%s: the API server refused %s %s: %v", f, o.kind(), o.name(), err)
			}
		}
	}
}
