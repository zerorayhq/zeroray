package deploy_test

import (
	"context"
	"os"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// TestOperatorChartOnAPIServer_FR_ADM_08 applies the rendered operator chart
// to a real API server (envtest, KUBEBUILDER_ASSETS, deploy/ci/envtest-
// assets.sh) and asks the RBAC authorizer what the operator's ServiceAccount
// and the users of the aggregated roles may do (ADR-0085 decisions 7 and 10,
// amendments of 2026-12-19, items 9.1a and 9.5).
func TestOperatorChartOnAPIServer_FR_ADM_08(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("ZERORAY_REQUIRE_ENVTEST") == "1" {
			t.Fatal("KUBEBUILDER_ASSETS is not set but ZERORAY_REQUIRE_ENVTEST=1; export KUBEBUILDER_ASSETS=$(deploy/ci/envtest-assets.sh)")
		}
		t.Skip("KUBEBUILDER_ASSETS is not set; export KUBEBUILDER_ASSETS=$(deploy/ci/envtest-assets.sh)")
	}
	objs := mustRenderOperator(t, "--set", "createNamespace=true", "--set", "adminApi.ca.configMap=admin-ca")
	ctx, c := applyOperatorChart(t, objs)

	sa := "system:serviceaccount:" + opNS + ":zeroray-operator"
	type check struct {
		user, verb, ns, apiGroup, res, sub, name string
		want                                     bool
	}
	checks := []check{
		// The operator's ServiceAccount.
		{user: sa, verb: "watch", ns: "team-a", apiGroup: "zeroray.io", res: "applications", want: true},
		{user: sa, verb: "update", ns: "team-b", apiGroup: "zeroray.io", res: "raygroups", sub: "status", want: true},
		{user: sa, verb: "list", ns: "team-a", res: "secrets", want: true},
		{user: sa, verb: "list", ns: "team-c", apiGroup: "zeroray.io", res: "applications", want: false},
		{user: sa, verb: "get", ns: "team-c", res: "secrets", want: false},
		{user: sa, verb: "create", ns: "team-a", apiGroup: "zeroray.io", res: "applications", want: false},
		{user: sa, verb: "delete", ns: "team-a", apiGroup: "zeroray.io", res: "applications", want: false},
		{user: sa, verb: "update", apiGroup: "zeroray.io", res: "clusteraccesspolicies", sub: "status", want: true},
		{user: sa, verb: "get", res: "namespaces", name: "kube-system", want: true},
		{user: sa, verb: "watch", res: "namespaces", want: true},
		{user: sa, verb: "get", ns: opNS, res: "secrets", name: "zeroray-operator-system-administrator", want: true},
		{user: sa, verb: "get", ns: opNS, res: "secrets", name: "zeroray-operator-policy-administrator", want: true},
		{user: sa, verb: "get", ns: opNS, res: "secrets", name: "other", want: false},
		{user: sa, verb: "list", ns: opNS, res: "secrets", want: false},
		{user: sa, verb: "watch", ns: opNS, res: "secrets", want: false},
		{user: sa, verb: "create", ns: opNS, apiGroup: "coordination.k8s.io", res: "leases", want: true},
		{user: sa, verb: "update", ns: opNS, apiGroup: "coordination.k8s.io", res: "leases", name: "zeroray-operator", want: true},
		{user: sa, verb: "update", ns: opNS, apiGroup: "coordination.k8s.io", res: "leases", name: "other", want: false},
		{user: sa, verb: "create", ns: "default", apiGroup: "events.k8s.io", res: "events", want: true},
		{user: sa, verb: "create", ns: "team-a", apiGroup: "events.k8s.io", res: "events", want: true},
		// In-cluster rays (ADR-0085 decision 3.4, FR-CON-01): only in the
		// watched namespaces, never in the operator namespace.
		{user: sa, verb: "create", ns: "team-a", res: "statefulsets", apiGroup: "apps", want: true},
		{user: sa, verb: "delete", ns: "team-b", res: "statefulsets", apiGroup: "apps", want: true},
		{user: sa, verb: "create", ns: "team-c", res: "statefulsets", apiGroup: "apps", want: false},
		{user: sa, verb: "create", ns: "team-a", res: "networkpolicies", apiGroup: "networking.k8s.io", want: true},
		{user: sa, verb: "create", ns: "team-a", res: "services", want: true},
		{user: sa, verb: "create", ns: opNS, res: "services", want: false},
		{user: sa, verb: "create", ns: "team-a", res: "secrets", want: true},
		{user: sa, verb: "delete", ns: "team-a", res: "secrets", want: true},
		{user: sa, verb: "get", ns: "team-a", res: "persistentvolumeclaims", want: true},
		{user: sa, verb: "delete", ns: "team-a", res: "persistentvolumeclaims", want: false},
		{user: sa, verb: "create", ns: "team-a", res: "pods", want: false},
		{user: sa, verb: "update", ns: "team-a", apiGroup: "zeroray.io", res: "raygroups", sub: "finalizers", want: true},
		{user: sa, verb: "create", ns: opNS, res: "secrets", want: false},
		{user: sa, verb: "delete", ns: opNS, res: "secrets", name: "zeroray-operator-system-administrator", want: false},
		{user: sa, verb: "create", ns: opNS, res: "statefulsets", apiGroup: "apps", want: false},
		// Users of the aggregated roles: never the status subresource.
		{user: "app-editor", verb: "create", ns: "team-a", apiGroup: "zeroray.io", res: "applications", want: true},
		{user: "app-editor", verb: "update", ns: "team-a", apiGroup: "zeroray.io", res: "applications", sub: "status", want: false},
		{user: "app-editor", verb: "patch", ns: "team-a", apiGroup: "zeroray.io", res: "raygroups", sub: "status", want: false},
		{user: "app-editor", verb: "create", ns: "team-a", apiGroup: "zeroray.io", res: "accesspolicies", want: false},
		{user: "viewer", verb: "list", ns: "team-a", apiGroup: "zeroray.io", res: "accesspolicies", want: true},
		{user: "viewer", verb: "update", ns: "team-a", apiGroup: "zeroray.io", res: "applications", want: false},
		{user: "viewer", verb: "get", ns: "team-a", apiGroup: "zeroray.io", res: "applications", sub: "status", want: false},
		{user: "policy-editor", verb: "create", apiGroup: "zeroray.io", res: "clusteraccesspolicies", want: true},
		{user: "policy-editor", verb: "update", apiGroup: "zeroray.io", res: "clusteraccesspolicies", sub: "status", want: false},
		{user: "policy-editor", verb: "update", ns: "team-a", apiGroup: "zeroray.io", res: "accesspolicies", sub: "status", want: false},
		{user: "app-editor", verb: "get", ns: opNS, res: "secrets", name: "zeroray-operator-system-administrator", want: false},
	}
	bind := func(kind, ns, user, role string) {
		rb := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind,
			"metadata": map[string]any{"name": user + "-" + role},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
			"subjects": []any{map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": user}},
		}}
		if ns != "" {
			rb.SetNamespace(ns)
		}
		if err := c.Create(ctx, rb); err != nil {
			t.Fatal(err)
		}
	}
	bind("RoleBinding", "team-a", "app-editor", "zeroray-application-editor")
	bind("RoleBinding", "team-a", "viewer", "zeroray-viewer")
	bind("ClusterRoleBinding", "", "policy-editor", "zeroray-policy-editor")
	// envtest runs no controller manager, so the aggregation into the
	// built-in roles is not exercised here; TestOperatorChartUserRolesNoStatus
	// checks the aggregation labels.
	allowed := func(ck check) bool {
		return accessAllowed(t, ctx, c, ck.user, ck.verb, ck.ns, ck.apiGroup, ck.res, ck.sub, ck.name)
	}
	for _, ck := range checks {
		if got := allowed(ck); got != ck.want {
			t.Errorf("%s may %s %s%s %s in %q (name %q): %v, want %v", ck.user, ck.verb, ck.res, map[bool]string{true: "/" + ck.sub, false: ""}[ck.sub != ""], ck.apiGroup, ck.ns, ck.name, got, ck.want)
		}
	}
}

// applyOperatorChart starts an API server (envtest), creates the namespaces
// team-a, team-b and team-c and applies the rendered chart, CRDs and
// namespaces first, as Helm orders them.
func applyOperatorChart(t *testing.T, objs []object) (context.Context, client.Client) {
	t.Helper()
	env := &envtest.Environment{}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	c, err := client.New(cfg, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, ns := range []string{"team-a", "team-b", "team-c"} {
		u := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": ns}}}
		if err := c.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	// CRDs and the namespace first, as Helm orders them.
	order := map[string]int{"CustomResourceDefinition": 0, "Namespace": 0}
	for _, pass := range []int{0, 1} {
		for _, o := range objs {
			p, first := order[o.kind()]
			if (pass == 0) != (first && p == 0) {
				continue
			}
			u := &unstructured.Unstructured{Object: normalize(t, map[string]any(o)).(map[string]any)}
			if err := c.Create(ctx, u, client.FieldOwner("helm")); err != nil {
				t.Errorf("create %s %s/%s: %v", o.kind(), o.ns(), o.name(), err)
			}
		}
		if pass == 0 {
			// The API server serves new CRDs shortly after they are created.
			if err := envtest.WaitForCRDs(cfg, nil, envtest.CRDInstallOptions{}); err != nil {
				t.Fatal(err)
			}
		}
	}

	return ctx, c
}

// accessAllowed asks the RBAC authorizer with a SubjectAccessReview.
func accessAllowed(t *testing.T, ctx context.Context, c client.Client, user, verb, ns, group, res, sub, name string) bool {
	t.Helper()
	sar := &authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{
		User: user,
		ResourceAttributes: &authorizationv1.ResourceAttributes{Namespace: ns, Verb: verb,
			Group: group, Resource: res, Subresource: sub, Name: name},
	}}
	if err := c.Create(ctx, sar); err != nil {
		t.Fatalf("SubjectAccessReview: %v", err)
	}
	return sar.Status.Allowed
}

// TestOperatorChartIngressOnAPIServer_FR_ADM_09 applies the chart with the
// Ingress adapter (ingress.enabled) to a real API server: the IngressClass is
// accepted, and the operator's ServiceAccount may read Ingresses and write
// their status and finalizers, create and delete Applications and read
// Services in the watched namespaces only, and read IngressClasses and
// ZeroRayIngressParameters cluster-wide (ADR-0085 decision 11, amendments
// item 11.7).
func TestOperatorChartIngressOnAPIServer_FR_ADM_09(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("ZERORAY_REQUIRE_ENVTEST") == "1" {
			t.Fatal("KUBEBUILDER_ASSETS is not set but ZERORAY_REQUIRE_ENVTEST=1; export KUBEBUILDER_ASSETS=$(deploy/ci/envtest-assets.sh)")
		}
		t.Skip("KUBEBUILDER_ASSETS is not set; export KUBEBUILDER_ASSETS=$(deploy/ci/envtest-assets.sh)")
	}
	objs := mustRenderOperator(t, "--set", "createNamespace=true", "--set", "adminApi.ca.configMap=admin-ca",
		"--set", "ingress.enabled=true", "--set", "rays.enabled=false")
	ctx, c := applyOperatorChart(t, objs)
	ic := &unstructured.Unstructured{}
	ic.SetAPIVersion("networking.k8s.io/v1")
	ic.SetKind("IngressClass")
	if err := c.Get(ctx, client.ObjectKey{Name: "zeroray"}, ic); err != nil {
		t.Fatalf("IngressClass zeroray: %v", err)
	}
	sa := "system:serviceaccount:" + opNS + ":zeroray-operator"
	for _, ck := range []struct {
		verb, ns, group, res, sub string
		want                      bool
	}{
		{"watch", "team-a", "networking.k8s.io", "ingresses", "", true},
		{"update", "team-a", "networking.k8s.io", "ingresses", "", false},
		{"patch", "team-b", "networking.k8s.io", "ingresses", "status", true},
		{"update", "team-a", "networking.k8s.io", "ingresses", "finalizers", true},
		{"watch", "team-c", "networking.k8s.io", "ingresses", "", false},
		{"create", "team-a", "zeroray.io", "applications", "", true},
		{"delete", "team-b", "zeroray.io", "applications", "", true},
		{"create", "team-c", "zeroray.io", "applications", "", false},
		{"create", "team-a", "zeroray.io", "accesspolicies", "", false},
		{"watch", "team-a", "", "services", "", true},
		{"create", "team-a", "", "services", "", false},
		{"watch", "", "networking.k8s.io", "ingressclasses", "", true},
		{"update", "", "networking.k8s.io", "ingressclasses", "", false},
		{"watch", "", "zeroray.io", "zerorayingressparameters", "", true},
		{"update", "", "zeroray.io", "zerorayingressparameters", "", false},
	} {
		if got := accessAllowed(t, ctx, c, sa, ck.verb, ck.ns, ck.group, ck.res, ck.sub, ""); got != ck.want {
			t.Errorf("the operator may %s %s/%s %s in %q: %v, want %v", ck.verb, ck.res, ck.sub, ck.group, ck.ns, got, ck.want)
		}
	}
}
