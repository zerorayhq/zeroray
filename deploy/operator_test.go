package deploy_test

// Tests of the operator chart deploy/helm/zeroray-operator and of its use as
// the subchart "operator" of the zeroray chart (ADR-0085 decision 10,
// FR-ADM-08, issue #313).

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/zerorayhq/zeroray/internal/operator"
	"github.com/zerorayhq/zeroray/internal/platform/config"
)

const opNS = "zr-operator"

var opBase = []string{
	"--set", "instance=ci",
	"--set", "adminApi.url=https://admin.example.com/api/admin/v1",
	"--set-json", `watchNamespaces=["team-a","team-b"]`,
}

func renderOperator(t *testing.T, extra ...string) ([]object, error) {
	t.Helper()
	dir := filepath.Join(repoRoot(t), "deploy/helm/zeroray-operator")
	return renderChart(t, dir, append([]string{"--namespace", opNS}, extra...)...)
}

func mustRenderOperator(t *testing.T, extra ...string) []object {
	t.Helper()
	objs, err := renderOperator(t, append(slices.Clone(opBase), extra...)...)
	if err != nil {
		t.Fatalf("helm template zeroray-operator: %v", err)
	}
	return objs
}

func findAll(objs []object, kind string) []object {
	var out []object
	for _, o := range objs {
		if o.kind() == kind {
			out = append(out, o)
		}
	}
	return out
}

// TestOperatorChartCRDs_FR_ADM_08: the chart's CRDs are a verbatim copy of
// api/crd (make generate), render from templates with
// helm.sh/resource-policy: keep and the unchanged spec, and are left out
// with crds.install=false.
func TestOperatorChartCRDs_FR_ADM_08(t *testing.T) {
	root := repoRoot(t)
	src, err := filepath.Glob(filepath.Join(root, "api/crd/zeroray.io_*.yaml"))
	if err != nil || len(src) == 0 {
		t.Fatalf("no CRDs in api/crd: %v", err)
	}
	copies, _ := filepath.Glob(filepath.Join(root, "deploy/helm/zeroray-operator/files/crds/*.yaml"))
	if len(copies) != len(src) {
		t.Errorf("deploy/helm/zeroray-operator/files/crds has %d files, api/crd %d CRDs; run make generate", len(copies), len(src))
	}
	want := map[string]map[string]any{}
	for _, f := range src {
		a, _ := os.ReadFile(f)
		b, err := os.ReadFile(filepath.Join(root, "deploy/helm/zeroray-operator/files/crds", filepath.Base(f)))
		if err != nil || !bytes.Equal(a, b) {
			t.Errorf("%s: the chart's copy differs from api/crd; run make generate", filepath.Base(f))
		}
		var crd map[string]any
		if err := yaml.Unmarshal(a, &crd); err != nil {
			t.Fatal(err)
		}
		want[str(crd, "metadata", "name")] = crd
	}

	objs := mustRenderOperator(t)
	crds := findAll(objs, "CustomResourceDefinition")
	if len(crds) != len(want) {
		t.Fatalf("rendered %d CRDs, want %d", len(crds), len(want))
	}
	for _, c := range crds {
		w, ok := want[c.name()]
		if !ok {
			t.Errorf("unexpected CRD %s", c.name())
			continue
		}
		if got := str(c, "metadata", "annotations", "helm.sh/resource-policy"); got != "keep" {
			t.Errorf("CRD %s: helm.sh/resource-policy = %q, want keep", c.name(), got)
		}
		if got, w := str(c, "metadata", "annotations", "zeroray.io/admin-api-version"), str(w, "metadata", "annotations", "zeroray.io/admin-api-version"); got != w {
			t.Errorf("CRD %s: admin-api-version annotation %q, want %q", c.name(), got, w)
		}
		if !reflect.DeepEqual(normalize(t, c["spec"]), normalize(t, w["spec"])) {
			t.Errorf("CRD %s: rendered spec differs from api/crd", c.name())
		}
	}
	if objs := mustRenderOperator(t, "--set", "crds.install=false"); len(findAll(objs, "CustomResourceDefinition")) != 0 {
		t.Error("crds.install=false still renders CRDs")
	}
}

// normalize round-trips through YAML so that numbers decoded from the
// rendered output and from the source compare equal.
func normalize(t *testing.T, v any) any {
	t.Helper()
	b, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := yaml.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

type rule struct {
	APIGroups     []string `yaml:"apiGroups"`
	Resources     []string `yaml:"resources"`
	ResourceNames []string `yaml:"resourceNames"`
	Verbs         []string `yaml:"verbs"`
}

func rulesOf(t *testing.T, o object) []rule {
	t.Helper()
	b, _ := yaml.Marshal(o["rules"])
	var r []rule
	if err := yaml.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// TestOperatorChartUserRolesNoStatus_FR_ADM_08: the aggregated ClusterRoles
// for people never grant a status subresource (or "*") of zeroray.io kinds,
// because the operator trusts .status.id of its own objects (ADR-0085,
// amendments of 2026-12-19, item 9.1a); the policy editor role is not
// aggregated into the built-in roles (separation of duties, decision 7).
func TestOperatorChartUserRolesNoStatus_FR_ADM_08(t *testing.T) {
	for _, mode := range [][]string{nil, {"--set-json", "watchNamespaces=[]", "--set", "clusterWide=true"}} {
		objs := mustRenderOperator(t, mode...)
		roles := map[string]object{}
		for _, o := range append(findAll(objs, "ClusterRole"), findAll(objs, "Role")...) {
			roles[o.name()] = o
		}
		for _, name := range []string{"zeroray-application-editor", "zeroray-policy-editor", "zeroray-viewer"} {
			if _, ok := roles[name]; !ok {
				t.Fatalf("ClusterRole %s is missing", name)
			}
		}
		for name, o := range roles {
			if name == "zeroray-operator" || name == "zeroray-operator-self" || name == "zeroray-operator-events" {
				continue // the operator's own roles
			}
			for _, r := range rulesOf(t, o) {
				for _, res := range r.Resources {
					if strings.Contains(res, "/status") || strings.Contains(res, "*") {
						t.Errorf("%s %s grants %q: no user role may write the status of zeroray.io kinds", o.kind(), name, res)
					}
				}
				if slices.Contains(r.Verbs, "*") || slices.Contains(r.APIGroups, "*") {
					t.Errorf("%s %s has a wildcard rule %+v", o.kind(), name, r)
				}
			}
		}
		labels := func(name string) map[string]any {
			m, _ := get(roles[name], "metadata", "labels").(map[string]any)
			return m
		}
		if labels("zeroray-application-editor")["rbac.authorization.k8s.io/aggregate-to-edit"] != "true" {
			t.Error("zeroray-application-editor is not aggregated into edit")
		}
		if labels("zeroray-viewer")["rbac.authorization.k8s.io/aggregate-to-view"] != "true" {
			t.Error("zeroray-viewer is not aggregated into view")
		}
		for k := range labels("zeroray-policy-editor") {
			if strings.HasPrefix(k, "rbac.authorization.k8s.io/aggregate-to-") {
				t.Errorf("zeroray-policy-editor carries %s; policy authoring must be bound explicitly", k)
			}
		}
	}
	if objs := mustRenderOperator(t, "--set", "rbac.userRoles.enabled=false"); len(findAll(objs, "ClusterRole")) != 1 {
		t.Error("rbac.userRoles.enabled=false must leave only the operator's own ClusterRole")
	}
}

// TestOperatorChartRBAC_FR_ADM_08: namespace-scoped RBAC by default (a Role
// per watched namespace), the cluster-wide minimum in the ClusterRole, and
// in the operator namespace get on exactly the two token Secrets.
func TestOperatorChartRBAC_FR_ADM_08(t *testing.T) {
	objs := mustRenderOperator(t)
	cr := find(t, objs, "ClusterRole", "", "zeroray-operator")
	for _, r := range rulesOf(t, cr) {
		for _, res := range r.Resources {
			if !slices.Contains([]string{"clusteraccesspolicies", "clusteraccesspolicies/status", "namespaces"}, res) {
				t.Errorf("namespaced mode: the operator's ClusterRole grants %s", res)
			}
		}
		if slices.Contains(r.Resources, "namespaces") && !reflect.DeepEqual(r.Verbs, []string{"get", "list", "watch"}) {
			t.Errorf("namespaces verbs = %v", r.Verbs)
		}
	}
	for _, ns := range []string{"team-a", "team-b"} {
		role := find(t, objs, "Role", ns, "zeroray-operator")
		var apps, secrets bool
		for _, r := range rulesOf(t, role) {
			apps = apps || slices.Contains(r.Resources, "applications/status")
			secrets = secrets || slices.Contains(r.Resources, "secrets")
		}
		if !apps || !secrets {
			t.Errorf("Role in %s lacks the custom resource status or valuesFrom rules", ns)
		}
		rb := find(t, objs, "RoleBinding", ns, "zeroray-operator")
		if str(list(rb, "subjects")[0], "namespace") != opNS {
			t.Errorf("RoleBinding in %s binds a subject outside %s", ns, opNS)
		}
	}
	// In-cluster rays (ADR-0085 decision 3.4, FR-CON-01): the per-namespace
	// Role writes StatefulSets, Services, NetworkPolicies and Secrets, reads
	// claims.
	rayWrites := map[string]bool{}
	for _, r := range rulesOf(t, find(t, objs, "Role", "team-a", "zeroray-operator")) {
		if slices.Contains(r.Resources, "persistentvolumeclaims") && !reflect.DeepEqual(r.Verbs, []string{"get"}) {
			t.Errorf("persistentvolumeclaims verbs = %v, want get only", r.Verbs)
		}
		if slices.Contains(r.Resources, "pods") {
			t.Errorf("the Role grants pods: %v", r.Verbs)
		}
		for _, res := range r.Resources {
			rayWrites[res] = rayWrites[res] || slices.Contains(r.Verbs, "create")
		}
	}
	for _, res := range []string{"statefulsets", "services", "networkpolicies", "secrets"} {
		if !rayWrites[res] {
			t.Errorf("the Role cannot create %s for in-cluster rays", res)
		}
	}
	// rays.enabled=false drops every rule of in-cluster rays and switches
	// them off in the operator's configuration.
	off := mustRenderOperator(t, "--set", "rays.enabled=false")
	for _, r := range rulesOf(t, find(t, off, "Role", "team-a", "zeroray-operator")) {
		for _, res := range r.Resources {
			switch {
			case slices.Contains([]string{"statefulsets", "services", "networkpolicies", "persistentvolumeclaims", "raygroups/finalizers"}, res):
				t.Errorf("rays.enabled=false: the Role grants %v on %s", r.Verbs, res)
			case res == "secrets" && !reflect.DeepEqual(r.Verbs, []string{"get", "list", "watch"}):
				t.Errorf("rays.enabled=false: Secret verbs = %v, want read only (valuesFrom)", r.Verbs)
			}
		}
	}
	if operatorConfigOf(t, off).Operator.Rays.Enabled {
		t.Error("rays.enabled=false: the operator configuration keeps in-cluster rays on")
	}
	if !operatorConfigOf(t, objs).Operator.Rays.Enabled {
		t.Error("in-cluster rays are off by default in the operator configuration")
	}
	find(t, objs, "Role", "default", "zeroray-operator-events")
	self := find(t, objs, "Role", opNS, "zeroray-operator-self")
	for _, r := range rulesOf(t, self) {
		if slices.Contains(r.Resources, "statefulsets") || slices.Contains(r.Verbs, "create") && slices.Contains(r.Resources, "secrets") {
			t.Errorf("the operator namespace Role grants %v on %v", r.Verbs, r.Resources)
		}
		if slices.Contains(r.Resources, "secrets") {
			if !reflect.DeepEqual(r.Verbs, []string{"get"}) {
				t.Errorf("token Secret verbs = %v, want get only", r.Verbs)
			}
			if !reflect.DeepEqual(r.ResourceNames, []string{"zeroray-operator-system-administrator", "zeroray-operator-policy-administrator"}) {
				t.Errorf("token Secret resourceNames = %v", r.ResourceNames)
			}
		}
		if slices.Contains(r.Resources, "leases") && slices.Contains(r.Verbs, "update") && !reflect.DeepEqual(r.ResourceNames, []string{"zeroray-operator"}) {
			t.Errorf("lease update not limited to the lease name: %v", r.ResourceNames)
		}
	}
	// Only the policy token: the Role names only its Secret.
	objs = mustRenderOperator(t, "--set", "tokens.systemAdministrator.secret=")
	for _, r := range rulesOf(t, find(t, objs, "Role", opNS, "zeroray-operator-self")) {
		if slices.Contains(r.Resources, "secrets") && !reflect.DeepEqual(r.ResourceNames, []string{"zeroray-operator-policy-administrator"}) {
			t.Errorf("resourceNames with one token = %v", r.ResourceNames)
		}
	}

	// Cluster-wide (opt-in): no per-namespace Roles, the rules move into the ClusterRole.
	objs = mustRenderOperator(t, "--set-json", "watchNamespaces=[]", "--set", "clusterWide=true")
	for _, o := range findAll(objs, "Role") {
		if o.name() == "zeroray-operator" {
			t.Errorf("clusterWide renders a Role in %s", o.ns())
		}
	}
	var secrets bool
	for _, r := range rulesOf(t, find(t, objs, "ClusterRole", "", "zeroray-operator")) {
		secrets = secrets || slices.Contains(r.Resources, "secrets")
	}
	if !secrets {
		t.Error("clusterWide: the ClusterRole lacks the valuesFrom rules")
	}
}

// TestOperatorChartRequiredValues_FR_ADM_08: the chart refuses to render
// without an instance name (owner decision 3), with a non-https Admin API
// URL, without a token Secret and without a watch scope.
func TestOperatorChartRequiredValues_FR_ADM_08(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no instance", []string{"--set", "instance="}, "instance is required"},
		{"instance not a DNS label", []string{"--set", "instance=Prod_1"}, "lowercase DNS label"},
		{"no URL", []string{"--set", "adminApi.url="}, "adminApi.url is required"},
		{"http URL", []string{"--set", "adminApi.url=http://admin.example.com/api/admin/v1"}, "must use https"},
		{"no token", []string{"--set", "tokens.systemAdministrator.secret=", "--set", "tokens.policyAdministrator.secret="}, "at least one token Secret"},
		{"no scope", []string{"--set-json", "watchNamespaces=[]"}, "watchNamespaces is empty"},
		{"both scopes", []string{"--set", "clusterWide=true"}, "not both"},
		{"two CA sources", []string{"--set", "adminApi.ca.configMap=a", "--set", "adminApi.ca.secret=b"}, "not both"},
		{"metrics without TLS", []string{"--set", "metrics.enabled=true"}, "metrics.tlsSecret"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := renderOperator(t, append(slices.Clone(opBase), c.args...)...)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want one containing %q", err, c.want)
			}
		})
	}
}

// TestOperatorChartDeployment_FR_ADM_08: two replicas with leader election
// and a PodDisruptionBudget, non-root with a read-only root filesystem and
// the RuntimeDefault seccomp profile, exec probes of the binary's own
// healthcheck, and a configuration file that the operator itself accepts.
func TestOperatorChartDeployment_FR_ADM_08(t *testing.T) {
	objs := mustRenderOperator(t,
		"--set", "adminApi.ca.configMap=admin-ca",
		"--set-json", `externalRayGroups=[{"id":"0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74","allowedNamespaces":{"matchLabels":{"zeroray.io/datacenter-access":"true"}}},{"id":"0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75"}]`,
		"--set-json", `adoption=[{"id":"0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a72","kind":"Application","namespace":"team-a","name":"crm"}]`,
		"--set", "rays.dataPlaneURL=https://tunnel.example.com",
		"--set-json", `rays.networkPolicy.dataPlane={"ports":[443,10443],"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"zeroray-dataplane"}}}]}`)
	d := find(t, objs, "Deployment", opNS, "zeroray-operator")
	if r, _ := get(d, "spec", "replicas").(int); r != 2 {
		t.Errorf("replicas = %v, want 2", get(d, "spec", "replicas"))
	}
	find(t, objs, "PodDisruptionBudget", opNS, "zeroray-operator")
	pod := get(d, "spec", "template", "spec")
	if get(pod, "securityContext", "runAsNonRoot") != true || str(pod, "securityContext", "seccompProfile", "type") != "RuntimeDefault" {
		t.Errorf("pod security context = %v", get(pod, "securityContext"))
	}
	c := list(pod, "containers")[0]
	sc := get(c, "securityContext")
	if get(sc, "readOnlyRootFilesystem") != true || get(sc, "allowPrivilegeEscalation") != false || get(sc, "runAsNonRoot") != true {
		t.Errorf("container security context = %v", sc)
	}
	if got := strings.Join(toStrings(list(c, "readinessProbe", "exec", "command")), " "); got != "/usr/local/bin/operator healthcheck" {
		t.Errorf("readiness probe = %q", got)
	}
	if got := strings.Join(toStrings(list(c, "livenessProbe", "exec", "command")), " "); got != "/usr/local/bin/operator healthcheck -live" {
		t.Errorf("liveness probe = %q", got)
	}
	if got := str(c, "image"); got != "ghcr.io/zerorayhq/zeroray/operator:0.1.0" {
		t.Errorf("image = %q", got)
	}

	// The operator's own loader and validation accept the rendered file.
	cfg := operatorConfigOf(t, objs)
	s := cfg.Operator
	if s.Instance != "ci" || s.InstanceSuffix != operator.SuffixKubeSystemUID || !slices.Equal(s.WatchNamespaces, []string{"team-a", "team-b"}) {
		t.Errorf("instance/suffix/namespaces = %q %q %v", s.Instance, s.InstanceSuffix, s.WatchNamespaces)
	}
	if !s.LeaderElection.Enabled || s.LeaderElection.LeaseName != "zeroray-operator" {
		t.Errorf("leader election = %+v", s.LeaderElection)
	}
	if s.AdminAPI.CAFile != "/etc/zeroray/admin-ca/ca.crt" || s.Tokens.PolicyAdministrator.Secret != "zeroray-operator-policy-administrator" {
		t.Errorf("admin API / tokens = %+v %+v", s.AdminAPI, s.Tokens)
	}
	if len(s.ExternalRayGroups) != 2 || s.ExternalRayGroups[0].AllowedNamespaces == nil ||
		s.ExternalRayGroups[0].AllowedNamespaces.MatchLabels["zeroray.io/datacenter-access"] != "true" ||
		s.ExternalRayGroups[1].AllowedNamespaces != nil {
		t.Errorf("external ray groups = %+v", s.ExternalRayGroups)
	}
	if len(s.Adoption) != 1 || s.Adoption[0].Name != "crm" || s.Adoption[0].Kind != "Application" {
		t.Errorf("adoption = %+v", s.Adoption)
	}
	// In-cluster rays (FR-CON-01).
	if s.Rays.Image != "ghcr.io/zerorayhq/zeroray/ray:0.1.0" || s.Rays.DataPlaneURL != "https://tunnel.example.com" ||
		s.Rays.EnrollmentTokenLifetime != time.Hour || !s.Rays.NetworkPolicy.Enabled ||
		!slices.Equal(s.Rays.NetworkPolicy.DataPlane.Ports, []int{443, 10443}) || len(s.Rays.NetworkPolicy.DataPlane.To) != 1 ||
		len(s.Rays.NetworkPolicy.DNS.To) != 1 {
		t.Errorf("rays = %+v", s.Rays)
	}
	if peers, err := s.Rays.NetworkPolicy.DNS.Peers(); err != nil || peers[0].PodSelector == nil || peers[0].NamespaceSelector == nil {
		t.Errorf("DNS peers = %+v, %v", peers, err)
	}
	if cfg.Observability.ListenAddr != "" && !strings.HasPrefix(cfg.Observability.ListenAddr, "127.0.0.1:") {
		t.Errorf("the observability listener leaves loopback by default: %q", cfg.Observability.ListenAddr)
	}
}

func toStrings(l []any) []string {
	out := make([]string, len(l))
	for i, v := range l {
		out[i], _ = v.(string)
	}
	return out
}

// TestOperatorChartNetworkPolicy_FR_ADM_08: nothing reaches the operator;
// it may reach DNS, the Kubernetes API server and the Admin API only.
func TestOperatorChartNetworkPolicy_FR_ADM_08(t *testing.T) {
	objs := mustRenderOperator(t)
	np := find(t, objs, "NetworkPolicy", opNS, "zeroray-operator")
	if l := list(np, "spec", "ingress"); len(l) != 0 {
		t.Errorf("ingress = %v, want none", l)
	}
	var ports []string
	for _, e := range list(np, "spec", "egress") {
		for _, p := range list(e, "ports") {
			ports = append(ports, strings.TrimSpace(strings.Join([]string{str(p, "protocol"), yamlScalar(get(p, "port"))}, "/")))
		}
	}
	want := []string{"UDP/53", "TCP/53", "TCP/443", "TCP/6443", "TCP/443", "TCP/10443"}
	if !slices.Equal(ports, want) {
		t.Errorf("egress ports = %v, want %v", ports, want)
	}
	// With metrics on, only the scrapers reach the listener.
	objs = mustRenderOperator(t, "--set", "metrics.enabled=true", "--set", "metrics.tlsSecret=op-metrics",
		"--set-json", `metrics.scrapeFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"monitoring"}}}]`,
		"--set", "metrics.serviceMonitor.enabled=true")
	np = find(t, objs, "NetworkPolicy", opNS, "zeroray-operator")
	if l := list(np, "spec", "ingress"); len(l) != 1 {
		t.Errorf("metrics ingress = %v", l)
	}
	find(t, objs, "Service", opNS, "zeroray-operator-metrics")
	find(t, objs, "ServiceMonitor", opNS, "zeroray-operator")
}

func yamlScalar(v any) string {
	b, _ := yaml.Marshal(v)
	return strings.TrimSpace(string(b))
}

// TestZerorayChartOperatorSubchart_FR_ADM_08: the zeroray chart carries the
// operator as the subchart "operator", off by default; switched on it
// installs into its own namespace and the control plane's NetworkPolicy
// admits the operator to the Admin API.
func TestZerorayChartOperatorSubchart_FR_ADM_08(t *testing.T) {
	for _, o := range renderK3d(t) {
		if strings.Contains(o.name(), "zeroray-operator") || o.kind() == "CustomResourceDefinition" {
			t.Errorf("operator.enabled=false renders %s %s", o.kind(), o.name())
		}
	}
	objs := renderK3d(t, "--set", "operator.enabled=true", "--set", "operator.instance=ci",
		"--set-json", `operator.watchNamespaces=["team-a"]`)
	ns := find(t, objs, "Namespace", "", "zeroray-operator")
	if str(ns, "metadata", "labels", "pod-security.kubernetes.io/enforce") != "restricted" {
		t.Error("the operator namespace does not enforce the restricted Pod Security Standard")
	}
	find(t, objs, "Deployment", "zeroray-operator", "zeroray-operator")
	if n := len(findAll(objs, "CustomResourceDefinition")); n != 5 {
		t.Errorf("%d CRDs, want 5", n)
	}
	cm := find(t, objs, "ConfigMap", "zeroray-operator", "zeroray-operator")
	if !strings.Contains(str(cm, "data", "operator.yaml"), "url: https://zeroray-controlplane.zeroray-controlplane.svc/api/admin/v1") {
		t.Errorf("operator.yaml does not name the chart's Admin API:\n%s", str(cm, "data", "operator.yaml"))
	}
	np := find(t, objs, "NetworkPolicy", cpNS, "zeroray-controlplane")
	var admitted bool
	for _, in := range list(np, "spec", "ingress") {
		for _, f := range list(in, "from") {
			if str(f, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") == "zeroray-operator" &&
				str(f, "podSelector", "matchLabels", "app.kubernetes.io/name") == "zeroray-operator" {
				admitted = true
			}
		}
	}
	if !admitted {
		t.Error("the control plane NetworkPolicy does not admit the operator")
	}
	// The operator's egress names the control plane pods.
	onp := find(t, objs, "NetworkPolicy", "zeroray-operator", "zeroray-operator")
	eg := list(onp, "spec", "egress")
	if got := str(list(eg[len(eg)-1], "to")[0], "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name"); got != cpNS {
		t.Errorf("operator egress to the Admin API goes to %q, want %s", got, cpNS)
	}
	if _, err := render(t, "-f", filepath.Join(repoRoot(t), "deploy/helm/zeroray/values-k3d.yaml"),
		"--set-file", "keycloak.bundled.realmTemplate="+filepath.Join(repoRoot(t), "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"),
		"--set", "operator.enabled=true"); err == nil || !strings.Contains(err.Error(), "instance is required") {
		t.Errorf("operator.enabled without operator.instance: err = %v", err)
	}
}

type chartMeta struct {
	Version      string `yaml:"version"`
	AppVersion   string `yaml:"appVersion"`
	Dependencies []struct {
		Name       string `yaml:"name"`
		Version    string `yaml:"version"`
		Repository string `yaml:"repository"`
		Alias      string `yaml:"alias"`
		Condition  string `yaml:"condition"`
	} `yaml:"dependencies"`
}

func readChartMeta(t *testing.T, path string) chartMeta {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m chartMeta
	if err := yaml.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestOperatorSubchartVersion_FR_ADM_08: the zeroray chart's dependency
// names the operator chart's exact version (Helm applies the alias and the
// condition operator.enabled only to a matching version) through the link
// charts/zeroray-operator, and set-operator-chart-version.sh, which the
// release workflow runs, keeps both in step.
func TestOperatorSubchartVersion_FR_ADM_08(t *testing.T) {
	root := repoRoot(t)
	check := func(dir, want string) {
		t.Helper()
		op := readChartMeta(t, filepath.Join(dir, "zeroray-operator/Chart.yaml"))
		parent := readChartMeta(t, filepath.Join(dir, "zeroray/Chart.yaml"))
		if len(parent.Dependencies) != 1 {
			t.Fatalf("zeroray chart dependencies = %+v", parent.Dependencies)
		}
		d := parent.Dependencies[0]
		if d.Name != "zeroray-operator" || d.Alias != "operator" || d.Condition != "operator.enabled" || d.Repository != "file://../zeroray-operator" {
			t.Errorf("dependency = %+v", d)
		}
		if d.Version != op.Version || (want != "" && (op.Version != want || op.AppVersion != want)) {
			t.Errorf("dependency version %s, operator chart %s/%s, want %s", d.Version, op.Version, op.AppVersion, want)
		}
	}
	check(filepath.Join(root, "deploy/helm"), "")
	if l, err := os.Readlink(filepath.Join(root, "deploy/helm/zeroray/charts/zeroray-operator")); err != nil || l != "../../zeroray-operator" {
		t.Errorf("deploy/helm/zeroray/charts/zeroray-operator: link %q, %v", l, err)
	}

	dir := t.TempDir()
	for _, c := range []string{"zeroray", "zeroray-operator"} {
		if err := os.MkdirAll(filepath.Join(dir, c), 0o755); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(root, "deploy/helm", c, "Chart.yaml"))
		if err := os.WriteFile(filepath.Join(dir, c, "Chart.yaml"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	script, _ := os.ReadFile(filepath.Join(root, "deploy/helm/set-operator-chart-version.sh"))
	if err := os.WriteFile(filepath.Join(dir, "set.sh"), script, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("bash", filepath.Join(dir, "set.sh"), "1.2.3-rc.1").CombinedOutput(); err != nil {
		t.Fatalf("set-operator-chart-version.sh: %v\n%s", err, out)
	}
	check(dir, "1.2.3-rc.1")
	if err := exec.Command("bash", filepath.Join(dir, "set.sh"), "v1.2.3").Run(); err == nil {
		t.Error("set-operator-chart-version.sh accepts a version with a leading v")
	}
}

// operatorConfigOf loads the rendered operator.yaml with the operator's own
// loader and validation.
func operatorConfigOf(t *testing.T, objs []object) *operator.Config {
	t.Helper()
	cm := find(t, objs, "ConfigMap", opNS, "zeroray-operator")
	path := filepath.Join(t.TempDir(), "operator.yaml")
	if err := os.WriteFile(path, []byte(str(cm, "data", "operator.yaml")), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"ZERORAY_OPERATOR_NAMESPACE": opNS}
	cfg := operator.Defaults()
	if err := config.Load(path, config.EnvPrefix, func(k string) (string, bool) { v, ok := env[k]; return v, ok }, cfg); err != nil {
		t.Fatalf("the operator refuses the chart's configuration: %v", err)
	}
	return cfg
}

// TestOperatorChartIngress_FR_ADM_09: the Ingress adapter is off by default
// (no IngressClass, no permissions for Ingresses, the operator's
// configuration off); ingress.enabled renders the IngressClass of the
// controller zeroray.io/ingress-controller naming its ZeroRayIngressParameters,
// the permissions of cmd/operator/README.md and the operator's configuration
// (ADR-0085 decisions 10 and 11).
func TestOperatorChartIngress_FR_ADM_09(t *testing.T) {
	ingressResources := []string{"ingresses", "ingresses/status", "ingresses/finalizers", "ingressclasses", "zerorayingressparameters"}
	grants := func(objs []object, kind, ns, name string) map[string][]string {
		out := map[string][]string{}
		for _, r := range rulesOf(t, find(t, objs, kind, ns, name)) {
			for _, res := range r.Resources {
				out[strings.Join(r.APIGroups, ",")+"/"+res] = append(out[strings.Join(r.APIGroups, ",")+"/"+res], r.Verbs...)
			}
		}
		return out
	}
	objs := mustRenderOperator(t)
	if len(findAll(objs, "IngressClass")) != 0 {
		t.Error("ingress.enabled=false renders an IngressClass")
	}
	for _, g := range []map[string][]string{grants(objs, "Role", "team-a", "zeroray-operator"), grants(objs, "ClusterRole", "", "zeroray-operator")} {
		for key, verbs := range g {
			for _, res := range ingressResources {
				if strings.HasSuffix(key, "/"+res) {
					t.Errorf("ingress.enabled=false grants %v on %s", verbs, key)
				}
			}
			if key == "zeroray.io/applications" && (slices.Contains(verbs, "create") || slices.Contains(verbs, "delete")) {
				t.Errorf("ingress.enabled=false: the operator may create or delete Applications: %v", verbs)
			}
		}
	}
	if operatorConfigOf(t, objs).Operator.Ingress.Enabled {
		t.Error("the Ingress adapter is on by default in the operator configuration")
	}

	objs = mustRenderOperator(t, "--set", "ingress.enabled=true", "--set", "ingress.clusterDomain=example.internal")
	ic := find(t, objs, "IngressClass", "", "zeroray")
	if str(ic, "spec", "controller") != "zeroray.io/ingress-controller" ||
		str(ic, "spec", "parameters", "apiGroup") != "zeroray.io" || str(ic, "spec", "parameters", "kind") != "ZeroRayIngressParameters" ||
		str(ic, "spec", "parameters", "name") != "zeroray" || str(ic, "spec", "parameters", "scope") != "Cluster" {
		t.Errorf("IngressClass %v", ic["spec"])
	}
	if str(ic, "metadata", "annotations", "ingressclass.kubernetes.io/is-default-class") != "" {
		t.Error("the IngressClass must not be the cluster's default")
	}
	role := grants(objs, "Role", "team-a", "zeroray-operator")
	want := map[string][]string{
		"networking.k8s.io/ingresses":            {"get", "list", "watch"},
		"networking.k8s.io/ingresses/status":     {"get", "update", "patch"},
		"networking.k8s.io/ingresses/finalizers": {"update"},
	}
	for key, verbs := range want {
		if !reflect.DeepEqual(role[key], verbs) {
			t.Errorf("Role grants %v on %s, want %v", role[key], key, verbs)
		}
	}
	for _, v := range []string{"create", "delete"} {
		if !slices.Contains(role["zeroray.io/applications"], v) {
			t.Errorf("the Role cannot %s Applications", v)
		}
	}
	if !slices.Contains(role["/services"], "watch") {
		t.Error("the Role cannot watch Services (named ports)")
	}
	cluster := grants(objs, "ClusterRole", "", "zeroray-operator")
	for _, key := range []string{"networking.k8s.io/ingressclasses", "zeroray.io/zerorayingressparameters"} {
		if !reflect.DeepEqual(cluster[key], []string{"get", "list", "watch"}) {
			t.Errorf("ClusterRole grants %v on %s, want read only", cluster[key], key)
		}
	}
	s := operatorConfigOf(t, objs).Operator
	if !s.Ingress.Enabled || s.Ingress.ClusterDomain != "example.internal" {
		t.Errorf("ingress configuration %+v", s.Ingress)
	}
	// Without in-cluster rays the Role still reads Services, and only reads them.
	objs = mustRenderOperator(t, "--set", "ingress.enabled=true", "--set", "rays.enabled=false")
	if got := grants(objs, "Role", "team-a", "zeroray-operator")["/services"]; !reflect.DeepEqual(got, []string{"get", "list", "watch"}) {
		t.Errorf("rays.enabled=false, ingress.enabled=true: Service verbs %v, want read only", got)
	}
	if _, err := renderOperator(t, append(slices.Clone(opBase), "--set", "ingress.enabled=true", "--set", "ingress.className=Zero_Ray")...); err == nil ||
		!strings.Contains(err.Error(), "ingress.className") {
		t.Errorf("an invalid class name renders: %v", err)
	}
}
