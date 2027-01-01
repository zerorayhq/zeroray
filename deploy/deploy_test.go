// Package deploy_test checks the rendered Helm chart and the ray Compose
// file (WS12, issue #38). The chart tests need the helm binary; they skip
// without it unless ZERORAY_REQUIRE_HELM=1, which deploy/ci/k3d-install.sh
// sets.
package deploy_test

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	cpNS  = "zeroray-controlplane"
	dpNS  = "zeroray-dataplane"
	idpNS = "zeroray-idp"
)

type object map[string]any

func (o object) kind() string { return str(o, "kind") }
func (o object) name() string { return str(o, "metadata", "name") }
func (o object) ns() string   { return str(o, "metadata", "namespace") }

// get walks nested maps; a missing key yields nil.
func get(v any, path ...string) any {
	for _, p := range path {
		m, ok := v.(map[string]any)
		if !ok {
			if o, ok2 := v.(object); ok2 {
				m = o
			} else {
				return nil
			}
		}
		v = m[p]
	}
	return v
}

func str(v any, path ...string) string {
	s, _ := get(v, path...).(string)
	return s
}

func list(v any, path ...string) []any {
	l, _ := get(v, path...).([]any)
	return l
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	return filepath.Dir(filepath.Dir(file))
}

func helmBinary(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("ZERORAY_REQUIRE_HELM") == "1" {
			t.Fatal("helm not found and ZERORAY_REQUIRE_HELM=1")
		}
		t.Skip("helm not found; set ZERORAY_REQUIRE_HELM=1 to make this a failure")
	}
	return bin
}

// render runs helm template with the k3d values plus extra arguments.
func render(t *testing.T, extra ...string) ([]object, error) {
	t.Helper()
	return renderChart(t, filepath.Join(repoRoot(t), "deploy/helm/zeroray"), extra...)
}

// renderChart runs helm template on the chart in dir.
func renderChart(t *testing.T, dir string, extra ...string) ([]object, error) {
	t.Helper()
	args := []string{"template", "zeroray", dir,
		"--namespace", "zeroray", "--kube-version", "1.31.0"}
	args = append(args, extra...)
	cmd := exec.Command(helmBinary(t), args...)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, errors.New(strings.TrimSpace(stderr.String()))
	}
	var objs []object
	dec := yaml.NewDecoder(&out)
	for {
		var o map[string]any
		err := dec.Decode(&o)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("decode rendered manifests: %v", err)
		}
		if o != nil {
			objs = append(objs, o)
		}
	}
	return objs, nil
}

func renderK3d(t *testing.T, extra ...string) []object {
	t.Helper()
	root := repoRoot(t)
	args := append([]string{
		"-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
		"--set-file", "keycloak.bundled.realmTemplate=" + filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"),
	}, extra...)
	objs, err := render(t, args...)
	if err != nil {
		t.Fatalf("helm template: %v", err)
	}
	return objs
}

func find(t *testing.T, objs []object, kind, ns, name string) object {
	t.Helper()
	for _, o := range objs {
		if o.kind() == kind && o.name() == name && (ns == "" || o.ns() == ns) {
			return o
		}
	}
	t.Fatalf("%s %s/%s not rendered", kind, ns, name)
	return nil
}

func podSpec(o object) map[string]any {
	m, _ := get(o, "spec", "template", "spec").(map[string]any)
	return m
}

// TestK3dProfileComponents_NFR_OPS_01 checks that the documented values file
// installs every component of the M1 profile: the control plane, two data
// plane replicas, PostgreSQL, the SoftHSM2 token and Keycloak.
func TestK3dProfileComponents_NFR_OPS_01(t *testing.T) {
	objs := renderK3d(t)
	cp := find(t, objs, "Deployment", cpNS, "zeroray-controlplane")
	dp := find(t, objs, "Deployment", dpNS, "zeroray-dataplane")
	find(t, objs, "StatefulSet", cpNS, "zeroray-postgresql")
	find(t, objs, "Deployment", idpNS, "zeroray-keycloak")
	find(t, objs, "PersistentVolumeClaim", cpNS, "zeroray-controlplane-token")
	if r, _ := get(dp, "spec", "replicas").(int); r != 2 {
		t.Errorf("data plane replicas = %v, want 2", get(dp, "spec", "replicas"))
	}
	inits := list(podSpec(cp), "initContainers")
	if len(inits) == 0 || str(inits[0], "name") != "token-init" {
		t.Errorf("control plane has no token-init container first: %v", inits)
	}
	edge := find(t, objs, "Service", dpNS, "zeroray-dataplane-edge")
	if str(edge, "spec", "clusterIP") != "None" || get(edge, "spec", "publishNotReadyAddresses") != true {
		t.Error("edge discovery service must be headless and publish not-ready replicas (section 5.13)")
	}
	find(t, objs, "PodDisruptionBudget", dpNS, "zeroray-dataplane")
	for _, ns := range []string{cpNS, dpNS, idpNS} {
		n := find(t, objs, "Namespace", "", ns)
		if str(n, "metadata", "labels", "pod-security.kubernetes.io/enforce") != "restricted" {
			t.Errorf("namespace %s does not enforce the restricted Pod Security Standard", ns)
		}
		// Deleting the namespace would delete the kept token volume and
		// generated Secret with it.
		if str(n, "metadata", "annotations", "helm.sh/resource-policy") != "keep" {
			t.Errorf("namespace %s is not kept on uninstall", ns)
		}
	}
}

// TestZeroRayContainersHardened_NFR_OPS_01 checks the WS12 hardening
// criteria: every ZeroRay container (including init containers) runs as
// non-root with a read-only root filesystem and no capabilities, and the
// probes run the binary's healthcheck command (ADR-0008).
func TestZeroRayContainersHardened_NFR_OPS_01(t *testing.T) {
	objs := renderK3d(t)
	// The data plane has no startup probe: it stays not ready until the
	// control plane sends a configuration snapshot, which can take longer
	// than any fixed startup budget, and a failed startup probe would
	// restart it in a loop.
	for _, name := range []struct {
		ns, name, binary string
		probes           []string
	}{
		{cpNS, "zeroray-controlplane", "/usr/local/bin/controlplane", []string{"startupProbe", "readinessProbe"}},
		{dpNS, "zeroray-dataplane", "/usr/local/bin/dataplane", []string{"readinessProbe"}},
	} {
		spec := podSpec(find(t, objs, "Deployment", name.ns, name.name))
		if get(spec, "securityContext", "runAsNonRoot") != true || get(spec, "securityContext", "runAsUser") != 65532 {
			t.Errorf("%s: pod does not run as UID 65532 with runAsNonRoot", name.name)
		}
		if get(spec, "automountServiceAccountToken") != false {
			t.Errorf("%s: service account token is mounted", name.name)
		}
		containers := append(list(spec, "initContainers"), list(spec, "containers")...)
		for _, c := range containers {
			cn := str(c, "name")
			if get(c, "securityContext", "readOnlyRootFilesystem") != true {
				t.Errorf("%s/%s: root filesystem is writable", name.name, cn)
			}
			if get(c, "securityContext", "allowPrivilegeEscalation") != false {
				t.Errorf("%s/%s: privilege escalation allowed", name.name, cn)
			}
			drop := list(c, "securityContext", "capabilities", "drop")
			if len(drop) != 1 || drop[0] != "ALL" {
				t.Errorf("%s/%s: capabilities not dropped", name.name, cn)
			}
		}
		main := list(spec, "containers")[0]
		for _, probe := range name.probes {
			cmd := list(main, probe, "exec", "command")
			if len(cmd) != 2 || cmd[0] != name.binary || cmd[1] != "healthcheck" {
				t.Errorf("%s: %s is %v, want [%s healthcheck]", name.name, probe, cmd, name.binary)
			}
		}
	}
}

// TestDistrolessImages_NFR_OPS_01 covers section 8.4 (supply chain:
// distroless base, non-root, read-only root filesystem) and threat model
// finding F2 (ADR-0086, ADR-0035 amendment of 2026-12-23). The control plane
// image is distroless with glibc: its base is pinned by digest, the final
// stage runs nothing (there is no shell to run it), the SoftHSM2 module is
// checked at build time in the final file tree, and it runs as UID 65532.
// No container of the chart, no backup or restore volume pod and no exec of
// the backup scripts may need a shell or a Debian tool from that image: they
// call the control plane binary or zeroray-tools. The ray release image
// stays on Alpine for guacd but has no package manager.
func TestDistrolessImages_NFR_OPS_01(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "cmd/controlplane/Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	d := string(b)
	pinned := regexp.MustCompile(`(?m)^FROM gcr\.io/distroless/cc-debian13:nonroot@sha256:[0-9a-f]{64} AS runtime-base$`)
	if !pinned.MatchString(d) {
		t.Error("the runtime-base stage is not gcr.io/distroless/cc-debian13:nonroot pinned by digest")
	}
	if !regexp.MustCompile(`(?m)^FROM \S+@sha256:[0-9a-f]{64} AS softhsm$`).MatchString(d) {
		t.Error("the SoftHSM2 stage is not pinned by digest")
	}
	checkFromPinned(t, "cmd/controlplane/Dockerfile", d)
	i := strings.LastIndex(d, "\nFROM ")
	final := d[i:]
	if !strings.HasPrefix(final, "\nFROM runtime-base\n") {
		t.Errorf("final stage does not start from the distroless base: %q", strings.SplitN(final[1:], "\n", 2)[0])
	}
	if regexp.MustCompile(`(?m)^RUN `).MatchString(final) {
		t.Error("final control plane stage has a RUN instruction; the distroless base has no shell")
	}
	for _, want := range []string{"USER 65532:65532", "COPY --from=softhsm /out/rootfs/ /",
		"COPY --from=build /out/zeroray-tools /usr/local/bin/zeroray-tools", `ENTRYPOINT ["/usr/local/bin/controlplane"]`} {
		if !strings.Contains(final, want) {
			t.Errorf("final control plane stage lacks %q", want)
		}
	}
	// Build-time check of the module in the final file tree, and the
	// package database entries for the SBOM and the scan.
	for _, want := range []string{`chroot /verify "$ld" --list`, "chroot --userspec=65532:65532 /verify",
		"zeroray-tools token-init", "/var/lib/dpkg/status.d/$pkg", "go build -trimpath -tags pkcs11 -ldflags \"-s -w\" -o /out/zeroray-tools ./deploy/cmd/zeroray-tools"} {
		if !strings.Contains(d, want) {
			t.Errorf("control plane Dockerfile lacks %q", want)
		}
	}

	// Every container of the chart that runs the control plane image calls
	// one of its two programs.
	cpImage := "ghcr.io/zerorayhq/zeroray/controlplane"
	objs := renderK3d(t, "--set", "database.bundled.enabled=true")
	seen := map[string]bool{}
	for _, o := range objs {
		spec := podSpec(o)
		if spec == nil {
			continue
		}
		for _, c := range append(list(spec, "initContainers"), list(spec, "containers")...) {
			if !strings.Contains(str(c, "image"), "/controlplane") {
				continue
			}
			seen[str(c, "name")] = true
			cmd := list(c, "command")
			if len(cmd) == 0 {
				continue // the image's entry point, the control plane binary
			}
			if p, _ := cmd[0].(string); p != "/usr/local/bin/controlplane" && p != "/usr/local/bin/zeroray-tools" {
				t.Errorf("%s/%s runs %v; the distroless control plane image has only controlplane and zeroray-tools", str(o, "metadata", "name"), str(c, "name"), cmd)
			}
			if get(c, "securityContext", "readOnlyRootFilesystem") != true || get(c, "securityContext", "runAsNonRoot") != true {
				t.Errorf("%s/%s: not non-root with a read-only root filesystem", str(o, "metadata", "name"), str(c, "name"))
			}
		}
	}
	for _, name := range []string{"token-init", "wait-for-database", "migrate", "controlplane"} {
		if !seen[name] {
			t.Errorf("no %s container with the control plane image (%s) rendered", name, cpImage)
		}
	}

	// The backup and restore scripts exec only zeroray-tools in pods of the
	// control plane image.
	for _, f := range []string{"deploy/backup/backup.sh", "deploy/backup/restore.sh", "deploy/backup/lib.sh"} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{`"/bin/sh"`, "-- /bin/sh", "-- tar ", "-- bash"} {
			if strings.Contains(string(b), banned) {
				t.Errorf("%s still runs %q in a pod", f, banned)
			}
		}
	}

	// The ray release image: Alpine for guacd, without apk at run time.
	b, err = os.ReadFile(filepath.Join(root, "deploy/ray/Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	r := string(b)
	if !strings.Contains(r, "FROM guacd AS guacd-runtime\nRUN apk --no-cache del apk-tools") {
		t.Error("the ray image's runtime stage does not remove apk-tools")
	}
	if !strings.Contains(r[strings.LastIndex(r, "\nFROM "):], "\nFROM guacd-runtime\n") {
		t.Error("the final ray stage does not start from guacd-runtime")
	}
	// The Kubernetes example runs it non-root with a read-only root
	// filesystem and an emptyDir on /tmp (HOME and TMPDIR of guacd).
	raw, err := os.ReadFile(filepath.Join(root, "deploy/kubernetes/ray.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	found := false
	for {
		var o map[string]any
		if err := dec.Decode(&o); err != nil {
			break
		}
		if o["kind"] != "Deployment" {
			continue
		}
		found = true
		spec := podSpec(o)
		c := list(spec, "containers")[0]
		if get(spec, "securityContext", "runAsNonRoot") != true || get(c, "securityContext", "readOnlyRootFilesystem") != true {
			t.Error("deploy/kubernetes/ray.yaml: ray not non-root with a read-only root filesystem")
		}
		tmp := false
		for _, m := range list(c, "volumeMounts") {
			tmp = tmp || str(m, "mountPath") == "/tmp"
		}
		if !tmp {
			t.Error("deploy/kubernetes/ray.yaml: no writable /tmp for guacd")
		}
		// The token's CA fingerprints come from the optional Secret key
		// ca-fingerprints (ADR-0094, NFR-SEC-03).
		if !deploymentReadsPin(t, raw) {
			t.Error("deploy/kubernetes/ray.yaml: ZERORAY_ENROLLMENT_CA_FINGERPRINTS not from the optional key ray-enrollment/ca-fingerprints")
		}
	}
	if !found {
		t.Error("deploy/kubernetes/ray.yaml has no Deployment")
	}
}

// TestNetworkPolicies_NFR_SEC_05 checks that the policies allow only the
// flows of section 4.1: every chart namespace denies by default, the data
// plane may only resolve names and reach its peers, and PostgreSQL accepts
// only the control plane.
func TestNetworkPolicies_NFR_SEC_05(t *testing.T) {
	objs := renderK3d(t)
	for _, ns := range []string{cpNS, dpNS, idpNS} {
		deny := find(t, objs, "NetworkPolicy", ns, "zeroray-default-deny")
		if len(get(deny, "spec", "podSelector").(map[string]any)) != 0 || len(list(deny, "spec", "policyTypes")) != 2 {
			t.Errorf("%s: default deny must select every pod for ingress and egress", ns)
		}
	}
	// Data plane egress: only the peer relay to its own replicas (DNS is a
	// separate policy that allows kube-dns only).
	dp := find(t, objs, "NetworkPolicy", dpNS, "zeroray-dataplane")
	egress := list(dp, "spec", "egress")
	if len(egress) != 1 {
		t.Fatalf("data plane egress rules = %d, want 1 (peer relay)", len(egress))
	}
	to := list(egress[0], "to")
	if len(to) != 1 || get(to[0], "namespaceSelector") != nil || get(to[0], "ipBlock") != nil {
		t.Errorf("data plane egress must stay inside its own namespace: %v", to)
	}
	dns := find(t, objs, "NetworkPolicy", dpNS, "zeroray-allow-dns")
	for _, rule := range list(dns, "spec", "egress") {
		for _, p := range list(rule, "to") {
			if str(p, "podSelector", "matchLabels", "k8s-app") != "kube-dns" {
				t.Errorf("DNS policy allows more than kube-dns: %v", p)
			}
		}
	}
	// Edge link: only the control plane may open 8443 on the data plane.
	var edgeFrom []any
	for _, rule := range list(dp, "spec", "ingress") {
		if p := list(rule, "ports"); len(p) == 1 && get(p[0], "port") == 8443 {
			edgeFrom = list(rule, "from")
		}
	}
	if len(edgeFrom) != 1 || str(edgeFrom[0], "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") != cpNS ||
		str(edgeFrom[0], "podSelector", "matchLabels", "app.kubernetes.io/component") != "controlplane" {
		t.Errorf("edge link ingress must come from control plane pods only: %v", edgeFrom)
	}
	// Ports open to clients exclude the data plane namespace by default, so
	// a policy added there later cannot open a path into management.
	// The k3d profile keeps the Admin API closed (adminIngressDefault deny);
	// render with "cluster" so the default "from" is checked here too.
	cp := find(t, renderK3d(t, "--set", "controlplane.networkPolicy.adminIngressDefault=cluster"), "NetworkPolicy", cpNS, "zeroray-controlplane")
	kc := find(t, objs, "NetworkPolicy", idpNS, "zeroray-keycloak")
	for _, rules := range [][]any{list(cp, "spec", "ingress"), list(kc, "spec", "ingress")} {
		if len(rules) == 0 {
			t.Fatal("no ingress rules")
		}
		for _, rule := range rules {
			// The k3d profile admits the K3s ServiceLB pods of the Keycloak
			// Service on 8080 (issue #102); TestKeycloakLoadBalancerPath_NFR_SEC_05
			// checks those peers.
			if !excludesNamespace(withoutLoadBalancerPeers(list(rule, "from")), dpNS) {
				t.Errorf("ingress rule %v does not exclude %s", rule, dpNS)
			}
		}
	}
	pg := find(t, objs, "NetworkPolicy", cpNS, "zeroray-postgresql")
	ing := list(pg, "spec", "ingress")
	if len(ing) != 1 {
		t.Fatalf("PostgreSQL ingress rules = %d, want 1", len(ing))
	}
	from := list(ing[0], "from")
	if len(from) != 1 || get(from[0], "namespaceSelector") != nil ||
		str(from[0], "podSelector", "matchLabels", "app.kubernetes.io/component") != "controlplane" {
		t.Errorf("PostgreSQL must accept only the control plane: %v", from)
	}
}

// adminAPIFrom returns the "from" peers of the control plane policy's rule
// for the Admin API port, and whether such a rule exists.
func adminAPIFrom(t *testing.T, objs []object) ([]any, bool) {
	t.Helper()
	cp := find(t, objs, "NetworkPolicy", cpNS, "zeroray-controlplane")
	for _, rule := range list(cp, "spec", "ingress") {
		for _, p := range list(rule, "ports") {
			if get(p, "port") == 10443 {
				return list(rule, "from"), true
			}
		}
	}
	return nil, false
}

// externalEgressRule returns the control plane's egress rule for the
// external ports (the one that opens TCP 443).
func externalEgressRule(t *testing.T, objs []object) any {
	t.Helper()
	cp := find(t, objs, "NetworkPolicy", cpNS, "zeroray-controlplane")
	for _, rule := range list(cp, "spec", "egress") {
		for _, p := range list(rule, "ports") {
			if get(p, "port") == 443 {
				return rule
			}
		}
	}
	t.Fatal("no control plane egress rule for TCP 443")
	return nil
}

// TestAdminIngressAndEgressDefaults_NFR_SEC_05 checks the production
// defaults of the control plane policy (issue #277): without listed peers
// the Admin API admits nobody (only kubectl port-forward reaches it),
// "cluster" restores the old every-namespace-but-the-DMZ rule, listed peers
// are used as given, and external egress can be limited to listed
// destinations.
func TestAdminIngressAndEgressDefaults_NFR_SEC_05(t *testing.T) {
	root := repoRoot(t)
	realm := "keycloak.bundled.realmTemplate=" + filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl")
	// values-k3d.yaml sets neither adminIngressFrom nor externalEgressTo, so
	// it shows the chart defaults (and uses kubectl port-forward itself).
	plain := renderK3d(t)
	if from, ok := adminAPIFrom(t, plain); ok {
		t.Errorf("chart defaults admit %v to the Admin API, want no peer (adminIngressDefault deny)", from)
	}
	from, ok := adminAPIFrom(t, renderK3d(t, "--set", "controlplane.networkPolicy.adminIngressDefault=cluster"))
	if !ok || !excludesNamespace(from, dpNS) {
		t.Errorf("adminIngressDefault=cluster: from = %v, want every namespace except %s", from, dpNS)
	}
	from, ok = adminAPIFrom(t, renderK3d(t, "--set", "controlplane.networkPolicy.adminIngressDefault=cluster",
		"--set-json", `controlplane.networkPolicy.adminIngressFrom=[{"ipBlock":{"cidr":"198.51.100.0/24"}}]`))
	if !ok || len(from) != 1 || str(from[0], "ipBlock", "cidr") != "198.51.100.0/24" {
		t.Errorf("listed peers: from = %v, want only the listed ipBlock (the list wins over the default)", from)
	}
	from, ok = adminAPIFrom(t, renderK3d(t, "--set-json", `controlplane.networkPolicy.adminIngressFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"ingress"}}}]`))
	if !ok || len(from) != 1 || str(from[0], "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") != "ingress" {
		t.Errorf("listed peers with the deny default: from = %v, want only the listed namespace", from)
	}
	if _, err := render(t, "-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"), "--set-file", realm,
		"--set", "controlplane.networkPolicy.adminIngressDefault=allow"); err == nil {
		t.Error("adminIngressDefault=allow rendered, want an error")
	}
	sn, err := render(t, "-f", filepath.Join(root, "deploy/helm/zeroray/values-single-node.yaml"), "--set", "baseDomain=demo.example.com", "--set-file", realm)
	if err != nil {
		t.Fatalf("helm template single-node: %v", err)
	}
	from, ok = adminAPIFrom(t, sn)
	installer, err := os.ReadFile(filepath.Join(root, "deploy/single-node/install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(installer), "\nFRONT_NS=zeroray-front\n") {
		t.Error("deploy/single-node/install.sh no longer names its front namespace zeroray-front; update values-single-node.yaml")
	}
	if !ok || len(from) != 1 || str(from[0], "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") != "zeroray-front" {
		t.Errorf("single-node: Admin API from = %v, want the front namespace only", from)
	}

	if to := list(externalEgressRule(t, plain), "to"); len(to) != 0 {
		t.Errorf("chart defaults limit external egress to %v, want any destination when externalEgressTo is empty", to)
	}
	limited := renderK3d(t, "--set-json", `controlplane.networkPolicy.externalEgressTo=[{"ipBlock":{"cidr":"192.0.2.10/32"}},{"ipBlock":{"cidr":"198.51.100.0/24"}}]`)
	to := list(externalEgressRule(t, limited), "to")
	if len(to) != 2 || str(to[0], "ipBlock", "cidr") != "192.0.2.10/32" || str(to[1], "ipBlock", "cidr") != "198.51.100.0/24" {
		t.Errorf("externalEgressTo: to = %v, want the two listed ipBlocks", to)
	}
}

// withoutLoadBalancerPeers drops the load balancer peers of the Keycloak
// policy: svclb pods in kube-system and single-address ipBlocks.
func withoutLoadBalancerPeers(from []any) []any {
	var out []any
	for _, p := range from {
		if str(p, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") == "kube-system" &&
			str(p, "podSelector", "matchLabels", "svccontroller.k3s.cattle.io/svcname") != "" {
			continue
		}
		if strings.HasSuffix(str(p, "ipBlock", "cidr"), "/32") {
			continue
		}
		out = append(out, p)
	}
	return out
}

// TestKeycloakLoadBalancerPath_NFR_SEC_05 checks the narrow rule that lets
// browsers reach the bundled Keycloak through k3d's load balancer (issue
// #102): only the svclb pods of the Keycloak Service and single node
// addresses are added, only to port 8080, never to the management port, and
// anything but an IPv4 address is rejected.
func TestKeycloakLoadBalancerPath_NFR_SEC_05(t *testing.T) {
	objs := renderK3d(t, "--set-json", `keycloak.bundled.loadBalancerSources.ips=["10.42.0.0","10.42.0.1","172.18.0.3"]`)
	kc := find(t, objs, "NetworkPolicy", idpNS, "zeroray-keycloak")
	var svclb, cidrs []string
	for _, rule := range list(kc, "spec", "ingress") {
		port := get(list(rule, "ports")[0], "port")
		for _, p := range list(rule, "from") {
			sel := str(p, "podSelector", "matchLabels", "svccontroller.k3s.cattle.io/svcname")
			cidr := str(p, "ipBlock", "cidr")
			if sel == "" && cidr == "" {
				continue
			}
			if port != 8080 {
				t.Errorf("load balancer peer %v on port %v, want 8080 only", p, port)
			}
			if sel != "" {
				if str(p, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") != "kube-system" ||
					str(p, "podSelector", "matchLabels", "svccontroller.k3s.cattle.io/svcnamespace") != idpNS {
					t.Errorf("svclb peer %v must select the Keycloak Service's pods in kube-system", p)
				}
				svclb = append(svclb, sel)
			}
			if cidr != "" {
				cidrs = append(cidrs, cidr)
			}
		}
	}
	if !slices.Equal(svclb, []string{"zeroray-keycloak"}) {
		t.Errorf("svclb peers = %v, want the zeroray-keycloak Service's", svclb)
	}
	if !slices.Equal(cidrs, []string{"10.42.0.0/32", "10.42.0.1/32", "172.18.0.3/32"}) {
		t.Errorf("ipBlock peers = %v, want the three node addresses as /32", cidrs)
	}
	// Without the k3d values nothing is added.
	plain := renderK3d(t, "--set", "keycloak.bundled.loadBalancerSources.k3sServiceLB=false")
	for _, rule := range list(find(t, plain, "NetworkPolicy", idpNS, "zeroray-keycloak"), "spec", "ingress") {
		if len(withoutLoadBalancerPeers(list(rule, "from"))) != len(list(rule, "from")) {
			t.Errorf("load balancer peers rendered without loadBalancerSources: %v", rule)
		}
	}
	for _, bad := range []string{`["10.42.0.0/16"]`, `["0.0.0.0/0"]`, `["keycloak"]`} {
		root := repoRoot(t)
		if _, err := render(t, "-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
			"--set-file", "keycloak.bundled.realmTemplate="+filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"),
			"--set-json", "keycloak.bundled.loadBalancerSources.ips="+bad); err == nil {
			t.Errorf("loadBalancerSources.ips=%s rendered, want an error", bad)
		}
	}
}

// excludesNamespace reports whether every peer is a namespace selector that
// excludes ns with NotIn.
func excludesNamespace(from []any, ns string) bool {
	if len(from) == 0 {
		return false
	}
	for _, peer := range from {
		ok := false
		for _, e := range list(peer, "namespaceSelector", "matchExpressions") {
			if str(e, "key") == "kubernetes.io/metadata.name" && str(e, "operator") == "NotIn" {
				for _, v := range list(e, "values") {
					ok = ok || v == ns
				}
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// TestGeneratedSecretsConsistent_NFR_OPS_01 checks that generated values are
// shared between the objects that need them (database role passwords,
// OIDC client secret in the realm) and that no realm placeholder is left.
func TestGeneratedSecretsConsistent_NFR_OPS_01(t *testing.T) {
	objs := renderK3d(t)
	gen := find(t, objs, "Secret", cpNS, "zeroray-generated")
	decode := func(o object, key string) string {
		b, err := base64.StdEncoding.DecodeString(str(o, "data", key))
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		return string(b)
	}
	db := find(t, objs, "Secret", cpNS, "zeroray-controlplane-database")
	if !strings.Contains(str(db, "stringData", "url"), ":"+decode(gen, "app-password")+"@") {
		t.Error("database URL does not use the generated runtime role password")
	}
	if !strings.Contains(str(db, "stringData", "migrations-url"), ":"+decode(gen, "migrate-password")+"@") {
		t.Error("migrations URL does not use the generated migration role password")
	}
	kc := find(t, objs, "Secret", idpNS, "zeroray-keycloak")
	realm := decode(kc, "zeroray-dev-realm.json")
	if strings.Contains(realm, "_PASSWORD@") || strings.Contains(realm, "@CLIENT_SECRET@") {
		t.Error("realm still contains placeholders")
	}
	if !strings.Contains(realm, decode(gen, "oidc-client-secret")) {
		t.Error("realm client secret differs from the generated OIDC client secret")
	}
	if gen["metadata"].(map[string]any)["annotations"].(map[string]any)["helm.sh/resource-policy"] != "keep" {
		t.Error("generated secret must be kept on uninstall")
	}
}

// TestInvalidValuesRejected_NFR_OPS_01 checks that contradictory values fail
// at render time instead of producing a broken install.
func TestInvalidValuesRejected_NFR_OPS_01(t *testing.T) {
	root := repoRoot(t)
	k3d := filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml")
	cases := map[string]struct {
		args []string
		want string
	}{
		"bundled and external database":    {[]string{"-f", k3d, "--set", "keycloak.bundled.enabled=false", "--set", "database.external.existingSecret=db"}, "mutually exclusive"},
		"keycloak without realm":           {[]string{"-f", k3d}, "needs keycloak.bundled.realmTemplate"},
		"two control planes with a token":  {[]string{"--set", "controlplane.replicas=2"}, "controlplane.replicas must be 1"},
		"key provider without token":       {[]string{"--set", "controlplane.pkcs11.enabled=false", "--set", "controlplane.pkcs11.keyProvider=true"}, "keyProvider needs"},
		"upgrade without generated secret": {[]string{"--is-upgrade"}, "not found during an upgrade"},
		"edge without join token":          {[]string{"--set", "dataplane.edge.enabled=true", "--set", "dataplane.edge.joinCAFingerprint=" + strings.Repeat("ab", 32)}, "needs dataplane.edge.joinTokenSecret"},
		"edge without join token key":      {[]string{"--set", "dataplane.edge.enabled=true", "--set", "dataplane.edge.joinTokenSecret=join", "--set", "dataplane.edge.joinTokenKey=", "--set", "dataplane.edge.joinCAFingerprint=" + strings.Repeat("ab", 32)}, "joinTokenKey must name"},
		"edge with a bad CA fingerprint":   {[]string{"--set", "dataplane.edge.enabled=true", "--set", "dataplane.edge.joinTokenSecret=join", "--set", "dataplane.edge.joinCAFingerprint=abc"}, "joinCAFingerprint must be"},
		// The control plane refuses edge_link targets without a database,
		// and without the internal CA or static edge_link files.
		"edge without a database":            {[]string{"--set", "dataplane.edge.enabled=true", "--set", "dataplane.edge.joinTokenSecret=join", "--set", "dataplane.edge.joinCAFingerprint=" + strings.Repeat("ab", 32), "--set", "controlplane.pkcs11.keyProvider=true"}, "needs the control plane database"},
		"edge without an edge link identity": {[]string{"--set", "dataplane.edge.enabled=true", "--set", "dataplane.edge.joinTokenSecret=join", "--set", "dataplane.edge.joinCAFingerprint=" + strings.Repeat("ab", 32), "--set", "database.external.existingSecret=db"}, "needs controlplane.pkcs11.keyProvider"},
		// WS2 authenticates Admin API callers only with the key store, so
		// the token would be refused.
		"break-glass token without key store":  {[]string{"--set", "controlplane.breakGlassToken.generate=true"}, "breakGlassToken needs controlplane.pkcs11.keyProvider"},
		"break-glass secret without key store": {[]string{"--set", "controlplane.breakGlassToken.existingSecret=bg"}, "breakGlassToken needs controlplane.pkcs11.keyProvider"},
		// The API server rejects the field on a ClusterIP service.
		"traffic policy on ClusterIP": {[]string{"--set", "controlplane.service.externalTrafficPolicy=Local"}, "externalTrafficPolicy applies only"},
		// The control plane's edge link hardcodes the peer relay port.
		"peer relay port other than 8444": {[]string{"--set", "dataplane.ports.peer=9444"}, "dataplane.ports.peer must be 8444"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := render(t, c.args...)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("render error = %v, want one containing %q", err, c.want)
			}
		})
	}
	if _, err := render(t); err != nil {
		t.Errorf("default values do not render: %v", err)
	}
}

// TestRayCompose_FR_CON_01 checks the ray Compose file: one
// hardened service that needs only the data plane URL and the enrollment
// token, passes the optional CA fingerprints on, publishes no port and
// keeps its state in a volume.
func TestRayCompose_FR_CON_01(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy/ray/compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	svc, ok := get(doc, "services", "ray").(map[string]any)
	if !ok {
		t.Fatal("service ray missing")
	}
	if svc["read_only"] != true {
		t.Error("root filesystem is writable")
	}
	if user, _ := svc["user"].(string); user == "" || strings.HasPrefix(user, "0") || strings.HasPrefix(user, "root") {
		t.Errorf("user = %q, want a non-root UID", user)
	}
	if drop := list(svc, "cap_drop"); len(drop) != 1 || drop[0] != "ALL" {
		t.Error("capabilities not dropped")
	}
	if _, ok := svc["ports"]; ok {
		t.Error("the ray must not publish ports (it only dials out, NFR-SEC-02)")
	}
	// The binary reads enrollment.dataplane_url and the env-only
	// enrollment.token (cmd/ray).
	env, _ := svc["environment"].(map[string]any)
	for key, input := range map[string]string{
		"ZERORAY_ENROLLMENT_DATAPLANE_URL": "${ZERORAY_DATAPLANE_URL",
		"ZERORAY_ENROLLMENT_TOKEN":         "${ZERORAY_ENROLLMENT_TOKEN",
	} {
		if s, _ := env[key].(string); !strings.HasPrefix(s, input) {
			t.Errorf("environment %s = %q, want it from %s}", key, s, input)
		}
	}
	// The token's CA fingerprints are passed through, empty by default so
	// that an unset variable keeps trust on first use (ADR-0094, NFR-SEC-03).
	if s, _ := env["ZERORAY_ENROLLMENT_CA_FINGERPRINTS"].(string); s != "${ZERORAY_ENROLLMENT_CA_FINGERPRINTS:-}" {
		t.Errorf("environment ZERORAY_ENROLLMENT_CA_FINGERPRINTS = %q, want the optional pass-through", s)
	}
	if vols := list(svc, "volumes"); len(vols) != 1 || !strings.HasSuffix(vols[0].(string), ":/var/lib/zeroray/ray") {
		t.Errorf("ray state volume = %v, want one at the default state_dir /var/lib/zeroray/ray", vols)
	}
	if test := list(svc, "healthcheck", "test"); len(test) < 2 || test[len(test)-1] != "healthcheck" ||
		test[len(test)-2] != "/usr/local/bin/zeroray-ray-entrypoint" {
		t.Errorf("healthcheck = %v, want the entry point's healthcheck (guacd and ray)", test)
	}
}

// TestRayImageGuacd_FR_CON_01 checks the ray image with guacd
// (ADR-0035, FR-ACC-03): guacd comes from a digest-pinned upstream image,
// listens on the loopback interface only, and the image runs as the same
// non-root user as the static image.
func TestRayImageGuacd_FR_CON_01(t *testing.T) {
	root := repoRoot(t)
	df, err := os.ReadFile(filepath.Join(root, "deploy/ray/Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	ep, err := os.ReadFile(filepath.Join(root, "deploy/ray/entrypoint.sh"))
	if err != nil {
		t.Fatal(err)
	}
	d := string(df)
	// guacd is built from the pinned source release on a pinned, supported
	// Alpine base (issue #256, threat model F13), not on the end-of-life
	// upstream guacd image.
	if !regexp.MustCompile(`(?m)^FROM docker\.io/library/alpine:3\.\d+@sha256:[0-9a-f]{64} AS guacd-build$`).MatchString(d) {
		t.Error("the guacd base is not pinned to an Alpine release and digest")
	}
	if !regexp.MustCompile(`ARG GUACAMOLE_SERVER_SHA256=[0-9a-f]{64}`).MatchString(d) || !regexp.MustCompile(`ARG LIBTELNET_SHA256=[0-9a-f]{64}`).MatchString(d) ||
		!strings.Contains(d, "sha256sum -c") {
		t.Error("the guacd source archives are not checked against pinned SHA-256 digests")
	}
	if strings.Contains(d, strings.Repeat("0", 64)) {
		t.Error("a guacd source digest is a placeholder")
	}
	if strings.Contains(d, "guacamole/guacd:") || strings.Contains(d, "openssl1.1") {
		t.Error("the ray image still uses the upstream guacd image or OpenSSL 1.1")
	}
	for _, want := range []string{"USER 65532:65532", "COPY --from=ray /usr/local/bin/ray",
		`ENTRYPOINT ["/usr/local/bin/zeroray-ray-entrypoint"]`} {
		if !strings.Contains(d, want) {
			t.Errorf("Dockerfile lacks %q", want)
		}
	}
	e := string(ep)
	if !strings.Contains(e, "GUACD_ADDR=127.0.0.1") || !strings.Contains(e, `-b "$GUACD_ADDR"`) || strings.Contains(e, "0.0.0.0") {
		t.Error("guacd must bind 127.0.0.1 only")
	}
	if !strings.Contains(e, `-l "$GUACD_PORT"`) || !strings.Contains(e, "GUACD_PORT=4822") {
		t.Error("guacd must listen on 4822, where internal/ray/remote dials it")
	}
}

// TestRayImageHostKeyPref_FR_ACC_03 checks how the ray image ships the
// host key preference library of ADR-0050 decision 11 (issue #71): it is
// compiled in a stage of its own, so the final image has no compiler; it is
// copied read-only; it is preloaded into guacd only, never into the ray; and
// a guacd bump is flagged to re-verify it.
func TestRayImageHostKeyPref_FR_ACC_03(t *testing.T) {
	root := repoRoot(t)
	df, err := os.ReadFile(filepath.Join(root, "deploy/ray/Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	ep, err := os.ReadFile(filepath.Join(root, "deploy/ray/entrypoint.sh"))
	if err != nil {
		t.Fatal(err)
	}
	d := string(df)
	const so = "/opt/zeroray/lib/zeroray-hostkey-pref.so"

	// The final stage starts at the last FROM.
	i := strings.LastIndex(d, "\nFROM ")
	if i < 0 {
		t.Fatal("Dockerfile has no stage")
	}
	final := d[i:]
	for _, banned := range []string{"apk ", "gcc", "musl-dev", "clang", " cc "} {
		if strings.Contains(final, banned) {
			t.Errorf("final ray image stage mentions %q; the compiler must stay in the build stage", banned)
		}
	}
	if !strings.Contains(final, "COPY --from=hostkeypref --chmod=0444 /out/zeroray-hostkey-pref.so "+so) {
		t.Errorf("final stage does not copy the library read-only (0444) to %s", so)
	}
	if !strings.Contains(d, "FROM guacd AS hostkeypref") {
		t.Error("the library is not built on the guacd stage of the image")
	}
	j := strings.Index(d, "ARG GUACAMOLE_SERVER_VERSION=")
	if j < 0 || !strings.Contains(d[:j], "re-verify deploy/ray/hostkey-pref") {
		t.Error("GUACAMOLE_SERVER_VERSION lacks the note to re-verify hostkey-pref on a guacd bump")
	}

	var preload []string
	for _, line := range strings.Split(string(ep), "\n") {
		if l := strings.TrimSpace(line); !strings.HasPrefix(l, "#") && strings.Contains(l, "LD_PRELOAD") {
			preload = append(preload, l)
		}
	}
	if len(preload) != 1 || !strings.HasPrefix(preload[0], "LD_PRELOAD="+so+` "$GUACD" `) {
		t.Errorf("LD_PRELOAD must be set on the guacd command only, got %q", preload)
	}
	if strings.Contains(string(ep), "export LD_PRELOAD") {
		t.Error("LD_PRELOAD is exported, so the ray would load the library too")
	}
}

// TestRemoteTargetsCompose_FR_ACC_03 checks the sample remote-access targets
// for WS6 (issue #115): one service per protocol, reachable only through the
// ray, with dropped capabilities and the password from the
// environment, never from the file.
func TestRemoteTargetsCompose_FR_ACC_03(t *testing.T) {
	doc := readCompose(t, "compose.targets.yaml")
	for name, target := range map[string]string{"target-ssh": "ssh", "target-telnet": "telnet", "target-vnc": "vnc", "target-rdp": "rdp"} {
		svc, ok := get(doc, "services", name).(map[string]any)
		if !ok {
			t.Errorf("service %s missing", name)
			continue
		}
		if _, ok := svc["ports"]; ok {
			t.Errorf("%s publishes a port; targets must be reachable only through the ray", name)
		}
		if drop := list(svc, "cap_drop"); len(drop) != 1 || drop[0] != "ALL" {
			t.Errorf("%s: capabilities not dropped", name)
		}
		for _, c := range list(svc, "cap_add") {
			if c == "SYS_ADMIN" || c == "NET_ADMIN" || c == "ALL" {
				t.Errorf("%s adds %v", name, c)
			}
		}
		if opts := list(svc, "security_opt"); len(opts) != 1 || opts[0] != "no-new-privileges:true" {
			t.Errorf("%s: security_opt = %v", name, opts)
		}
		if pw := str(svc, "environment", "TARGET_PASSWORD"); !strings.HasPrefix(pw, "${ZERORAY_TARGET_PASSWORD:?") {
			t.Errorf("%s: TARGET_PASSWORD = %q, want it required from ZERORAY_TARGET_PASSWORD", name, pw)
		}
		if str(svc, "build", "context") != "../targets" || str(svc, "build", "target") != target {
			t.Errorf("%s: build = %v, want ../targets target %s", name, svc["build"], target)
		}
	}
	df, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy/targets/Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(df), "ubuntu:24.04@sha256:") {
		t.Error("target base image is not pinned by digest")
	}
}

func readCompose(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy/ray", name))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// TestRayComposeK3dTarget_FR_CON_01 checks the k3d overlay: the
// ray resolves the tunnel host to the Docker host, and the sample web
// target that the end-to-end tests reach through the ray is hardened,
// sits on the ray's private network and publishes no port.
func TestRayComposeK3dTarget_FR_CON_01(t *testing.T) {
	doc := readCompose(t, "compose.k3d.yaml")
	hosts := list(doc, "services", "ray", "extra_hosts")
	if len(hosts) != 1 || !strings.HasSuffix(hosts[0].(string), ":host-gateway") {
		t.Errorf("ray extra_hosts = %v, want the tunnel host on host-gateway", hosts)
	}
	target, ok := get(doc, "services", "target-web").(map[string]any)
	if !ok {
		t.Fatal("service target-web missing")
	}
	if img, _ := target["image"].(string); !strings.Contains(img, ":v") || !strings.Contains(img, "@sha256:") {
		t.Errorf("target image %q is not pinned to a release and digest", img)
	}
	if cmd := list(target, "command"); len(cmd) != 2 || cmd[0] != "--port" || cmd[1] != "8080" {
		t.Errorf("target command = %v, want [--port 8080] (ZERORAY_E2E_TARGET_PORT)", cmd)
	}
	if target["read_only"] != true || target["user"] != "65532:65532" {
		t.Error("target must run read-only as 65532")
	}
	if drop := list(target, "cap_drop"); len(drop) != 1 || drop[0] != "ALL" {
		t.Error("target capabilities not dropped")
	}
	if _, ok := target["ports"]; ok {
		t.Error("the target must be reachable only through the ray")
	}
	ca := readCompose(t, "compose.server-ca.yaml")
	if s := str(ca, "services", "ray", "environment", "ZERORAY_RAY_SERVER_CA_FILE"); s == "" {
		t.Error("server CA overlay does not set ZERORAY_RAY_SERVER_CA_FILE")
	}
}

// TestDataplaneEdgeStatelessJoin_NFR_HA_01 checks the chart side of
// stateless data plane replicas (issue #64): dataplane.edge.enabled renders
// the edge listener configuration the WS4 binary validates, every replica
// joins under its pod name with the shared reusable token from a Secret
// file, and the identity sits on a per-pod volume, so a rescheduled pod
// joins again. Rendering only: two replicas becoming ready and a rolling
// restart on k3d are still pending, because they need the WS1 edge link
// dialer and the WS11 data plane tokens (issue #64).
func TestDataplaneEdgeStatelessJoin_NFR_HA_01(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	objs := renderK3d(t, "--set", "dataplane.edge.enabled=true",
		"--set", "dataplane.edge.joinTokenSecret=join", "--set", "dataplane.edge.joinCAFingerprint="+fp)
	cm := find(t, objs, "ConfigMap", dpNS, "zeroray-dataplane")
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(str(cm, "data", "config.yaml")), &cfg); err != nil {
		t.Fatal(err)
	}
	if str(cfg, "edge", "listen_addr") != ":8443" || str(cfg, "edge", "join_ca_fingerprint") != fp {
		t.Errorf("edge config = %v", get(cfg, "edge"))
	}
	// The peer relay (ADR-0039) listens on the port the Service, the
	// containerPort and the NetworkPolicy open; without it a request on a
	// replica that does not hold the tunnel fails (target_unreachable).
	if str(cfg, "edge", "peer_listen_addr") != ":8444" {
		t.Errorf("edge.peer_listen_addr = %q, want :8444", str(cfg, "edge", "peer_listen_addr"))
	}
	for _, k := range []string{"cert_file", "key_file", "client_ca_file"} {
		if !strings.HasPrefix(str(cfg, "edge", "tls", k), "/var/lib/zeroray/edge/") {
			t.Errorf("edge.tls.%s = %q, want it on the identity volume", k, str(cfg, "edge", "tls", k))
		}
	}
	spec := podSpec(find(t, objs, "Deployment", dpNS, "zeroray-dataplane"))
	main := list(spec, "containers")[0]
	env := map[string]any{}
	for _, e := range list(main, "env") {
		env[str(e, "name")] = e
	}
	if str(env["ZERORAY_EDGE_REPLICA"], "valueFrom", "fieldRef", "fieldPath") != "metadata.name" {
		t.Error("ZERORAY_EDGE_REPLICA must come from the pod name")
	}
	if str(env["ZERORAY_EDGE_JOIN_TOKEN_FILE"], "value") == "" {
		t.Error("join token file not passed")
	}
	mounts := map[string]bool{}
	for _, m := range list(main, "volumeMounts") {
		mounts[str(m, "mountPath")] = true
	}
	if !mounts["/var/lib/zeroray/edge"] {
		t.Error("edge identity volume not mounted")
	}
	// Without a static certificate the public listener still runs, with
	// certificates from the control plane.
	dobjs, err := render(t, "--set", "dataplane.edge.enabled=true",
		"--set", "dataplane.edge.joinTokenSecret=join", "--set", "dataplane.edge.joinCAFingerprint="+fp,
		"--set", "database.external.existingSecret=db", "--set", "controlplane.pkcs11.keyProvider=true")
	if err != nil {
		t.Fatal(err)
	}
	var dcfg map[string]any
	if err := yaml.Unmarshal([]byte(str(find(t, dobjs, "ConfigMap", dpNS, "zeroray-dataplane"), "data", "config.yaml")), &dcfg); err != nil {
		t.Fatal(err)
	}
	if str(dcfg, "server", "listen_addr") != ":10443" || get(dcfg, "server", "tls") != nil {
		t.Errorf("server config without a static certificate = %v, want the public listener without tls", get(dcfg, "server"))
	}
	// Off by default: no edge block, so the binary does not ask for a token.
	objs = renderK3d(t)
	cm = find(t, objs, "ConfigMap", dpNS, "zeroray-dataplane")
	if strings.Contains(str(cm, "data", "config.yaml"), "edge:") {
		t.Error("edge configuration rendered while dataplane.edge.enabled=false")
	}
}

// controlplaneEnv returns the control plane container's environment by name.
func controlplaneEnv(t *testing.T, objs []object) map[string]any {
	t.Helper()
	main := list(podSpec(find(t, objs, "Deployment", cpNS, "zeroray-controlplane")), "containers")[0]
	env := map[string]any{}
	for _, e := range list(main, "env") {
		env[str(e, "name")] = e
	}
	return env
}

// TestBreakGlassTokenForCI_NFR_OPS_01 checks the bootstrap admin
// credential for CI (WS2 identity.break_glass_token): the k3d profile
// generates it once into the kept Secret and passes it as a file; the
// default values leave this standing admin credential off.
func TestBreakGlassTokenForCI_NFR_OPS_01(t *testing.T) {
	objs := renderK3d(t)
	gen := find(t, objs, "Secret", cpNS, "zeroray-generated")
	tok, err := base64.StdEncoding.DecodeString(str(gen, "data", "break-glass-token"))
	if err != nil || len(tok) < 32 {
		t.Fatalf("generated break-glass token has %d characters, want at least 32", len(tok))
	}
	env := controlplaneEnv(t, objs)
	if str(env["ZERORAY_IDENTITY_BREAK_GLASS_TOKEN_FILE"], "value") != "/etc/zeroray/secrets/break-glass-token" {
		t.Error("control plane does not get the break-glass token file")
	}
	if _, ok := env["ZERORAY_IDENTITY_BREAK_GLASS_TOKEN"]; ok {
		t.Error("the token must not be passed as a plain environment value")
	}
	tokenItem := func(objs []object) map[string]any {
		for _, v := range list(podSpec(find(t, objs, "Deployment", cpNS, "zeroray-controlplane")), "volumes") {
			for _, src := range list(v, "projected", "sources") {
				for _, it := range list(src, "secret", "items") {
					if str(it, "path") == "break-glass-token" {
						return map[string]any{"secret": str(src, "secret", "name"), "key": str(it, "key")}
					}
				}
			}
		}
		return nil
	}
	if it := tokenItem(objs); it == nil || it["secret"] != "zeroray-generated" || it["key"] != "break-glass-token" {
		t.Errorf("projected break-glass token item = %v, want key break-glass-token from zeroray-generated", it)
	}
	// An operator Secret wins over generate, and no token is generated then.
	objs = renderK3d(t, "--set", "controlplane.breakGlassToken.existingSecret=bg")
	if it := tokenItem(objs); it == nil || it["secret"] != "bg" || it["key"] != "token" {
		t.Errorf("projected break-glass token item = %v, want key token from bg", it)
	}
	if str(find(t, objs, "Secret", cpNS, "zeroray-generated"), "data", "break-glass-token") != "" {
		t.Error("break-glass token generated although existingSecret is set")
	}
	objs, err = render(t)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := controlplaneEnv(t, objs)["ZERORAY_IDENTITY_BREAK_GLASS_TOKEN_FILE"]; ok {
		t.Error("default values must not enable the break-glass token")
	}
}

// TestAdminAPIServiceOptions_NFR_OPS_01 checks the Admin API service
// options that keep the client address and a certificate usable through a
// local port-forward: externalTrafficPolicy Local on a LoadBalancer (the
// failed-login rate limit is per client address, section 8.3), and the
// localhost name in the self-signed certificate.
func TestAdminAPIServiceOptions_NFR_OPS_01(t *testing.T) {
	objs, err := render(t, "--set", "controlplane.service.type=LoadBalancer", "--set", "controlplane.service.externalTrafficPolicy=Local")
	if err != nil {
		t.Fatal(err)
	}
	if str(find(t, objs, "Service", cpNS, "zeroray-controlplane"), "spec", "externalTrafficPolicy") != "Local" {
		t.Error("externalTrafficPolicy not rendered for a LoadBalancer service")
	}
	objs, err = render(t)
	if err != nil {
		t.Fatal(err)
	}
	if get(find(t, objs, "Service", cpNS, "zeroray-controlplane"), "spec", "externalTrafficPolicy") != nil {
		t.Error("externalTrafficPolicy rendered by default")
	}
	raw, err := base64.StdEncoding.DecodeString(str(find(t, renderK3d(t), "Secret", cpNS, "zeroray-controlplane-api-tls"), "data", "tls.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("API certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(cert.DNSNames, "localhost") {
		t.Errorf("API certificate names %v, want localhost for the port-forward", cert.DNSNames)
	}
}

// TestControlPlaneEdgeLinkTargets_NFR_HA_01 checks that enabling the data
// plane edge also points the control plane's edge link dialer at the
// headless service, so it keeps one link per replica (section 5.13), and
// that the k3d profile uses the PKCS#11 master key WS2 and WS3 need.
func TestControlPlaneEdgeLinkTargets_NFR_HA_01(t *testing.T) {
	cfgOf := func(objs []object) map[string]any {
		var cfg map[string]any
		if err := yaml.Unmarshal([]byte(str(find(t, objs, "ConfigMap", cpNS, "zeroray-controlplane"), "data", "config.yaml")), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	off := cfgOf(renderK3d(t))
	if get(off, "edge_link") != nil {
		t.Error("edge_link rendered while dataplane.edge.enabled=false")
	}
	if str(off, "key_provider", "type") != "pkcs11" {
		t.Error("k3d profile does not use the PKCS#11 master key")
	}
	on := cfgOf(renderK3d(t, "--set", "dataplane.edge.enabled=true", "--set", "dataplane.edge.joinTokenSecret=join",
		"--set", "dataplane.edge.joinCAFingerprint="+strings.Repeat("ab", 32)))
	targets := list(on, "edge_link", "targets")
	if len(targets) != 1 || targets[0] != "zeroray-dataplane-edge.zeroray-dataplane.svc.cluster.local.:8443" {
		t.Errorf("edge_link.targets = %v, want the headless edge service on 8443", targets)
	}
}

func controlPlaneConfig(t *testing.T, objs []object) map[string]any {
	t.Helper()
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(str(find(t, objs, "ConfigMap", cpNS, "zeroray-controlplane"), "data", "config.yaml")), &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// The control plane derives the portal, tunnel and application hostnames
// from base_domain (section 5.4). Without it the data planes get no tunnel
// route, so an installation from the chart cannot serve rays
// (issue #90).
func TestControlPlaneBaseDomain_NFR_OPS_01(t *testing.T) {
	if got := str(controlPlaneConfig(t, renderK3d(t)), "base_domain"); got != "zeroray.localhost" {
		t.Errorf("k3d base_domain = %q, want zeroray.localhost", got)
	}
	objs, err := render(t, "--set", "baseDomain=access.example.test")
	if err != nil {
		t.Fatalf("helm template: %v", err)
	}
	if got := str(controlPlaneConfig(t, objs), "base_domain"); got != "access.example.test" {
		t.Errorf("base_domain = %q, want access.example.test", got)
	}
}

// The bundled Keycloak of the k3d profile is a plain HTTP OIDC issuer, so
// only that development profile accepts insecure issuers.
func TestK3dKeycloakIssuer_FR_IDN_01(t *testing.T) {
	if get(controlPlaneConfig(t, renderK3d(t)), "identity", "allow_insecure_issuers") != true {
		t.Error("k3d profile does not set identity.allow_insecure_issuers")
	}
	objs, err := render(t)
	if err != nil {
		t.Fatalf("helm template: %v", err)
	}
	if get(controlPlaneConfig(t, objs), "identity", "allow_insecure_issuers") != nil {
		t.Error("identity.allow_insecure_issuers rendered outside the k3d profile")
	}
}

// TestControlPlaneUpstreamTrust_FR_CRT_03 checks the private ACME root for
// upstream HTTPS targets: unset by default, and with a ConfigMap or a Secret
// it is mounted read-only and named in upstream_trust.private_ca_file.
func TestControlPlaneUpstreamTrust_FR_CRT_03(t *testing.T) {
	if get(controlPlaneConfig(t, renderK3d(t, "--set", "acmeCA.enabled=false")), "upstream_trust") != nil {
		t.Error("upstream_trust set without controlplane.upstreamTrust.privateCA or acmeCA")
	}
	for _, src := range []string{"configMap", "secret"} {
		objs := renderK3d(t, "--set", "controlplane.upstreamTrust.privateCA."+src+"=external-root")
		file := str(controlPlaneConfig(t, objs), "upstream_trust", "private_ca_file")
		if file != "/etc/zeroray/upstream-trust/private-ca.crt" {
			t.Fatalf("%s: private_ca_file = %q", src, file)
		}
		dep := find(t, objs, "Deployment", cpNS, "zeroray-controlplane")
		var mounted, vol bool
		for _, c := range list(dep, "spec", "template", "spec", "containers") {
			for _, m := range list(c, "volumeMounts") {
				if str(m, "name") == "upstream-trust" && str(m, "mountPath") == "/etc/zeroray/upstream-trust" && get(m, "readOnly") == true {
					mounted = true
				}
			}
		}
		for _, v := range list(dep, "spec", "template", "spec", "volumes") {
			if str(v, "name") != "upstream-trust" {
				continue
			}
			name := str(v, "configMap", "name")
			if src == "secret" {
				name = str(v, "secret", "secretName")
			}
			items := list(v, map[string]string{"configMap": "configMap", "secret": "secret"}[src], "items")
			vol = name == "external-root" && len(items) == 1 && str(items[0], "key") == "ca.crt" && str(items[0], "path") == "private-ca.crt"
		}
		if !mounted || !vol {
			t.Errorf("%s: private CA volume mounted=%v volume=%v", src, mounted, vol)
		}
	}
	root := repoRoot(t)
	if _, err := render(t, "-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
		"--set-file", "keycloak.bundled.realmTemplate="+filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"),
		"--set", "controlplane.upstreamTrust.privateCA.configMap=a", "--set", "controlplane.upstreamTrust.privateCA.secret=b"); err == nil {
		t.Error("both configMap and secret rendered, want an error")
	}
}

// TestKeycloakRealmAMR_FR_IDN_04 checks that the bundled realm issues the
// "amr" claim for MFA-per-policy rules (issue #127): the client has one AMR
// mapper, the realm's browser flow runs the password and OTP forms with the
// reference values pwd and otp, kept for the SSO session's lifetime, also
// when the realm file brings its own flow without a max age (WS0 fixture,
// #126), and keycloak.bundled.amr.enabled=false leaves the realm file as it
// is.
func TestKeycloakRealmAMR_FR_IDN_04(t *testing.T) {
	root := repoRoot(t)
	fixture := filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl")
	realmOf := func(objs []object) map[string]any {
		kc := find(t, objs, "Secret", idpNS, "zeroray-keycloak")
		b, err := base64.StdEncoding.DecodeString(str(kc, "data", "zeroray-dev-realm.json"))
		if err != nil {
			t.Fatal(err)
		}
		var r map[string]any
		if err := yaml.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	renderRealm := func(file string, extra ...string) map[string]any {
		args := append([]string{"-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
			"--set-file", "keycloak.bundled.realmTemplate=" + file}, extra...)
		objs, err := render(t, args...)
		if err != nil {
			t.Fatalf("helm template: %v", err)
		}
		return realmOf(objs)
	}
	// isFlow reads Keycloak's export key "autheticatorFlow" (sic) as well
	// as the corrected "authenticatorFlow".
	isFlow := func(e any) bool { return get(e, "autheticatorFlow") == true || get(e, "authenticatorFlow") == true }
	check := func(name string, r map[string]any) {
		t.Helper()
		var amrMappers int
		for _, c := range list(r, "clients") {
			if str(c, "clientId") != "zeroray-controlplane" {
				continue
			}
			for _, m := range list(c, "protocolMappers") {
				if str(m, "protocolMapper") == "oidc-amr-mapper" {
					amrMappers++
					for _, k := range []string{"id.token.claim", "access.token.claim"} {
						if str(m, "config", k) != "true" {
							t.Errorf("%s: AMR mapper %s = %q, want true", name, k, str(m, "config", k))
						}
					}
				}
			}
		}
		if amrMappers != 1 {
			t.Errorf("%s: zeroray-controlplane has %d AMR mappers, want 1", name, amrMappers)
		}
		flows := map[string]any{}
		for _, f := range list(r, "authenticationFlows") {
			flows[str(f, "alias")] = f
		}
		configs := map[string]any{}
		for _, c := range list(r, "authenticatorConfig") {
			configs[str(c, "alias")] = c
		}
		refs := map[string]string{}
		var walk func(alias string)
		walk = func(alias string) {
			f, ok := flows[alias]
			if !ok {
				t.Fatalf("%s: flow %q missing", name, alias)
			}
			for _, e := range list(f, "authenticationExecutions") {
				if isFlow(e) {
					// The setup subflow's OTP form only adds the
					// CONFIGURE_TOTP action; checked below.
					if str(e, "flowAlias") != "zeroray browser second factor setup" {
						walk(str(e, "flowAlias"))
					}
					continue
				}
				a := str(e, "authenticator")
				if a != "auth-username-password-form" && a != "auth-otp-form" && a != "webauthn-authenticator" {
					continue
				}
				// The password is required; the second step offers TOTP and a
				// security key as alternatives.
				want := "REQUIRED"
				if alias == "zeroray browser otp" && a != "auth-username-password-form" {
					want = "ALTERNATIVE"
				}
				if str(e, "requirement") != want {
					t.Errorf("%s: %s is %s, want %s", name, a, str(e, "requirement"), want)
				}
				cfg := configs[str(e, "authenticatorConfig")]
				refs[a] = str(cfg, "config", "default.reference.value")
				if got := str(cfg, "config", "default.reference.maxAge"); got != "36000" {
					t.Errorf("%s: %s maxAge = %q, want the SSO session maximum 36000", name, a, got)
				}
			}
		}
		walk(str(r, "browserFlow"))
		if refs["auth-username-password-form"] != "pwd" || refs["auth-otp-form"] != "otp" || refs["webauthn-authenticator"] != "hwk" {
			t.Errorf("%s: reference values = %v, want pwd, otp and hwk", name, refs)
		}
		// A login that used no second factor sets up TOTP (or, with the
		// role zeroray-security-key, a security key), and that login counts
		// as a second factor (issue #169): the OTP form adds the
		// CONFIGURE_TOTP action (the WebAuthn authenticator
		// webauthn-register), then allow access records "otp" ("hwk").
		var forms, setupExec any
		for _, e := range list(flows["zeroray browser forms"], "authenticationExecutions") {
			if str(e, "flowAlias") == "zeroray browser second factor setup" {
				forms, setupExec = flows["zeroray browser forms"], e
			}
		}
		if forms == nil || str(setupExec, "requirement") != "CONDITIONAL" {
			t.Fatalf("%s: zeroray browser forms has no CONDITIONAL setup subflow", name)
		}
		var cond, used string
		var subs []string
		for _, e := range list(flows["zeroray browser second factor setup"], "authenticationExecutions") {
			if str(e, "authenticator") == "conditional-credential" {
				cond = str(configs[str(e, "authenticatorConfig")], "config", "included")
				used = str(configs[str(e, "authenticatorConfig")], "config", "credentials")
			}
			if isFlow(e) {
				subs = append(subs, str(e, "flowAlias"))
			}
		}
		if cond != "false" || used != "otp##webauthn" || len(subs) != 2 {
			t.Fatalf("%s: setup subflow condition included=%q credentials=%q, subflows %v; want no otp or webauthn used and two subflows", name, cond, used, subs)
		}
		// Without the role zeroray-security-key: TOTP; with it: a security key.
		for _, sub := range subs {
			order, negate, ref := []string{}, "", ""
			for _, e := range list(flows[sub], "authenticationExecutions") {
				order = append(order, str(e, "authenticator"))
				if str(e, "requirement") != "REQUIRED" {
					t.Errorf("%s: %s in %s is %s, want REQUIRED", name, str(e, "authenticator"), sub, str(e, "requirement"))
				}
				cfg := configs[str(e, "authenticatorConfig")]
				switch str(e, "authenticator") {
				case "conditional-user-role":
					if str(cfg, "config", "condUserRole") != "zeroray-security-key" {
						t.Errorf("%s: %s role condition = %v, want zeroray-security-key", name, sub, cfg)
					}
					negate = str(cfg, "config", "negate")
				case "allow-access-authenticator":
					ref = str(cfg, "config", "default.reference.value")
					if str(cfg, "config", "default.reference.maxAge") != "36000" {
						t.Errorf("%s: %s allow access config = %v, want 36000 seconds", name, sub, cfg)
					}
				}
			}
			want, wantRef := []string{"conditional-user-role", "auth-otp-form", "allow-access-authenticator"}, "otp"
			if negate == "false" {
				want, wantRef = []string{"conditional-user-role", "webauthn-authenticator", "allow-access-authenticator"}, "hwk"
			}
			if !slices.Equal(order, want) || ref != wantRef {
				t.Errorf("%s: %s = %v recording %q, want %v recording %q", name, sub, order, ref, want, wantRef)
			}
		}
	}
	check("fixture", renderRealm(fixture))

	// A realm file with its own flow (as WS0's fixture has it) whose
	// reference values lack a max age: the flow is kept and the max age
	// added.
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var own map[string]any
	if err := yaml.Unmarshal(raw, &own); err != nil {
		t.Fatal(err)
	}
	stripped := renderRealm(fixture)
	for _, c := range list(stripped, "authenticatorConfig") {
		delete(get(c, "config").(map[string]any), "default.reference.maxAge")
	}
	own["browserFlow"] = stripped["browserFlow"]
	own["authenticationFlows"] = stripped["authenticationFlows"]
	own["authenticatorConfig"] = stripped["authenticatorConfig"]
	b, err := yaml.Marshal(own)
	if err != nil {
		t.Fatal(err)
	}
	// helm's --set-file wants JSON for the realm; YAML 1.2 flow output of
	// the decoded document is not JSON, so convert through encoding/json.
	ownFile := filepath.Join(t.TempDir(), "realm.json")
	if err := os.WriteFile(ownFile, yamlToJSON(t, b), 0o600); err != nil {
		t.Fatal(err)
	}
	kept := renderRealm(ownFile)
	if len(list(kept, "authenticationFlows")) != len(list(own, "authenticationFlows")) {
		t.Errorf("own flows not kept: %d flows, want %d", len(list(kept, "authenticationFlows")), len(list(own, "authenticationFlows")))
	}
	check("own flow without maxAge", kept)

	// Disabled: the realm file's flows and browser flow are untouched.
	off := renderRealm(fixture, "--set", "keycloak.bundled.amr.enabled=false")
	var fix map[string]any
	if err := yaml.Unmarshal(raw, &fix); err != nil {
		t.Fatal(err)
	}
	if off["browserFlow"] != fix["browserFlow"] || len(list(off, "authenticationFlows")) != len(list(fix, "authenticationFlows")) ||
		len(list(off, "authenticatorConfig")) != len(list(fix, "authenticatorConfig")) {
		t.Error("amr.enabled=false changes the realm's flows")
	}
}

// TestKeycloakRealmSecondFactor_FR_IDN_04 checks the second factor of the
// bundled realm (issue #68, section 9 Demo row): with the demo profile's
// default keycloak.bundled.secondFactor=webauthn the imported realm accepts
// a security key (amr hwk) first and TOTP (amr otp) as the alternative,
// makes a user who used no second factor set one up, counts that setup
// login as the factor it set up (issue #169), refuses password grants, and uses the flow and configuration aliases of the realm scripts
// (deploy/single-node/install.sh, deploy/kubernetes/keycloak-realm-setup.sh,
// test/fixtures/dev/dev.sh), so the three realms stay alike. With totp the
// order and the role are reversed, and the k3d profile (secondFactor=realm)
// keeps the test realm's password plus TOTP flow that the end-to-end
// harness enrolls.
func TestKeycloakRealmSecondFactor_FR_IDN_04(t *testing.T) {
	root := repoRoot(t)
	fixture := filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl")
	single := filepath.Join(root, "deploy/helm/zeroray/values-single-node.yaml")
	realmOf := func(t *testing.T, args ...string) map[string]any {
		t.Helper()
		objs, err := render(t, append([]string{"--set-file", "keycloak.bundled.realmTemplate=" + fixture}, args...)...)
		if err != nil {
			t.Fatalf("helm template: %v", err)
		}
		kc := find(t, objs, "Secret", idpNS, "zeroray-keycloak")
		b, err := base64.StdEncoding.DecodeString(str(kc, "data", "zeroray-dev-realm.json"))
		if err != nil {
			t.Fatal(err)
		}
		var r map[string]any
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	type execution struct{ requirement, config, flow string }
	// flows maps each flow alias to its executions by authenticator (or by
	// subflow alias for subflows), with their priority order.
	flowsOf := func(r map[string]any) (map[string]map[string]execution, map[string][]string) {
		flows, order := map[string]map[string]execution{}, map[string][]string{}
		for _, f := range list(r, "authenticationFlows") {
			execs := list(f, "authenticationExecutions")
			slices.SortStableFunc(execs, func(a, b any) int {
				pa, _ := get(a, "priority").(float64)
				pb, _ := get(b, "priority").(float64)
				return int(pa - pb)
			})
			m := map[string]execution{}
			for _, e := range execs {
				key := str(e, "authenticator")
				if key == "" {
					key = str(e, "flowAlias")
				}
				m[key] = execution{str(e, "requirement"), str(e, "authenticatorConfig"), str(e, "flowAlias")}
				order[str(f, "alias")] = append(order[str(f, "alias")], key)
			}
			flows[str(f, "alias")] = m
		}
		return flows, order
	}
	configsOf := func(r map[string]any) map[string]map[string]any {
		c := map[string]map[string]any{}
		for _, x := range list(r, "authenticatorConfig") {
			m, _ := get(x, "config").(map[string]any)
			c[str(x, "alias")] = m
		}
		return c
	}
	before := func(order []string, a, b string) bool {
		return slices.Index(order, a) >= 0 && slices.Index(order, a) < slices.Index(order, b)
	}

	cases := []struct {
		name                        string
		args                        []string
		first, defaultAuth, altAuth string
		altRole                     string
	}{
		{"demo profile default (webauthn)", []string{"-f", single, "--set", "baseDomain=demo.example.com"},
			"webauthn", "webauthn-authenticator", "auth-otp-form", "zeroray-totp"},
		{"totp", []string{"-f", single, "--set", "baseDomain=demo.example.com", "--set", "keycloak.bundled.secondFactor=totp"},
			"totp", "auth-otp-form", "webauthn-authenticator", "zeroray-security-key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := realmOf(t, c.args...)
			flows, order := flowsOf(r)
			configs := configsOf(r)
			if r["browserFlow"] != "zeroray browser" {
				t.Fatalf("browserFlow = %v, want zeroray browser", r["browserFlow"])
			}
			// Second step: both factors, each with its amr reference value.
			otp := flows["zeroray browser otp"]
			if otp["conditional-user-configured"].requirement != "REQUIRED" {
				t.Error("second step: conditional-user-configured is not REQUIRED")
			}
			for auth, ref := range map[string]string{"webauthn-authenticator": "hwk", "auth-otp-form": "otp"} {
				e, ok := otp[auth]
				if !ok || e.requirement != "ALTERNATIVE" {
					t.Errorf("second step: %s = %+v, want an ALTERNATIVE", auth, e)
					continue
				}
				if got := configs[e.config]["default.reference.value"]; got != ref {
					t.Errorf("second step: %s reference value = %v, want %s", auth, got, ref)
				}
				if got := configs[e.config]["default.reference.maxAge"]; got != "36000" {
					t.Errorf("second step: %s maxAge = %v, want the SSO session maximum 36000", auth, got)
				}
			}
			if !before(order["zeroray browser otp"], c.defaultAuth, c.altAuth) {
				t.Errorf("second step order %v: %s must come before %s", order["zeroray browser otp"], c.defaultAuth, c.altAuth)
			}
			if got := configs["amr hwk"]["default.reference.value"]; got != "hwk" {
				t.Errorf(`config "amr hwk" = %v, want hwk (the alias the realm scripts look for)`, configs["amr hwk"])
			}
			// Setup subflow after the second step for logins without one.
			forms := flows["zeroray browser forms"]
			if forms["zeroray browser otp"].requirement != "CONDITIONAL" || forms["zeroray browser second factor setup"].requirement != "CONDITIONAL" {
				t.Errorf("forms flow = %+v, want the second step and the setup subflow CONDITIONAL", forms)
			}
			if !before(order["zeroray browser forms"], "zeroray browser otp", "zeroray browser second factor setup") {
				t.Errorf("forms order %v: the setup subflow must follow the second step", order["zeroray browser forms"])
			}
			setup := flows["zeroray browser second factor setup"]
			if e := setup["conditional-credential"]; e.requirement != "REQUIRED" ||
				configs[e.config]["credentials"] != "otp##webauthn" || configs[e.config]["included"] != "false" {
				t.Errorf("setup subflow condition = %+v %v, want no otp or webauthn used", e, configs[e.config])
			}
			refOf := map[string]string{"webauthn-authenticator": "hwk", "auth-otp-form": "otp"}
			for flow, want := range map[string]struct{ auth, negate, config string }{
				"zeroray second factor setup default":     {c.defaultAuth, "true", "amr setup default"},
				"zeroray second factor setup alternative": {c.altAuth, "false", "amr setup alternative"},
			} {
				if setup[flow].requirement != "CONDITIONAL" {
					t.Errorf("%s is not a CONDITIONAL subflow of the setup subflow", flow)
				}
				f := flows[flow]
				if f[want.auth].requirement != "REQUIRED" || len(f) != 3 {
					t.Errorf("%s = %+v, want conditional-user-role, %s and allow-access-authenticator REQUIRED", flow, f, want.auth)
				}
				// The login that sets up the factor counts as that factor
				// (issue #169): allow access after it records its amr value.
				allow := f["allow-access-authenticator"]
				if allow.requirement != "REQUIRED" || allow.config != want.config || !before(order[flow], want.auth, "allow-access-authenticator") {
					t.Errorf("%s: allow access = %+v (order %v), want REQUIRED with config %q after %s", flow, allow, order[flow], want.config, want.auth)
				}
				if got := configs[want.config]; got["default.reference.value"] != refOf[want.auth] || got["default.reference.maxAge"] != "36000" {
					t.Errorf("config %q = %v, want %s for 36000 seconds", want.config, got, refOf[want.auth])
				}
				cfg := configs[f["conditional-user-role"].config]
				if cfg["condUserRole"] != c.altRole || cfg["negate"] != want.negate {
					t.Errorf("%s role condition = %v, want %s negate=%s", flow, cfg, c.altRole, want.negate)
				}
			}
			// Enrolment comes from the flow.
			actions := map[string]bool{}
			for _, a := range list(r, "requiredActions") {
				actions[str(a, "providerId")] = true
				if get(a, "enabled") != true || get(a, "defaultAction") != false {
					t.Errorf("required action %s: enabled=%v defaultAction=%v, want true and false", str(a, "providerId"), get(a, "enabled"), get(a, "defaultAction"))
				}
			}
			for _, a := range []string{"CONFIGURE_TOTP", "webauthn-register", "UPDATE_PASSWORD", "delete_credential"} {
				if !actions[a] {
					t.Errorf("required action %s missing", a)
				}
			}
			for _, u := range list(r, "users") {
				for _, a := range list(u, "requiredActions") {
					if a == "CONFIGURE_TOTP" || a == "webauthn-register" {
						t.Errorf("user %s keeps the pending action %v; the setup subflow picks the factor", str(u, "username"), a)
					}
				}
			}
			if got := str(r, "attributes", "zeroraySecondFactor"); got != c.first {
				t.Errorf("realm attribute zeroraySecondFactor = %q, want %q (the realm scripts skip the user cleanup then)", got, c.first)
			}
			roles := map[string]bool{}
			for _, role := range list(r, "roles", "realm") {
				roles[str(role, "name")] = true
			}
			if !roles["zeroray-totp"] || !roles["zeroray-security-key"] {
				t.Errorf("realm roles %v lack zeroray-totp or zeroray-security-key", roles)
			}
			// Password grants refused.
			if r["directGrantFlow"] != "zeroray direct grant denied" || flows["zeroray direct grant denied"]["deny-access-authenticator"].requirement != "REQUIRED" {
				t.Errorf("direct grant flow = %v, want zeroray direct grant denied with deny-access-authenticator", r["directGrantFlow"])
			}
			for _, cl := range list(r, "clients") {
				if get(cl, "directAccessGrantsEnabled") != false {
					t.Errorf("client %s allows direct access grants", str(cl, "clientId"))
				}
			}
			if r["webAuthnPolicyAuthenticatorAttachment"] != "cross-platform" || r["webAuthnPolicyUserVerificationRequirement"] != "discouraged" {
				t.Error("WebAuthn policy is not cross-platform with user verification discouraged")
			}
		})
	}

	// The realm scripts look the chart's pieces up by these names.
	for _, script := range []string{"deploy/single-node/install.sh", "deploy/kubernetes/keycloak-realm-setup.sh", "test/fixtures/dev/dev.sh"} {
		raw, err := os.ReadFile(filepath.Join(root, script))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`alias="amr hwk"`, "zeroray browser second factor setup", "zeroray second factor setup default",
			"zeroray second factor setup alternative", `"no second factor used"`, "zeroray direct grant denied", "zeroraySecondFactor",
			`allow-access-authenticator 20 "amr setup default"`, `allow-access-authenticator 20 "amr setup alternative"`} {
			if !strings.Contains(string(raw), want) {
				t.Errorf("%s does not contain %q, which the chart's realm uses", script, want)
			}
		}
		// A factor swap must never leave the setup subflow as condition
		// plus Allow access (a password-only login would get the factor's
		// amr value, issue #169): auth() adds the wanted factor first, then
		// removes Allow access, then the old factor.
		body := string(raw)
		if i := strings.Index(body, "\nauth() {\n"); i < 0 {
			t.Errorf("%s has no auth() helper", script)
		} else {
			body = body[i : i+strings.Index(body[i:], "\n}\n")]
			add := strings.Index(body, `step "$1" "$2" 10`)
			allow := strings.Index(body, "allow-access-authenticator")
			old := strings.Index(body, "for x in $others")
			if add < 0 || allow < 0 || old < 0 || add > allow || allow > old || add > strings.Index(body, "k delete") {
				t.Errorf("%s: auth() must add the wanted factor, then remove Allow access, then the other factor:\n%s", script, body)
			}
		}
	}
	installer, err := os.ReadFile(filepath.Join(root, "deploy/single-node/install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(installer), `--set "keycloak.bundled.secondFactor=$SECOND_FACTOR"`) {
		t.Error("install.sh does not pass SECOND_FACTOR to keycloak.bundled.secondFactor")
	}

	// An empty binding map does not bypass anything and still renders.
	emptyOver := writeRealm(t, fixture, func(r map[string]any) {
		for _, c := range list(r, "clients") {
			c.(map[string]any)["authenticationFlowBindingOverrides"] = map[string]any{}
		}
	})
	if _, err := render(t, "-f", single, "--set", "baseDomain=demo.example.com", "--set-file", "keycloak.bundled.realmTemplate="+emptyOver); err != nil {
		t.Errorf("realm with empty client flow bindings: %v", err)
	}

	// k3d: the test realm's own flow, password plus TOTP by default, which
	// the end-to-end harness enrolls through CONFIGURE_TOTP (the setup
	// subflow of the realm file, which records amr otp for that login), and
	// a security key for users with the role zeroray-security-key (the
	// feature tour's security key account). Password grants stay allowed for
	// the tour's keycloak_admin, so no chart mode rewrites the realm.
	k3d := realmOf(t, "-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"))
	if k3d["directGrantFlow"] != nil || str(k3d, "attributes", "zeroraySecondFactor") != "" {
		t.Error("k3d profile realm was rewritten by a secondFactor mode; it must keep the test realm's flow")
	}
	if flows, order := flowsOf(k3d); flows["zeroray browser otp"]["webauthn-authenticator"].requirement != "ALTERNATIVE" ||
		!before(order["zeroray browser otp"], "auth-otp-form", "webauthn-authenticator") {
		t.Errorf("k3d profile realm second step %v: want TOTP first and the security key as the alternative", order["zeroray browser otp"])
	}
	for _, u := range list(k3d, "users") {
		if !slices.Contains(list(u, "requiredActions"), any("CONFIGURE_TOTP")) {
			t.Errorf("k3d profile: user %s lost CONFIGURE_TOTP", str(u, "username"))
		}
	}

	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"unknown value": {[]string{"-f", single, "--set", "baseDomain=demo.example.com", "--set", "keycloak.bundled.secondFactor=sms"}, "keycloak.bundled.secondFactor must be webauthn, totp or realm"},
		"realm without the browser subflows": {[]string{"-f", single, "--set", "baseDomain=demo.example.com", "--set", "keycloak.bundled.amr.enabled=false",
			"--set-file", "keycloak.bundled.realmTemplate=" + writeRealm(t, fixture, func(r map[string]any) {
				delete(r, "browserFlow")
				delete(r, "authenticationFlows")
			})}, "needs the realm's browser subflows"},
		// A client flow binding would bypass the setup subflow and the deny
		// flow (keycloak-realm-setup.sh refuses it too).
		"client with its own direct grant flow": {[]string{"-f", single, "--set", "baseDomain=demo.example.com",
			"--set-file", "keycloak.bundled.realmTemplate=" + writeRealm(t, fixture, func(r map[string]any) {
				for _, c := range list(r, "clients") {
					c.(map[string]any)["authenticationFlowBindingOverrides"] = map[string]any{"direct_grant": "some-flow-id"}
				}
			})}, "authenticationFlowBindingOverrides"},
		"client with its own browser flow": {[]string{"-f", single, "--set", "baseDomain=demo.example.com",
			"--set-file", "keycloak.bundled.realmTemplate=" + writeRealm(t, fixture, func(r map[string]any) {
				for _, c := range list(r, "clients") {
					c.(map[string]any)["authenticationFlowBindingOverrides"] = map[string]any{"browser": "some-flow-id"}
				}
			})}, "authenticationFlowBindingOverrides"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := render(t, append([]string{"--set-file", "keycloak.bundled.realmTemplate=" + fixture}, c.args...)...)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("render error = %v, want one containing %q", err, c.want)
			}
		})
	}
}

// writeRealm writes the realm fixture changed by change and returns the
// file's path.
func writeRealm(t *testing.T, fixture string, change func(map[string]any)) string {
	t.Helper()
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var r map[string]any
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	change(r)
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "realm.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestSeededMFARulesAcceptKeys_FR_IDN_04 checks that every policy MFA rule
// an installer or profile in deploy/ seeds accepts both second factors of
// the bundled realm (issue #68): a rule with only otp would deny every
// security-key login, a rule with only hwk every TOTP user.
func TestSeededMFARulesAcceptKeys_FR_IDN_04(t *testing.T) {
	root := repoRoot(t)
	rule := regexp.MustCompile(`"rule"\s*:\s*"mfa"[^}]*`)
	err := filepath.WalkDir(filepath.Join(root, "deploy"), func(p string, d os.DirEntry, err error) error {
		// Symbolic links (the operator subchart in deploy/helm/zeroray/charts)
		// point at files the walk visits anyway.
		if err != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 || strings.HasSuffix(p, "_test.go") || strings.HasSuffix(p, ".md") {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range rule.FindAllString(strings.ReplaceAll(string(raw), `\"`, `"`), -1) {
			if !strings.Contains(m, `"hwk"`) || !strings.Contains(m, `"otp"`) {
				rel, _ := filepath.Rel(root, p)
				t.Errorf("%s seeds an mfa rule without both otp and hwk: %s", rel, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// yamlToJSON converts a YAML document with string keys to JSON.
func yamlToJSON(t *testing.T, b []byte) []byte {
	t.Helper()
	var v any
	if err := yaml.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestControlPlaneGeoIP_FR_POL_02 checks the optional GeoIP country database:
// off by default, and with a volume it is mounted read-only and named in
// policy.geoip_database; a path instead of a file name is rejected.
func TestControlPlaneGeoIP_FR_POL_02(t *testing.T) {
	if get(controlPlaneConfig(t, renderK3d(t)), "policy") != nil {
		t.Error("policy.geoip_database set without controlplane.geoip.volume")
	}
	objs := renderK3d(t, "--set", "controlplane.geoip.volume.persistentVolumeClaim.claimName=geoip")
	if got := str(controlPlaneConfig(t, objs), "policy", "geoip_database"); got != "/etc/zeroray/geoip/GeoLite2-Country.mmdb" {
		t.Errorf("policy.geoip_database = %q", got)
	}
	dep := find(t, objs, "Deployment", cpNS, "zeroray-controlplane")
	var mounted, vol bool
	for _, c := range list(dep, "spec", "template", "spec", "containers") {
		for _, m := range list(c, "volumeMounts") {
			if str(m, "name") == "geoip" && str(m, "mountPath") == "/etc/zeroray/geoip" && get(m, "readOnly") == true {
				mounted = true
			}
		}
	}
	for _, v := range list(dep, "spec", "template", "spec", "volumes") {
		if str(v, "name") == "geoip" && str(v, "persistentVolumeClaim", "claimName") == "geoip" {
			vol = true
		}
	}
	if !mounted || !vol {
		t.Errorf("GeoIP volume mounted=%v volume=%v", mounted, vol)
	}
	root := repoRoot(t)
	if _, err := render(t, "-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
		"--set-file", "keycloak.bundled.realmTemplate="+filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"),
		"--set", "controlplane.geoip.volume.emptyDir.medium=", "--set", "controlplane.geoip.file=../etc/passwd"); err == nil {
		t.Error("controlplane.geoip.file with a path rendered, want an error")
	}
}

// TestBackupDrillWired keeps the backup and restore drill (section 10 WS12,
// M3, ADR-0055) in the k3d job: on by default, called by main, and run with
// separate data and secrets directories.
func TestBackupDrillWired(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy/ci/k3d-install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{
		"BACKUP_DRILL=${BACKUP_DRILL:-1}",
		"\n  check_backup_restore\n",
		`backup.sh" --same-place "$WORK/backup/data" "$WORK/backup/secrets"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("deploy/ci/k3d-install.sh does not contain %q", want)
		}
	}
}

// TestBackupDrillWithRecording_FR_REC_03 keeps the drill with a recording (issue #261)
// in the end-to-end workflow: after the feature tour, with
// DRILL_RECORDING=1, and the install step without the earlier drill.
func TestBackupDrillWithRecording_FR_REC_03(t *testing.T) {
	root := repoRoot(t)
	read := func(rel string) string {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	drill := read("deploy/ci/k3d-backup-drill.sh")
	for _, want := range []string{"DRILL_RECORDING=1 check_backup_restore", `get values "$RELEASE"`} {
		if !strings.Contains(drill, want) {
			t.Errorf("deploy/ci/k3d-backup-drill.sh does not contain %q", want)
		}
	}
	install := read("deploy/ci/k3d-install.sh")
	for _, want := range []string{`replay_recording "$rec_id" "$WORK/replay-before.bin"`, `cmp -s "$WORK/replay-before.bin" "$WORK/replay-after.bin"`,
		`online_rays "$restored_at"`} {
		if !strings.Contains(install, want) {
			t.Errorf("deploy/ci/k3d-install.sh does not contain %q", want)
		}
	}
	wf := read(".github/workflows/e2e.yml")
	tour := strings.Index(wf, "- name: Feature tour (level full")
	step := strings.Index(wf, "run: deploy/ci/k3d-backup-drill.sh")
	if tour < 0 || step < tour {
		t.Error("e2e.yml does not run deploy/ci/k3d-backup-drill.sh after the feature tour")
	}
	if !strings.Contains(wf, "BACKUP_DRILL: \"0\"") {
		t.Error("e2e.yml install step still runs the drill before the tour (BACKUP_DRILL: \"0\")")
	}
}

// TestBackupCoversChartVolumes_FR_REC_03 keeps the names that deploy/backup/lib.sh
// uses for the volumes outside the database (issue #261) in step with the
// chart: the bundled MinIO's claim, its pod labels and user, and the bundled
// Keycloak's data volume with persistence.
func TestBackupCoversChartVolumes_FR_REC_03(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy/backup/lib.sh"))
	if err != nil {
		t.Fatal(err)
	}
	lib := string(raw)
	objs := renderK3d(t, "--set", "keycloak.bundled.persistence.size=1Gi")

	minio := find(t, objs, "StatefulSet", cpNS, "zeroray-minio")
	claims := list(minio, "spec", "volumeClaimTemplates")
	if len(claims) != 1 {
		t.Fatalf("MinIO volume claim templates = %v", claims)
	}
	pvc := str(claims[0], "metadata", "name") + "-" + str(minio, "metadata", "name") + "-0"
	if !strings.Contains(lib, "MINIO_PVC=${MINIO_PVC:-"+pvc+"}") {
		t.Errorf("lib.sh MINIO_PVC is not %q", pvc)
	}
	if !strings.Contains(lib, "app.kubernetes.io/component="+str(minio, "spec", "selector", "matchLabels", "app.kubernetes.io/component")+",") {
		t.Error("lib.sh MINIO_PODS does not match the MinIO selector")
	}
	if uid := fmt.Sprint(get(podSpec(minio), "securityContext", "runAsUser")); uid != "1000" {
		t.Errorf("MinIO runs as %s; backup.sh and restore.sh copy its volume as 1000", uid)
	}

	kc := find(t, objs, "Deployment", idpNS, "zeroray-keycloak")
	var claim string
	for _, v := range list(podSpec(kc), "volumes") {
		if str(v, "name") == "data" {
			claim = str(v, "persistentVolumeClaim", "claimName")
		}
	}
	if claim == "" {
		t.Fatal("Keycloak with persistence has no PersistentVolumeClaim in volume \"data\" (keycloak_claim in lib.sh)")
	}
	if uid := fmt.Sprint(get(podSpec(kc), "securityContext", "runAsUser")); uid != "1000" {
		t.Errorf("Keycloak runs as %s; backup.sh and restore.sh copy its volume as 1000", uid)
	}
	if !strings.Contains(lib, "app.kubernetes.io/component="+str(kc, "spec", "selector", "matchLabels", "app.kubernetes.io/component")+",") {
		t.Error("lib.sh KEYCLOAK_PODS does not match the Keycloak selector")
	}
}

// TestPrivateACMECA_FR_CRT_03 checks the chart's private ACME CA (FR-CRT-03,
// FR-CRT-04, ADR-0056): step-ca with its keys in its own PKCS#11 token, an
// ACME provisioner without EAB, the root published to the ConfigMap that the
// control plane mounts as upstream trust, Kubernetes API access only for the
// init container and only to that ConfigMap, and no access from the data
// plane namespace.
func TestPrivateACMECA_FR_CRT_03(t *testing.T) {
	objs := renderK3d(t)
	cm := find(t, objs, "ConfigMap", cpNS, "zeroray-acme-ca")
	var ca map[string]any
	if err := json.Unmarshal([]byte(str(cm, "data", "ca.json")), &ca); err != nil {
		t.Fatalf("ca.json: %v", err)
	}
	if str(ca, "kms", "type") != "pkcs11" || !strings.Contains(str(ca, "kms", "uri"), "token=zeroray-acme-ca?pin-source=") {
		t.Errorf("ca.json kms = %v, want pkcs11 on token zeroray-acme-ca with a pin-source", get(ca, "kms"))
	}
	if key := str(ca, "key"); !strings.HasPrefix(key, "pkcs11:") {
		t.Errorf("intermediate key %q is not a PKCS#11 URI (FR-CRT-04)", key)
	}
	provs := list(ca, "authority", "provisioners")
	if len(provs) != 1 || str(provs[0], "type") != "ACME" || str(provs[0], "name") != "acme" || get(provs[0], "requireEAB") != nil {
		t.Fatalf("provisioners = %v, want one ACME provisioner \"acme\" without EAB", provs)
	}
	if got := fmt.Sprint(get(provs[0], "challenges")); got != "[http-01 dns-01 tls-alpn-01]" {
		t.Errorf("challenges = %s", got)
	}
	if d := str(provs[0], "claims", "defaultTLSCertDuration"); d != "720h" {
		t.Errorf("default certificate duration = %q, want 720h", d)
	}
	if !strings.Contains(fmt.Sprint(get(ca, "dnsNames")), "zeroray-acme-ca."+cpNS+".svc") {
		t.Errorf("dnsNames = %v, want the Service name", get(ca, "dnsNames"))
	}

	svc := find(t, objs, "Service", cpNS, "zeroray-acme-ca")
	if p := list(svc, "spec", "ports"); len(p) != 1 || fmt.Sprint(get(p[0], "port")) != "443" {
		t.Errorf("Service ports = %v, want 443", p)
	}

	dep := find(t, objs, "Deployment", cpNS, "zeroray-acme-ca")
	spec := podSpec(dep)
	if get(spec, "automountServiceAccountToken") != false {
		t.Error("acme-ca pod mounts the service account token in every container")
	}
	inits := list(spec, "initContainers")
	if len(inits) != 1 || fmt.Sprint(get(inits[0], "command")) != "[/usr/local/bin/zeroray-acme-ca-init]" {
		t.Fatalf("init containers = %v", inits)
	}
	mounts := func(c any) string {
		var names []string
		for _, m := range list(c, "volumeMounts") {
			names = append(names, str(m, "name"))
		}
		return strings.Join(names, ",")
	}
	if !strings.Contains(mounts(inits[0]), "kube-api") {
		t.Error("init container lacks the projected API token it needs to publish the root")
	}
	for _, c := range list(spec, "containers") {
		if strings.Contains(mounts(c), "kube-api") {
			t.Errorf("container %s mounts the Kubernetes API token", str(c, "name"))
		}
	}

	role := find(t, objs, "Role", cpNS, "zeroray-acme-ca-publish-root")
	rules := list(role, "rules")
	if len(rules) != 1 || fmt.Sprint(get(rules[0], "resourceNames")) != "[zeroray-acme-ca-root]" ||
		fmt.Sprint(get(rules[0], "verbs")) != "[get patch]" {
		t.Errorf("publish-root role rules = %v, want get and patch on zeroray-acme-ca-root only", rules)
	}
	if str(find(t, objs, "ConfigMap", cpNS, "zeroray-acme-ca-root"), "metadata", "annotations", "helm.sh/resource-policy") != "keep" {
		t.Error("root ConfigMap is not kept on uninstall")
	}
	if str(find(t, objs, "PersistentVolumeClaim", cpNS, "zeroray-acme-ca"), "metadata", "annotations", "helm.sh/resource-policy") != "keep" {
		t.Error("CA volume is not kept on uninstall")
	}

	if f := str(controlPlaneConfig(t, objs), "upstream_trust", "private_ca_file"); f != "/etc/zeroray/upstream-trust/private-ca.crt" {
		t.Errorf("control plane private_ca_file = %q, want the ACME CA root", f)
	}
	var trust bool
	for _, v := range list(podSpec(find(t, objs, "Deployment", cpNS, "zeroray-controlplane")), "volumes") {
		if str(v, "name") == "upstream-trust" && str(v, "configMap", "name") == "zeroray-acme-ca-root" {
			trust = true
		}
	}
	if !trust {
		t.Error("control plane does not mount zeroray-acme-ca-root as upstream trust")
	}

	gen := find(t, objs, "Secret", cpNS, "zeroray-generated")
	for _, k := range []string{"acme-ca-pin", "acme-ca-so-pin"} {
		if str(gen, "data", k) == "" {
			t.Errorf("generated Secret lacks %s", k)
		}
	}

	np := find(t, objs, "NetworkPolicy", cpNS, "zeroray-acme-ca")
	ingress := list(np, "spec", "ingress")
	if len(ingress) != 1 || !excludesNamespace(list(ingress[0], "from"), dpNS) {
		t.Errorf("acme-ca ingress = %v, want every namespace except %s", ingress, dpNS)
	}
}

// TestPrivateACMECAModuleSwitch_FR_CRT_04: another PKCS#11 module replaces
// SoftHSM2 by configuration only (FR-CRT-04, ADR-0056): step-ca and the init
// container load the configured module from the mounted volume, the init
// container does not create a SoftHSM2 token, and no SO PIN is needed.
func TestPrivateACMECAModuleSwitch_FR_CRT_04(t *testing.T) {
	objs := renderK3d(t,
		"--set", "acmeCA.pkcs11.modulePath=/opt/pkcs11/libvendor-pkcs11.so",
		"--set", "acmeCA.pkcs11.initSoftHSM=false",
		"--set", "acmeCA.pkcs11.tokenLabel=hsm-acme",
		"--set", "acmeCA.pkcs11.existingSecret=hsm-pin",
		"--set-json", `acmeCA.pkcs11.moduleVolume={"hostPath":{"path":"/opt/vendor-pkcs11","type":"Directory"}}`,
		"--set-json", `acmeCA.pkcs11.moduleEnv=[{"name":"VENDOR_PKCS11_CONF","value":"/opt/pkcs11/vendor.conf"}]`)
	var ca map[string]any
	if err := json.Unmarshal([]byte(str(find(t, objs, "ConfigMap", cpNS, "zeroray-acme-ca"), "data", "ca.json")), &ca); err != nil {
		t.Fatal(err)
	}
	if uri := str(ca, "kms", "uri"); !strings.HasPrefix(uri, "pkcs11:module-path=/opt/pkcs11/libvendor-pkcs11.so;token=hsm-acme?") {
		t.Errorf("kms uri = %q, want the vendor module and token", uri)
	}
	spec := podSpec(find(t, objs, "Deployment", cpNS, "zeroray-acme-ca"))
	containers := append(list(spec, "initContainers"), list(spec, "containers")...)
	for _, c := range containers {
		var mounted, env bool
		for _, m := range list(c, "volumeMounts") {
			if str(m, "name") == "pkcs11-module" && str(m, "mountPath") == "/opt/pkcs11" && get(m, "readOnly") == true {
				mounted = true
			}
		}
		for _, e := range list(c, "env") {
			if str(e, "name") == "VENDOR_PKCS11_CONF" {
				env = true
			}
			if str(e, "name") == "INIT_SOFTHSM" && str(e, "value") != "0" {
				t.Errorf("%s: INIT_SOFTHSM = %q, want 0", str(c, "name"), str(e, "value"))
			}
		}
		if !mounted || !env {
			t.Errorf("%s: module mounted=%v env=%v", str(c, "name"), mounted, env)
		}
	}
	for _, v := range list(spec, "volumes") {
		switch str(v, "name") {
		case "pkcs11-module":
			if str(v, "hostPath", "path") != "/opt/vendor-pkcs11" {
				t.Errorf("module volume = %v", v)
			}
		case "secrets":
			if items := list(v, "secret", "items"); str(v, "secret", "secretName") != "hsm-pin" || len(items) != 1 || str(items[0], "key") != "pin" {
				t.Errorf("PIN volume = %v, want only key pin of hsm-pin", v)
			}
		}
	}
	gen := find(t, objs, "Secret", cpNS, "zeroray-generated")
	if str(gen, "data", "acme-ca-pin") != "" {
		t.Error("PINs generated although acmeCA.pkcs11.existingSecret is set")
	}
}

// TestPrivateACMECANamePolicy_FR_CRT_03: acmeCA.allowedDNSNames limits what
// the root that rays trust can vouch for (ADR-0056).
func TestPrivateACMECANamePolicy_FR_CRT_03(t *testing.T) {
	read := func(objs []object) map[string]any {
		var ca map[string]any
		if err := json.Unmarshal([]byte(str(find(t, objs, "ConfigMap", cpNS, "zeroray-acme-ca"), "data", "ca.json")), &ca); err != nil {
			t.Fatal(err)
		}
		return ca
	}
	if p := get(read(renderK3d(t)), "authority", "policy"); p != nil {
		t.Errorf("policy = %v without allowedDNSNames", p)
	}
	ca := read(renderK3d(t, "--set-json", `acmeCA.allowedDNSNames=["*.internal.example"]`))
	if got := fmt.Sprint(get(ca, "authority", "policy", "x509", "allow", "dns")); got != "[*.internal.example]" {
		t.Errorf("policy.x509.allow.dns = %s", got)
	}
}

// TestControlPlaneACMEValues_FR_CRT_02 maps controlplane.pki.acme to the
// control plane's pki.acme keys (ADR-0045 decision 7) and renders nothing
// when unset, because the control plane rejects unknown keys.
func TestControlPlaneACMEValues_FR_CRT_02(t *testing.T) {
	if get(controlPlaneConfig(t, renderK3d(t)), "pki") != nil {
		t.Error("pki rendered without controlplane.pki.acme values")
	}
	objs := renderK3d(t,
		"--set", "controlplane.pki.acme.googleCloudDNS.project=p",
		"--set", "controlplane.pki.acme.googleCloudDNS.managedZone=z",
		"--set", "controlplane.pki.acme.googleCloudDNS.credentialsSecret=dns-key",
		"--set", "controlplane.pki.acme.dnsPropagationDelay=30s")
	cfg := controlPlaneConfig(t, objs)
	gcd := get(cfg, "pki", "acme", "dns_providers", "google-cloud-dns")
	if str(gcd, "project") != "p" || str(gcd, "managed_zone") != "z" || str(gcd, "credentials_file") != "/var/run/secrets/zeroray/dns/key.json" {
		t.Errorf("google-cloud-dns = %v", gcd)
	}
	if str(cfg, "pki", "acme", "dns_propagation_delay") != "30s" {
		t.Errorf("dns_propagation_delay = %v", get(cfg, "pki", "acme", "dns_propagation_delay"))
	}
	var vol bool
	for _, v := range list(podSpec(find(t, objs, "Deployment", cpNS, "zeroray-controlplane")), "volumes") {
		if str(v, "name") == "dns-credentials" && str(v, "secret", "secretName") == "dns-key" {
			vol = true
		}
	}
	if !vol {
		t.Error("DNS credentials Secret not mounted")
	}
	if _, err := render(t, "--set", "controlplane.pki.acme.googleCloudDNS.project=p"); err == nil {
		t.Error("project without managedZone rendered, want an error")
	}
}

// TestMetricsExposure_FR_MON_02 checks the opt-in scraping of the
// observability listener (api/spec/observability.md section 1): off, the
// listener stays on loopback; on, it listens on every address with TLS, the
// certificate is mounted, a headless Service lists the pods and the
// NetworkPolicies admit the port only from metrics.scrapeFrom.
func TestMetricsExposure_FR_MON_02(t *testing.T) {
	cfgOf := func(objs []object, ns, name string) map[string]any {
		t.Helper()
		var cfg map[string]any
		if err := yaml.Unmarshal([]byte(str(find(t, objs, "ConfigMap", ns, name), "data", "config.yaml")), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	off := renderK3d(t)
	for _, c := range []struct{ ns, name string }{{cpNS, "zeroray-controlplane"}, {dpNS, "zeroray-dataplane"}} {
		if got := fmt.Sprint(get(cfgOf(off, c.ns, c.name), "observability")); got != "map[listen_addr:127.0.0.1:9090]" {
			t.Errorf("%s observability without metrics = %s, want loopback only", c.name, got)
		}
	}
	for _, o := range off {
		if strings.HasSuffix(o.name(), "-metrics") || strings.HasSuffix(o.name(), "-metrics-tls") {
			t.Errorf("metrics off renders %s %s", o.kind(), o.name())
		}
	}

	scrape := `metrics.scrapeFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"monitoring"}}}]`
	on := renderK3d(t, "--set", "metrics.enabled=true", "--set", "metrics.tls.selfSigned=true", "--set-json", scrape)
	for _, c := range []struct{ ns, comp, kind string }{{cpNS, "controlplane", "Deployment"}, {dpNS, "dataplane", "Deployment"}} {
		name := "zeroray-" + c.comp
		obs := get(cfgOf(on, c.ns, name), "observability")
		if str(obs, "listen_addr") != ":9090" || str(obs, "tls", "cert_file") != "/etc/zeroray/tls/metrics/tls.crt" ||
			str(obs, "tls", "key_file") != "/etc/zeroray/tls/metrics/tls.key" || get(obs, "tls", "client_ca_file") != nil {
			t.Errorf("%s observability = %v", name, obs)
		}
		secret := find(t, on, "Secret", c.ns, name+"-metrics-tls")
		block, _ := pem.Decode(mustB64(t, str(secret, "data", "tls.crt")))
		if block == nil {
			t.Fatalf("%s metrics certificate is not PEM", name)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if want := name + "-metrics." + c.ns + ".svc"; !slices.Contains(cert.DNSNames, want) {
			t.Errorf("%s metrics certificate names %v, want %s", name, cert.DNSNames, want)
		}
		svc := find(t, on, "Service", c.ns, name+"-metrics")
		if str(svc, "spec", "clusterIP") != "None" || str(list(svc, "spec", "ports")[0], "targetPort") != "metrics" {
			t.Errorf("%s metrics Service = %v", name, get(svc, "spec"))
		}
		spec := podSpec(find(t, on, c.kind, c.ns, name))
		main := list(spec, "containers")[0]
		var port, mount, volume bool
		for _, p := range list(main, "ports") {
			port = port || (str(p, "name") == "metrics" && get(p, "containerPort") == 9090)
		}
		for _, m := range list(main, "volumeMounts") {
			mount = mount || (str(m, "name") == "metrics-tls" && str(m, "mountPath") == "/etc/zeroray/tls/metrics")
		}
		for _, v := range list(spec, "volumes") {
			volume = volume || (str(v, "name") == "metrics-tls" && str(v, "secret", "secretName") == name+"-metrics-tls")
		}
		if !port || !mount || !volume {
			t.Errorf("%s pod: metrics port %v, mount %v, volume %v", name, port, mount, volume)
		}
		policy := find(t, on, "NetworkPolicy", c.ns, name)
		found := false
		for _, r := range list(policy, "spec", "ingress") {
			if len(list(r, "ports")) == 1 && get(list(r, "ports")[0], "port") == 9090 {
				found = true
				if got := str(list(r, "from")[0], "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name"); got != "monitoring" || len(list(r, "from")) != 1 {
					t.Errorf("%s metrics ingress from = %v, want only metrics.scrapeFrom", name, list(r, "from"))
				}
			}
		}
		if !found {
			t.Errorf("%s NetworkPolicy has no ingress rule for 9090", name)
		}
	}
	// Existing Secrets replace the generated certificates.
	own := renderK3d(t, "--set", "metrics.enabled=true", "--set", "metrics.tls.controlplaneSecret=cp-metrics",
		"--set", "metrics.tls.dataplaneSecret=dp-metrics", "--set-json", scrape)
	for _, o := range own {
		if strings.HasSuffix(o.name(), "-metrics-tls") {
			t.Errorf("existing metrics Secrets still render %s", o.name())
		}
	}

	root := repoRoot(t)
	base := []string{"-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
		"--set-file", "keycloak.bundled.realmTemplate=" + filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"),
		"--set", "metrics.enabled=true"}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--set", "metrics.tls.selfSigned=true"}, "metrics.scrapeFrom"},
		{[]string{"--set-json", scrape}, "listener certificate per component"},
		{[]string{"--set-json", scrape, "--set", "metrics.tls.controlplaneSecret=cp-metrics"}, "listener certificate per component"},
		{[]string{"--set-json", scrape, "--set", "metrics.tls.selfSigned=true", "--set", "metrics.port=8443"}, "metrics.port"},
	} {
		if _, err := render(t, append(append([]string{}, base...), c.args...)...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: err = %v, want %q", c.args, err, c.want)
		}
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestDataplaneProxyProtocol_Issue55 checks the chart side of PROXY
// protocol on the public listener (section 4.4, issue #55): off by default
// and in the k3d profile (K3s ServiceLB adds no header), rendered from
// dataplane.proxyProtocol.trustedCIDRs, and never trusting every address.
func TestDataplaneProxyProtocol_Issue55(t *testing.T) {
	dpConfig := func(objs []object) map[string]any {
		t.Helper()
		var cfg map[string]any
		if err := yaml.Unmarshal([]byte(str(find(t, objs, "ConfigMap", dpNS, "zeroray-dataplane"), "data", "config.yaml")), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	if got := get(dpConfig(renderK3d(t)), "server", "proxy_protocol"); got != nil {
		t.Errorf("k3d profile enables PROXY protocol: %v", got)
	}
	objs := renderK3d(t, "--set-json", `dataplane.proxyProtocol.trustedCIDRs=["10.0.0.5","192.168.0.0/24","fd00::/8"]`)
	if got := fmt.Sprint(get(dpConfig(objs), "server", "proxy_protocol", "trusted_cidrs")); got != "[10.0.0.5 192.168.0.0/24 fd00::/8]" {
		t.Errorf("server.proxy_protocol.trusted_cidrs = %s", got)
	}
	root := repoRoot(t)
	base := []string{"-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
		"--set-file", "keycloak.bundled.realmTemplate=" + filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl")}
	for _, bad := range []string{`["0.0.0.0/0"]`, `["::/0"]`, `["10.0.0.0/8 x"]`, `["node-network"]`} {
		if _, err := render(t, append(append([]string{}, base...), "--set-json", "dataplane.proxyProtocol.trustedCIDRs="+bad)...); err == nil ||
			!strings.Contains(err.Error(), "dataplane.proxyProtocol.trustedCIDRs") {
			t.Errorf("trustedCIDRs=%s: err = %v, want a refusal", bad, err)
		}
	}
	if _, err := render(t, "--set-json", `dataplane.proxyProtocol.trustedCIDRs=["10.0.0.5"]`); err == nil {
		t.Error("PROXY protocol without a public listener rendered, want an error")
	}
}

// TestDataplaneExternalTrafficPolicy_NFR_HA_01 checks that the public data
// plane Service keeps the client address by default (Local for LoadBalancer
// and NodePort), that the k3d profile uses Cluster for k3d's load balancer,
// and that invalid values are refused.
func TestDataplaneExternalTrafficPolicy_NFR_HA_01(t *testing.T) {
	policy := func(objs []object) string {
		return str(find(t, objs, "Service", dpNS, "zeroray-dataplane"), "spec", "externalTrafficPolicy")
	}
	if got := policy(renderK3d(t)); got != "Cluster" {
		t.Errorf("k3d externalTrafficPolicy = %q, want Cluster", got)
	}
	base := []string{"--set", "database.external.existingSecret=db"}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--set", "dataplane.service.type=LoadBalancer"}, "Local"},
		{[]string{"--set", "dataplane.service.type=NodePort"}, "Local"},
		{[]string{"--set", "dataplane.service.type=LoadBalancer", "--set", "dataplane.service.externalTrafficPolicy=Cluster"}, "Cluster"},
		{nil, ""},
	} {
		objs, err := render(t, append(append([]string{}, base...), c.args...)...)
		if err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		if got := policy(objs); got != c.want {
			t.Errorf("%v: externalTrafficPolicy = %q, want %q", c.args, got, c.want)
		}
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--set", "dataplane.service.externalTrafficPolicy=Local"}, "applies only to service type"},
		{[]string{"--set", "dataplane.service.type=LoadBalancer", "--set", "dataplane.service.externalTrafficPolicy=local"}, "must be Local or Cluster"},
	} {
		if _, err := render(t, append(append([]string{}, base...), c.args...)...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: err = %v, want %q", c.args, err, c.want)
		}
	}
}

// TestRecordingObjectStore_FR_REC_03 checks that the control plane gets an
// object store for encrypted recordings: the bundled MinIO in the k3d profile,
// or an operator endpoint with its own key pair, and nothing without a key
// provider to wrap the recording keys.
func TestRecordingObjectStore_FR_REC_03(t *testing.T) {
	objs := renderK3d(t)
	cfg := controlPlaneConfig(t, objs)
	if got := str(cfg, "recordings", "object_storage", "endpoint"); got != "zeroray-minio."+cpNS+".svc.cluster.local:9000" {
		t.Errorf("recordings.object_storage.endpoint = %q", got)
	}
	if get(cfg, "recordings", "object_storage", "insecure") != true || str(cfg, "recordings", "object_storage", "bucket") != "recordings" {
		t.Errorf("recordings.object_storage = %v", get(cfg, "recordings", "object_storage"))
	}
	env := controlplaneEnv(t, objs)
	for _, k := range []string{"ZERORAY_RECORDINGS_OBJECT_STORAGE_ACCESS_KEY_ID_FILE", "ZERORAY_RECORDINGS_OBJECT_STORAGE_SECRET_ACCESS_KEY_FILE"} {
		if env[k] == nil {
			t.Errorf("control plane env %s missing", k)
		}
	}
	sts := find(t, objs, "StatefulSet", cpNS, "zeroray-minio")
	ps := podSpec(sts)
	if get(ps, "securityContext", "runAsNonRoot") != true {
		t.Error("MinIO pod does not run as non-root")
	}
	for _, c := range list(ps, "containers") {
		if get(c, "securityContext", "readOnlyRootFilesystem") != true {
			t.Error("MinIO container root filesystem is writable")
		}
		users := map[string]string{}
		for _, e := range list(c, "env") {
			users[str(e, "name")] = str(e, "valueFrom", "secretKeyRef", "key")
		}
		if users["MINIO_ROOT_USER"] != "minio-access-key" || users["MINIO_ROOT_PASSWORD"] != "minio-secret-key" {
			t.Errorf("MinIO credentials not from the generated secret: %v", users)
		}
		if cmd := list(c, "command"); len(cmd) != 1 || cmd[0] != "/opt/bitnami/minio/bin/minio" {
			t.Errorf("MinIO command = %v, want the server binary of images.minio", cmd)
		}
	}
	np := find(t, objs, "NetworkPolicy", cpNS, "zeroray-minio")
	ingress := list(np, "spec", "ingress")
	if q := str(list(find(t, objs, "StatefulSet", cpNS, "zeroray-minio"), "spec", "volumeClaimTemplates")[0], "spec", "resources", "requests", "storage"); q != "1Gi" {
		t.Errorf("k3d MinIO volume = %q, want 1Gi", q)
	}
	if q := str(list(find(t, objs, "StatefulSet", cpNS, "zeroray-postgresql"), "spec", "volumeClaimTemplates")[0], "spec", "resources", "requests", "storage"); q != "1Gi" {
		t.Errorf("k3d PostgreSQL volume = %q, want 1Gi (immutable on upgrade)", q)
	}
	if len(ingress) != 1 || len(list(ingress[0], "from")) != 1 ||
		str(list(ingress[0], "from")[0], "podSelector", "matchLabels", "app.kubernetes.io/component") != "controlplane" {
		t.Errorf("MinIO ingress = %v, want the control plane only", ingress)
	}
	cpEgress9000 := false
	for _, e := range list(find(t, objs, "NetworkPolicy", cpNS, "zeroray-controlplane"), "spec", "egress") {
		for _, p := range list(e, "ports") {
			if fmt.Sprint(get(p, "port")) == "9000" {
				cpEgress9000 = true
			}
		}
	}
	if !cpEgress9000 {
		t.Error("control plane has no egress to the bundled object store")
	}

	ext := renderK3d(t, "--set", "objectStorage.bundled.enabled=false",
		"--set", "controlplane.recordings.objectStorage.endpoint=s3.example.test",
		"--set", "controlplane.recordings.objectStorage.existingSecret=recordings-s3",
		"--set", "controlplane.recordings.objectStorage.caConfigMap=recordings-ca")
	for _, o := range ext {
		if strings.Contains(o.name(), "minio") {
			t.Errorf("external object store still renders %s %s", o.kind(), o.name())
		}
	}
	if got := str(controlPlaneConfig(t, ext), "recordings", "object_storage", "ca_file"); got != "/etc/zeroray/recordings-ca/ca.crt" {
		t.Errorf("recordings.object_storage.ca_file = %q", got)
	}
	if !strings.Contains(fmt.Sprint(podSpec(find(t, ext, "Deployment", cpNS, "zeroray-controlplane"))["volumes"]), "recordings-s3") {
		t.Error("control plane does not project the operator's recording key pair")
	}

	root := repoRoot(t)
	base := []string{"-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
		"--set-file", "keycloak.bundled.realmTemplate=" + filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl")}
	for name, extra := range map[string][]string{
		"endpoint without key pair": {"--set", "objectStorage.bundled.enabled=false", "--set", "controlplane.recordings.objectStorage.endpoint=s3.example.test"},
		"without key provider":      {"--set", "controlplane.pkcs11.keyProvider=false", "--set", "controlplane.breakGlassToken.generate=false"},
		"bundled and endpoint":      {"--set", "controlplane.recordings.objectStorage.endpoint=s3.example.test", "--set", "controlplane.recordings.objectStorage.existingSecret=recordings-s3"},
	} {
		if _, err := render(t, append(append([]string{}, base...), extra...)...); err == nil || !strings.Contains(err.Error(), "recordings.objectStorage") {
			t.Errorf("%s: err = %v, want a recordings.objectStorage error", name, err)
		}
	}
}

// TestCloudNativePG_NFR_HA_03 checks the highly available database: a
// CloudNativePG cluster of three instances with the two roles of ADR-0006,
// TLS-verified connection URLs, and NetworkPolicies that admit only the
// control plane, the other instances and the operator.
func TestCloudNativePG_NFR_HA_03(t *testing.T) {
	objs := renderK3d(t, "--set", "database.bundled.enabled=false", "--set", "database.cloudnativepg.enabled=true")
	for _, o := range objs {
		if o.name() == "zeroray-postgresql" {
			t.Errorf("bundled PostgreSQL %s still rendered", o.kind())
		}
	}
	c := find(t, objs, "Cluster", cpNS, "zeroray-pg")
	if fmt.Sprint(get(c, "spec", "instances")) != "3" {
		t.Errorf("instances = %v, want 3", get(c, "spec", "instances"))
	}
	if str(c, "spec", "bootstrap", "initdb", "owner") != "zeroray_migrate" || str(c, "spec", "bootstrap", "initdb", "database") != "zeroray" {
		t.Errorf("initdb = %v", get(c, "spec", "bootstrap", "initdb"))
	}
	if get(c, "spec", "enableSuperuserAccess") != false {
		t.Error("superuser access enabled")
	}
	if str(c, "spec", "postgresql", "synchronous", "method") != "any" || fmt.Sprint(get(c, "spec", "postgresql", "synchronous", "number")) != "1" ||
		str(c, "spec", "postgresql", "synchronous", "dataDurability") != "required" {
		t.Errorf("synchronous replication = %v", get(c, "spec", "postgresql", "synchronous"))
	}
	if str(c, "spec", "probes", "readiness", "type") != "streaming" {
		t.Error("replica readiness does not require streaming")
	}
	for _, o := range []object{c, find(t, objs, "Secret", cpNS, "zeroray-pg-migrate"), find(t, objs, "Secret", cpNS, "zeroray-pg-init")} {
		if str(o, "metadata", "annotations", "helm.sh/resource-policy") != "keep" {
			t.Errorf("%s %s is deleted on helm uninstall", o.kind(), o.name())
		}
	}
	if strings.Contains(fmt.Sprint(c), "PASSWORD") {
		t.Error("the Cluster resource contains a password")
	}
	sec := find(t, objs, "Secret", cpNS, "zeroray-controlplane-database")
	for _, k := range []string{"url", "migrations-url"} {
		u := str(sec, "stringData", k)
		if !strings.Contains(u, "@zeroray-pg-rw."+cpNS+".svc:5432/") || !strings.Contains(u, "sslmode=verify-full") ||
			!strings.Contains(u, "sslrootcert=/etc/zeroray/database-ca/ca.crt") {
			t.Errorf("%s does not use the verified read-write service", k)
		}
	}
	rolesSQL := str(find(t, objs, "Secret", cpNS, "zeroray-pg-init"), "stringData", "roles.sql")
	if !strings.Contains(rolesSQL, "CREATE ROLE zeroray_app LOGIN NOSUPERUSER") || !strings.Contains(rolesSQL, "REVOKE CREATE ON SCHEMA public FROM PUBLIC") {
		t.Errorf("roles.sql = %q", rolesSQL)
	}
	if str(find(t, objs, "Secret", cpNS, "zeroray-pg-migrate"), "type") != "kubernetes.io/basic-auth" {
		t.Error("initdb secret is not of type basic-auth")
	}
	if !strings.Contains(fmt.Sprint(podSpec(find(t, objs, "Deployment", cpNS, "zeroray-controlplane"))["volumes"]), "zeroray-pg-ca") {
		t.Error("control plane does not mount the cluster CA")
	}
	np := find(t, objs, "NetworkPolicy", cpNS, "zeroray-cloudnativepg")
	ingress := list(np, "spec", "ingress")
	if len(ingress) != 2 || len(list(ingress[0], "from")) != 2 ||
		str(list(ingress[1], "from")[0], "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") != "cnpg-system" {
		t.Errorf("CloudNativePG ingress = %v", ingress)
	}
	if strings.Contains(fmt.Sprint(ingress), dpNS) {
		t.Error("CloudNativePG admits the data plane namespace")
	}

	root := repoRoot(t)
	base := []string{"-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
		"--set-file", "keycloak.bundled.realmTemplate=" + filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl")}
	for name, extra := range map[string][]string{
		"bundled and cloudnativepg": {"--set", "database.cloudnativepg.enabled=true"},
		"no instances":              {"--set", "database.bundled.enabled=false", "--set", "database.cloudnativepg.enabled=true", "--set", "database.cloudnativepg.instances=0"},
		"synchronous single":        {"--set", "database.bundled.enabled=false", "--set", "database.cloudnativepg.enabled=true", "--set", "database.cloudnativepg.instances=1"},
	} {
		if _, err := render(t, append(append([]string{}, base...), extra...)...); err == nil || !strings.Contains(err.Error(), "database.") {
			t.Errorf("%s: err = %v, want a database error", name, err)
		}
	}
}

// TestImagesPinnedByDigest_SupplyChain checks section 8.4 (supply chain,
// ADR-0048): every third-party image of the chart and of the deploy/
// Dockerfiles is pinned by digest, the rendered reference carries the
// digest, and a malformed digest is refused.
func TestImagesPinnedByDigest_SupplyChain(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "deploy/helm/zeroray/values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(raw, &values); err != nil {
		t.Fatal(err)
	}
	digestRE := regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	images := get(values, "images").(map[string]any)
	for name, v := range images {
		img, ok := v.(map[string]any)
		if !ok || name == "controlplane" || name == "dataplane" || name == "acmeCA" {
			// Built by this project: controlplane and dataplane in CI (built
			// and signed); acmeCA from the digest-pinned bases in
			// deploy/acme-ca/Dockerfile (checked below), built and signed in CI (#162).
			continue
		}
		if !digestRE.MatchString(str(img, "digest")) {
			t.Errorf("images.%s is not pinned by digest: %q", name, str(img, "digest"))
		}
	}
	objs, err := render(t, "--set", "database.bundled.enabled=true")
	if err != nil {
		t.Fatal(err)
	}
	want := str(images, "postgresql", "repository") + ":" + str(images, "postgresql", "tag") + "@" + str(images, "postgresql", "digest")
	if got := str(list(podSpec(find(t, objs, "StatefulSet", cpNS, "zeroray-postgresql")), "containers")[0], "image"); got != want {
		t.Errorf("PostgreSQL image = %q, want %q", got, want)
	}
	if _, err := render(t, "--set", "database.bundled.enabled=true", "--set", "images.postgresql.digest=sha256:short"); err == nil {
		t.Error("malformed digest rendered, want an error")
	}
	// Every FROM names a base image by tag and digest, in the FROM line itself
	// so that Dependabot can update it, or an earlier stage or build argument.
	for _, f := range []string{"cmd/controlplane/Dockerfile", "cmd/dataplane/Dockerfile", "cmd/operator/Dockerfile",
		"cmd/ray/Dockerfile", "deploy/acme-ca/Dockerfile", "deploy/ray/Dockerfile", "deploy/targets/Dockerfile",
		"test/e2e/tour/kit/Dockerfile"} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		checkFromPinned(t, f, string(b))
	}
}

// checkFromPinned fails when a FROM line names a registry image without a
// tag and a digest, or hides a base image in a build argument that
// Dependabot cannot update (ADR-0048 decision 7).
func checkFromPinned(t *testing.T, file, d string) {
	t.Helper()
	fromRE := regexp.MustCompile(`(?m)^FROM (?:--platform=\S+ )?(\S+)`)
	pinnedRE := regexp.MustCompile(`^[a-z0-9.-]+/[a-z0-9._/-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$`)
	n := 0
	for _, fm := range fromRE.FindAllStringSubmatch(d, -1) {
		img := fm[1]
		switch {
		case img == "${RAY_BASE}":
			// The static ray image built in the same pipeline (deploy/ray).
		case strings.HasPrefix(img, "${"):
			t.Errorf("%s: FROM %s names a base image in a build argument; write it in the FROM line", file, img)
		case strings.ContainsAny(img, "/:@"):
			n++
			if !pinnedRE.MatchString(img) {
				t.Errorf("%s: FROM %s is not pinned by tag and digest", file, img)
			}
		}
	}
	if n == 0 {
		t.Errorf("%s: no pinned base image found", file)
	}
}

// TestThirdPartyNotices_SupplyChain runs the unit tests of the licence
// notice generator (deploy/supply-chain/notices.py, ADR-0048).
func TestThirdPartyNotices_SupplyChain(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	cmd := exec.Command(py, "-m", "unittest", "discover", "-s", filepath.Join(repoRoot(t), "deploy/supply-chain"), "-p", "test_*.py")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("notices.py tests: %v\n%s", err, out)
	}
}

// TestImageLicenceFiles_SupplyChain checks that every release image ships
// its licences under /licenses (issue #40, ADR-0048): the Go images collect
// ZeroRay's licence and the licence files of every linked module with
// deploy/supply-chain/image-licences.sh, the ray release image keeps them and
// adds the texts of the guacd components, and the ACME CA image carries its
// notice.
func TestImageLicenceFiles_SupplyChain(t *testing.T) {
	root := repoRoot(t)
	want := map[string][]string{
		"cmd/controlplane/Dockerfile": {"image-licences.sh /out/licenses /out/controlplane", "COPY --from=build /out/licenses/ /licenses/"},
		"cmd/dataplane/Dockerfile":    {"image-licences.sh /out/licenses /out/dataplane", "COPY --from=build /out/licenses/ /licenses/"},
		"cmd/ray/Dockerfile":          {"image-licences.sh /out/licenses /out/ray", "COPY --from=build /out/licenses/ /licenses/"},
		"deploy/ray/Dockerfile": {"COPY --from=ray /licenses/ /licenses/", "LICENSES.md /licenses/THIRD_PARTY.md",
			// Fixed modes for the guacd licence texts, independent of the checkout's umask.
			"COPY licenses/ /out/", "find /out -type f -exec chmod 0444 {} + && find /out -type d -exec chmod 0555 {} +",
			"COPY --from=licences /out/ /licenses/guacd/"},
		"deploy/acme-ca/Dockerfile": {"LICENSES.md /licenses/THIRD_PARTY.md"},
	}
	for f, needles := range want {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range needles {
			if !strings.Contains(string(b), n) {
				t.Errorf("%s lacks %q", f, n)
			}
		}
	}
	for _, f := range []string{"guacamole-server/LICENSE", "guacamole-server/NOTICE", "freerdp/LICENSE",
		"libvncserver/COPYING", "libwebsockets/LICENSE", "libtelnet/COPYING", "libssh2/COPYING"} {
		if _, err := os.Stat(filepath.Join(root, "deploy/ray/licenses", f)); err != nil {
			t.Errorf("ray image licence text: %v", err)
		}
	}
}

// TestImageLicencesScript_SupplyChain runs deploy/supply-chain/image-licences.sh
// on a freshly built ray binary and checks that ZeroRay's licence, the Go
// standard library's and one file per linked module end up in the output
// (issue #40, ADR-0048).
func TestImageLicencesScript_SupplyChain(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a binary")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	root := repoRoot(t)
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "ray")
	build := exec.Command("go", "build", "-trimpath", "-o", bin, "./cmd/ray")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	out := filepath.Join(tmp, "licenses")
	run := exec.Command(bash, filepath.Join(root, "deploy/supply-chain/image-licences.sh"), out, bin)
	run.Dir = root
	if b, err := run.CombinedOutput(); err != nil {
		t.Fatalf("image-licences.sh: %v\n%s", err, b)
	}
	for _, f := range []string{"LICENSE", "README.md", "go/stdlib/LICENSE"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Error(err)
		}
	}
	info, err := exec.Command("go", "version", "-m", bin).Output()
	if err != nil {
		t.Fatal(err)
	}
	readme, _ := os.ReadFile(filepath.Join(out, "README.md"))
	// The linked module is the replacement when a "=>" line follows "dep".
	var mods []string
	for _, line := range strings.Split(string(info), "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) >= 3 && f[0] == "dep":
			mods = append(mods, f[1]+"@"+f[2])
		case len(f) >= 3 && f[0] == "=>" && len(mods) > 0:
			mods[len(mods)-1] = f[1] + "@" + f[2]
		}
	}
	for _, mod := range mods {
		entries, err := os.ReadDir(filepath.Join(out, "go", mod))
		if err != nil || len(entries) == 0 {
			t.Errorf("no licence file for %s", mod)
		}
		if !strings.Contains(string(readme), "`"+mod+"`") {
			t.Errorf("README.md does not list %s", mod)
		}
	}
	if len(mods) == 0 {
		t.Error("the ray binary lists no modules")
	}
}

// TestImageLicencesLocalReplace_SupplyChain checks that image-licences.sh
// fails on a module replaced by a local directory instead of dropping it
// (issue #40, ADR-0048).
func TestImageLicencesLocalReplace_SupplyChain(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":   "module example.com/m\n\ngo 1.22\n\nrequire example.com/x v0.0.0\n\nreplace example.com/x => ./x\n",
		"main.go":  "package main\n\nimport \"example.com/x\"\n\nfunc main() { println(x.A) }\n",
		"x/go.mod": "module example.com/x\n\ngo 1.22\n",
		"x/x.go":   "package x\n\nconst A = 1\n",
		"LICENSE":  "test licence\n",
	}
	for name, body := range files {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(dir, "m")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Dir = dir
	build.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	run := exec.Command(bash, filepath.Join(root, "deploy/supply-chain/image-licences.sh"), filepath.Join(dir, "out"), bin)
	run.Dir = dir
	out, err := run.CombinedOutput()
	if err == nil {
		t.Fatalf("image-licences.sh accepted a local replacement:\n%s", out)
	}
	if !strings.Contains(string(out), "replaced by the local directory ./x") {
		t.Errorf("unexpected failure:\n%s", out)
	}
}

// splitBase returns the k3d values with the edge enabled, the base of the
// split topology renders (ADR-0051).
func splitBase(t *testing.T) []string {
	t.Helper()
	root := repoRoot(t)
	return []string{"-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
		"--set-file", "keycloak.bundled.realmTemplate=" + filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"),
		"--set", "dataplane.edge.enabled=true", "--set", "dataplane.edge.joinTokenSecret=join",
		"--set", "dataplane.edge.joinCAFingerprint=" + strings.Repeat("ab", 32)}
}

// TestSplitTopology_NFR_OPS_03 checks the two halves of the split topology
// (ADR-0051): topology management renders only the control plane side and
// dials the DMZ replica addresses; topology dmz renders only the data plane
// as a StatefulSet with one LoadBalancer Service per replica, and each side's
// NetworkPolicy opens the edge link only for the other cluster's CIDRs.
func TestSplitTopology_NFR_OPS_03(t *testing.T) {
	mgmt, err := render(t, append(splitBase(t), "--set", "topology=management",
		"--set-json", `controlplane.edgeLink.targets=["172.18.0.200:8443","172.18.0.201:8443"]`,
		"--set-json", `controlplane.networkPolicy.edgeTo=["172.18.0.200/31"]`)...)
	if err != nil {
		t.Fatalf("management: %v", err)
	}
	for _, o := range mgmt {
		if o.ns() == dpNS || o.name() == dpNS {
			t.Errorf("management renders data plane object %s %s/%s", o.kind(), o.ns(), o.name())
		}
	}
	find(t, mgmt, "Deployment", cpNS, "zeroray-controlplane")
	if got := fmt.Sprint(get(controlPlaneConfig(t, mgmt), "edge_link", "targets")); got != "[172.18.0.200:8443 172.18.0.201:8443]" {
		t.Errorf("management edge_link.targets = %s", got)
	}
	cpPolicy := find(t, mgmt, "NetworkPolicy", cpNS, "zeroray-controlplane")
	if !egressToCIDR(cpPolicy, "172.18.0.200/31", 8443) {
		t.Errorf("control plane NetworkPolicy has no egress to the DMZ CIDR on 8443: %v", get(cpPolicy, "spec", "egress"))
	}

	dmz, err := render(t, append(splitBase(t), "--set", "topology=dmz",
		"--set-json", `dataplane.networkPolicy.edgeFrom=["172.19.0.0/16"]`,
		"--set-json", `dataplane.perReplicaService.addresses=["172.18.0.200","172.18.0.201"]`)...)
	if err != nil {
		t.Fatalf("dmz: %v", err)
	}
	for _, o := range dmz {
		if ns := o.ns(); ns == cpNS || ns == idpNS || o.name() == cpNS || o.name() == idpNS {
			t.Errorf("dmz renders control plane object %s %s/%s", o.kind(), ns, o.name())
		}
		if o.kind() == "Deployment" {
			t.Errorf("dmz renders Deployment %s/%s, want the data plane as a StatefulSet", o.ns(), o.name())
		}
	}
	sts := find(t, dmz, "StatefulSet", dpNS, "zeroray-dataplane")
	if str(sts, "spec", "serviceName") != "zeroray-dataplane-edge" {
		t.Errorf("StatefulSet serviceName = %q", str(sts, "spec", "serviceName"))
	}
	env := map[string]any{}
	for _, e := range list(list(podSpec(sts), "containers")[0], "env") {
		env[str(e, "name")] = e
	}
	// A replica name that already holds a certificate is refused, so a
	// restarted StatefulSet pod (same name) needs the pod UID in it.
	if str(env["ZERORAY_EDGE_REPLICA"], "value") != "$(POD_NAME)-$(POD_UID)" ||
		str(env["POD_UID"], "valueFrom", "fieldRef", "fieldPath") != "metadata.uid" {
		t.Errorf("dmz replica name env = %v / %v", env["ZERORAY_EDGE_REPLICA"], env["POD_UID"])
	}
	for i, addr := range []string{"172.18.0.200", "172.18.0.201"} {
		svc := find(t, dmz, "Service", dpNS, fmt.Sprintf("zeroray-dataplane-%d", i))
		if str(svc, "spec", "type") != "LoadBalancer" || str(svc, "spec", "externalTrafficPolicy") != "Local" {
			t.Errorf("replica %d Service type/policy = %s/%s", i, str(svc, "spec", "type"), str(svc, "spec", "externalTrafficPolicy"))
		}
		if str(svc, "metadata", "annotations", "metallb.universe.tf/loadBalancerIPs") != addr {
			t.Errorf("replica %d address annotation = %v", i, get(svc, "metadata", "annotations"))
		}
		if str(svc, "spec", "selector", "statefulset.kubernetes.io/pod-name") != fmt.Sprintf("zeroray-dataplane-%d", i) {
			t.Errorf("replica %d Service selector = %v", i, get(svc, "spec", "selector"))
		}
		ports := map[any]bool{}
		for _, p := range list(svc, "spec", "ports") {
			ports[get(p, "port")] = true
		}
		if !ports[8443] || !ports[8444] {
			t.Errorf("replica %d Service ports = %v, want 8443 and 8444", i, list(svc, "spec", "ports"))
		}
	}
	dpPolicy := find(t, dmz, "NetworkPolicy", dpNS, "zeroray-dataplane")
	if !ingressFromCIDR(dpPolicy, "172.19.0.0/16", 8443) {
		t.Errorf("data plane NetworkPolicy has no ingress from the management CIDR on 8443: %v", get(dpPolicy, "spec", "ingress"))
	}
	if strings.Contains(fmt.Sprint(get(dpPolicy, "spec", "ingress")), cpNS) {
		t.Error("dmz data plane NetworkPolicy still names the control plane namespace")
	}

	// Single topology is unchanged: a Deployment, no per-replica Services.
	single := renderK3d(t)
	find(t, single, "Deployment", dpNS, "zeroray-dataplane")
	for _, o := range single {
		if o.kind() == "Service" && strings.HasPrefix(o.name(), "zeroray-dataplane-") && o.name() != "zeroray-dataplane-edge" {
			t.Errorf("single topology renders per-replica Service %s", o.name())
		}
	}

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--set", "topology=both"}, "topology must be"},
		{[]string{"--set", "topology=management", "--set-json", `controlplane.networkPolicy.edgeTo=["10.0.0.0/24"]`}, "controlplane.edgeLink.targets"},
		{[]string{"--set", "topology=management", "--set-json", `controlplane.edgeLink.targets=["10.0.0.1:8443"]`}, "controlplane.networkPolicy.edgeTo"},
		{[]string{"--set", "topology=dmz"}, "dataplane.networkPolicy.edgeFrom"},
		{[]string{"--set", "topology=dmz", "--set-json", `dataplane.networkPolicy.edgeFrom=["dmz-net"]`}, "is not a CIDR"},
		{[]string{"--set", "topology=dmz", "--set-json", `dataplane.networkPolicy.edgeFrom=["10.0.0.0/8"]`,
			"--set-json", `dataplane.perReplicaService.addresses=["10.1.0.1","10.1.0.2","10.1.0.3"]`}, "more entries than dataplane.replicas"},
	} {
		if _, err := render(t, append(splitBase(t), c.args...)...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: err = %v, want %q", c.args, err, c.want)
		}
	}
}

// egressToCIDR reports whether a NetworkPolicy allows egress to cidr on port.
func egressToCIDR(policy object, cidr string, port int) bool {
	return ruleWithCIDR(list(policy, "spec", "egress"), "to", cidr, port)
}

// ingressFromCIDR reports whether a NetworkPolicy allows ingress from cidr on port.
func ingressFromCIDR(policy object, cidr string, port int) bool {
	return ruleWithCIDR(list(policy, "spec", "ingress"), "from", cidr, port)
}

func ruleWithCIDR(rules []any, peers, cidr string, port int) bool {
	for _, r := range rules {
		hasPort := false
		for _, p := range list(r, "ports") {
			if get(p, "port") == port {
				hasPort = true
			}
		}
		if !hasPort {
			continue
		}
		for _, peer := range list(r, peers) {
			if str(peer, "ipBlock", "cidr") == cidr {
				return true
			}
		}
	}
	return false
}

// TestWrapperCharts_NFR_OPS_03 checks the thin wrapper charts of the split
// topology (ADR-0051): zeroray-controlplane installs only the control
// plane side, zeroray-dataplane only the data plane StatefulSet with its
// per-replica Services, and both refuse to render without the cross-cluster
// values.
func TestWrapperCharts_NFR_OPS_03(t *testing.T) {
	root := repoRoot(t)
	helm := helmBinary(t)
	// The wrappers depend on file://../zeroray; build the dependency in
	// a copy so the test leaves no charts/ directory in the source tree.
	dir := t.TempDir()
	// zeroray/charts/zeroray-operator links to ../../zeroray-operator.
	for _, c := range []string{"zeroray", "zeroray-operator", "zeroray-controlplane", "zeroray-dataplane"} {
		if err := os.CopyFS(filepath.Join(dir, c), os.DirFS(filepath.Join(root, "deploy/helm", c))); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []string{"zeroray-controlplane", "zeroray-dataplane"} {
		if out, err := exec.Command(helm, "dependency", "update", filepath.Join(dir, c)).CombinedOutput(); err != nil {
			t.Fatalf("helm dependency update %s: %v\n%s", c, err, out)
		}
	}
	cp := filepath.Join(dir, "zeroray-controlplane")
	cpArgs := []string{"--set", "zeroray.database.bundled.enabled=true",
		"--set", "zeroray.controlplane.pkcs11.enabled=true", "--set", "zeroray.controlplane.pkcs11.keyProvider=true"}
	if _, err := renderChart(t, cp, cpArgs...); err == nil || !strings.Contains(err.Error(), "controlplane.edgeLink.targets") {
		t.Errorf("controlplane wrapper without edge link targets: err = %v, want a refusal", err)
	}
	mgmt, err := renderChart(t, cp, append(cpArgs,
		"--set-json", `zeroray.controlplane.edgeLink.targets=["10.20.0.10:8443"]`,
		"--set-json", `zeroray.controlplane.networkPolicy.edgeTo=["10.20.0.10/32"]`)...)
	if err != nil {
		t.Fatalf("controlplane wrapper: %v", err)
	}
	find(t, mgmt, "Deployment", cpNS, "zeroray-controlplane")
	for _, o := range mgmt {
		if o.ns() == dpNS {
			t.Errorf("controlplane wrapper renders %s %s/%s", o.kind(), o.ns(), o.name())
		}
	}
	if got := fmt.Sprint(get(controlPlaneConfig(t, mgmt), "edge_link", "targets")); got != "[10.20.0.10:8443]" {
		t.Errorf("controlplane wrapper edge_link.targets = %s", got)
	}

	dp := filepath.Join(dir, "zeroray-dataplane")
	if _, err := renderChart(t, dp); err == nil || !strings.Contains(err.Error(), "dataplane.networkPolicy.edgeFrom") {
		t.Errorf("dataplane wrapper without edgeFrom: err = %v, want a refusal", err)
	}
	dmz, err := renderChart(t, dp, "--set", "zeroray.dataplane.tls.selfSigned=true",
		"--set", "zeroray.dataplane.edge.joinTokenSecret=join",
		"--set", "zeroray.dataplane.edge.joinCAFingerprint="+strings.Repeat("ab", 32),
		"--set-json", `zeroray.dataplane.networkPolicy.edgeFrom=["10.30.0.0/24"]`,
		"--set-json", `zeroray.dataplane.perReplicaService.addresses=["10.20.0.10","10.20.0.11"]`)
	if err != nil {
		t.Fatalf("dataplane wrapper: %v", err)
	}
	find(t, dmz, "StatefulSet", dpNS, "zeroray-dataplane")
	find(t, dmz, "Service", dpNS, "zeroray-dataplane-1")
	for _, o := range dmz {
		if ns := o.ns(); ns == cpNS || ns == idpNS {
			t.Errorf("dataplane wrapper renders %s %s/%s", o.kind(), ns, o.name())
		}
	}
}

// TestSplitImportsLocalImages guards deploy/ci/k3d-split.sh (NFR-OPS-03,
// ADR-0051): import_images skips the zeroray/* images of a render, so
// the management release's import line must name every locally built image
// that the k3d profile renders with topology management.
func TestSplitImportsLocalImages(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy/ci/k3d-split.sh"))
	if err != nil {
		t.Fatal(err)
	}
	var line string
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.Contains(l, `import_images "$MGMT"`) {
			line = l
		}
	}
	if line == "" {
		t.Fatal("k3d-split.sh has no import_images line for the management cluster")
	}
	seen := map[string]bool{}
	for _, o := range renderK3d(t, "--set", "topology=management") {
		spec := podSpec(o)
		if spec == nil {
			continue
		}
		for _, key := range []string{"initContainers", "containers"} {
			for _, c := range list(spec, key) {
				img := str(c, "image")
				repo, _, _ := strings.Cut(img, ":")
				if !strings.HasPrefix(repo, "zeroray/") || seen[repo] {
					continue
				}
				seen[repo] = true
				if !strings.Contains(line, `"`+repo+`:$IMAGE_TAG"`) {
					t.Errorf("management release renders %s but k3d-split.sh does not import %s:$IMAGE_TAG", img, repo)
				}
			}
		}
	}
	if !seen["zeroray/acme-ca"] {
		t.Error("k3d profile with topology management renders no ACME CA; update this test")
	}
}

// TestAdminURL_FR_ADM_02 checks that controlplane.identity.adminURL becomes
// identity.admin_url (ADR-0044, admin login through OIDC), that the k3d
// profile's value is the Admin API port-forward the e2e harness and the
// feature tour use and is the redirect URI of the realm's admin client, that
// it is absent by default, and that a value with a path is refused.
func TestAdminURL_FR_ADM_02(t *testing.T) {
	cpCfg := func(objs []object) map[string]any {
		t.Helper()
		var cfg map[string]any
		if err := yaml.Unmarshal([]byte(str(find(t, objs, "ConfigMap", cpNS, "zeroray-controlplane"), "data", "config.yaml")), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	k3d := str(cpCfg(renderK3d(t)), "identity", "admin_url")
	if k3d != "https://localhost:18444" {
		t.Errorf("k3d identity.admin_url = %q, want the Admin API port-forward https://localhost:18444", k3d)
	}
	if c := realmClient(t, renderK3d(t), "zeroray-admin"); c == nil {
		t.Error("the k3d realm has no admin client")
	} else if got := list(c, "redirectUris"); len(got) != 1 || got[0] != k3d+"/api/admin/v1/auth/callback" {
		t.Errorf("admin client redirectUris = %v, want [%s/api/admin/v1/auth/callback]", got, k3d)
	}
	if got := str(cpCfg(renderK3d(t, "--set", "controlplane.identity.adminURL=https://admin.example.com/")), "identity", "admin_url"); got != "https://admin.example.com" {
		t.Errorf("trailing slash: admin_url = %q", got)
	}
	if get(cpCfg(renderK3d(t, "--set", "controlplane.identity.adminURL=", "--set", "keycloak.bundled.adminClient.enabled=false")), "identity", "admin_url") != nil {
		t.Error("empty adminURL renders identity.admin_url")
	}
	root := repoRoot(t)
	if _, err := render(t, "-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
		"--set-file", "keycloak.bundled.realmTemplate="+filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"),
		"--set", "controlplane.identity.adminURL=https://admin.example.com/ui"); err == nil || !strings.Contains(err.Error(), "adminURL") {
		t.Errorf("adminURL with a path: err = %v, want an adminURL error", err)
	}
	k3dArgs := []string{"-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
		"--set-file", "keycloak.bundled.realmTemplate=" + filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"),
		"--set", "controlplane.identity.adminURL=http://localhost:18444"}
	if _, err := render(t, append(k3dArgs, "--set", "controlplane.config.identity.allow_insecure_issuers=false")...); err == nil || !strings.Contains(err.Error(), "http://") {
		t.Errorf("http adminURL without allow_insecure_issuers: err = %v, want an http:// error", err)
	}
	if _, err := render(t, k3dArgs...); err != nil {
		t.Errorf("http adminURL with allow_insecure_issuers (k3d profile): %v", err)
	}
}

// realmClient returns the client clientID of the bundled realm import in
// objs, or nil.
func realmClient(t *testing.T, objs []object, clientID string) any {
	t.Helper()
	kc := find(t, objs, "Secret", idpNS, "zeroray-keycloak")
	b, err := base64.StdEncoding.DecodeString(str(kc, "data", "zeroray-dev-realm.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r map[string]any
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	for _, c := range list(r, "clients") {
		if str(c, "clientId") == clientID {
			return c
		}
	}
	return nil
}

// TestKeycloakAdminClient_FR_ADM_05 checks keycloak.bundled.adminClient
// (section 5.2, ADR-0044, ADR-0069): the k3d profile's realm gets a separate
// admin client that copies the portal client's mappers and settings, with its
// own generated secret and only the admin callback as redirect URI; the
// secret in the realm is the one in zeroray-controlplane-oidc and in the
// generated Secret, which k3d-install.sh registers as the identity provider's
// admin_client so that the access request scenario can log in an approver
// (NFR-QA-01). Without adminURL, with a client ID that the realm already has
// or that is the portal client's, rendering fails; off by default.
func TestKeycloakAdminClient_FR_ADM_05(t *testing.T) {
	objs := renderK3d(t)
	portal := realmClient(t, objs, "zeroray-controlplane")
	admin := realmClient(t, objs, "zeroray-admin")
	if portal == nil || admin == nil {
		t.Fatalf("realm clients: portal %v, admin %v", portal != nil, admin != nil)
	}
	oidc := find(t, objs, "Secret", cpNS, "zeroray-controlplane-oidc")
	secret := str(oidc, "stringData", "admin-client-secret")
	if len(secret) < 32 || str(oidc, "stringData", "admin-client-id") != "zeroray-admin" {
		t.Errorf("zeroray-controlplane-oidc admin-client-id %q, admin-client-secret of %d characters",
			str(oidc, "stringData", "admin-client-id"), len(secret))
	}
	if str(admin, "secret") != secret {
		t.Error("the admin client's secret in the realm differs from admin-client-secret")
	}
	if secret == str(oidc, "stringData", "client-secret") {
		t.Error("the admin client shares the portal client's secret")
	}
	gen := find(t, objs, "Secret", cpNS, "zeroray-generated")
	if v, ok := get(gen, "stringData", "oidc-admin-client-secret").(string); ok {
		if v != secret {
			t.Error("oidc-admin-client-secret in zeroray-generated differs from admin-client-secret")
		}
	} else if b64, _ := get(gen, "data", "oidc-admin-client-secret").(string); b64 == "" {
		t.Error("zeroray-generated has no oidc-admin-client-secret")
	} else if b, _ := base64.StdEncoding.DecodeString(b64); string(b) != secret {
		t.Error("oidc-admin-client-secret in zeroray-generated differs from admin-client-secret")
	}
	if got := str(admin, "attributes", "post.logout.redirect.uris"); got != "https://localhost:18444/*" {
		t.Errorf("admin client post.logout.redirect.uris = %q", got)
	}
	// Same login behaviour as the portal client: confidential, code flow with
	// PKCE, no password grant, and the groups and amr mappers (FR-IDN-03,
	// FR-IDN-04), so the same sub and groups reach the admin session.
	for _, k := range []string{"enabled", "publicClient", "standardFlowEnabled", "implicitFlowEnabled", "directAccessGrantsEnabled", "serviceAccountsEnabled", "protocol"} {
		if get(admin, k) != get(portal, k) {
			t.Errorf("admin client %s = %v, portal client %v", k, get(admin, k), get(portal, k))
		}
	}
	if str(admin, "attributes", "pkce.code.challenge.method") != "S256" {
		t.Error("admin client without PKCE S256")
	}
	mappers := map[string]bool{}
	for _, m := range list(admin, "protocolMappers") {
		mappers[str(m, "protocolMapper")] = true
	}
	if !mappers["oidc-group-membership-mapper"] || !mappers["oidc-amr-mapper"] {
		t.Errorf("admin client mappers %v, want the groups and amr mappers", mappers)
	}
	if c := realmClient(t, renderK3d(t, "--set", "keycloak.bundled.adminClient.clientId=zeroray-ui"), "zeroray-ui"); c == nil {
		t.Error("adminClient.clientId=zeroray-ui: no such client")
	}

	root := repoRoot(t)
	fixture := filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl")
	base := []string{"-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"), "--set-file", "keycloak.bundled.realmTemplate=" + fixture}
	for name, args := range map[string][]string{
		"no adminURL":             {"--set", "controlplane.identity.adminURL="},
		"portal client ID":        {"--set", "keycloak.bundled.adminClient.clientId=zeroray-controlplane"},
		"client already in realm": {"--set", "keycloak.bundled.adminClient.clientId=zeroray-controlplane-x", "--set-file", "keycloak.bundled.realmTemplate=" + writeRealmWithClient(t, fixture, "zeroray-controlplane-x")},
	} {
		if _, err := render(t, append(append([]string{}, base...), args...)...); err == nil || !strings.Contains(err.Error(), "adminClient") {
			t.Errorf("%s: err = %v, want a keycloak.bundled.adminClient error", name, err)
		}
	}
	off, err := render(t, "-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"), "--set-file", "keycloak.bundled.realmTemplate="+fixture,
		"--set", "keycloak.bundled.adminClient.enabled=false")
	if err != nil {
		t.Fatal(err)
	}
	if realmClient(t, off, "zeroray-admin") != nil || get(find(t, off, "Secret", cpNS, "zeroray-controlplane-oidc"), "stringData", "admin-client-secret") != nil {
		t.Error("adminClient.enabled=false still renders the admin client")
	}
}

// writeRealmWithClient writes a copy of the realm fixture with one more
// client clientID and returns its path.
func writeRealmWithClient(t *testing.T, fixture, clientID string) string {
	t.Helper()
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var r map[string]any
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	r["clients"] = append(r["clients"].([]any), map[string]any{"clientId": clientID, "enabled": true})
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "realm.json")
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestK3dApproverLogin_FR_ADM_05 keeps the k3d install wired for the
// approver steps of the access request scenario (ADR-0069, threat model
// finding F14, NFR-QA-01): admin login redirects to the Admin API
// port-forward, the provider is registered (or patched) with the realm's
// admin client, and the e2e environment file names the approver.
func TestK3dApproverLogin_FR_ADM_05(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy/ci/k3d-install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{
		`--set "controlplane.identity.adminURL=https://localhost:$ADMIN_PORT"`,
		`"admin_client": {"client_id": d["admin-client-id"], "client_secret": d["admin-client-secret"]}`,
		"\n    set_idp_admin_client\n",
		// The reused provider is patched on every run, as a merge patch
		// with the ETag of the read (If-Match).
		`admin_api PATCH "/identity-providers/$IDP_ID" "@$WORK/idp-patch.json" application/merge-patch+json "$etag"`,
		`[[ $# -ge 3 ]] && args+=(-H "Content-Type: ${4:-application/json}" --data-binary "$3")`,
		`[[ $# -ge 5 ]] && args+=(-H "If-Match: $5")`,
		// Both paths name the chart setting when the admin client is missing.
		"\n  require_admin_client\n  start_admin_api\n  admin_api GET /identity-providers ",
		"no admin-client-id (keycloak.bundled.adminClient.enabled)",
		"\nZERORAY_E2E_APPROVER_USER=bob\n",
		"\nZERORAY_E2E_APPROVER_PASSWORD=$bob\n",
		"\nZERORAY_E2E_APPROVER_GROUP=engineering\n",
		"\nZERORAY_E2E_ADMIN_URL=https://localhost:$ADMIN_PORT/api/admin/v1\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("deploy/ci/k3d-install.sh does not contain %q", want)
		}
	}
	fn := s[strings.Index(s, "\nset_idp_admin_client() {"):]
	fn = fn[:strings.Index(fn, "\n}\n")]
	if strings.Contains(fn, "return 0") {
		t.Error("set_idp_admin_client returns before the PATCH; it must refresh the client secret on every run")
	}
}

// TestLoginTTL_FR_IDN_04 checks that controlplane.identity.loginTTL becomes
// identity.login_ttl with a 30-minute default, long enough for a first login
// that sets a password and registers a security key at the identity provider
// (15 minutes per Keycloak step on the single-node realm), that
// controlplane.config can still override it, and that a malformed value is
// refused.
func TestLoginTTL_FR_IDN_04(t *testing.T) {
	cpCfg := func(objs []object) map[string]any {
		t.Helper()
		var cfg map[string]any
		if err := yaml.Unmarshal([]byte(str(find(t, objs, "ConfigMap", cpNS, "zeroray-controlplane"), "data", "config.yaml")), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	if got := str(cpCfg(renderK3d(t)), "identity", "login_ttl"); got != "30m" {
		t.Errorf("default identity.login_ttl = %q, want 30m", got)
	}
	if got := str(cpCfg(renderK3d(t, "--set", "controlplane.identity.loginTTL=45m")), "identity", "login_ttl"); got != "45m" {
		t.Errorf("loginTTL=45m: identity.login_ttl = %q", got)
	}
	if got := str(cpCfg(renderK3d(t, "--set", "controlplane.config.identity.login_ttl=1h")), "identity", "login_ttl"); got != "1h" {
		t.Errorf("config override: identity.login_ttl = %q, want 1h", got)
	}
	if got := str(cpCfg(renderK3d(t)), "identity", "admin_url"); got == "" {
		t.Error("loginTTL drops identity.admin_url")
	}
	root := repoRoot(t)
	if _, err := render(t, "-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
		"--set-file", "keycloak.bundled.realmTemplate="+filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"),
		"--set", "controlplane.identity.loginTTL=soon"); err == nil || !strings.Contains(err.Error(), "loginTTL") {
		t.Errorf("malformed loginTTL: err = %v, want a loginTTL error", err)
	}
}

// The bundled Keycloak keeps its data on an existing claim when one is named
// (demo MFA login survives restarts, FR-IDN-01); otherwise an emptyDir.
func TestKeycloakPersistence_FR_IDN_01(t *testing.T) {
	dataVolume := func(d object) map[string]any {
		t.Helper()
		vols, _ := get(d, "spec", "template", "spec", "volumes").([]any)
		for _, v := range vols {
			if m, ok := v.(map[string]any); ok && m["name"] == "data" {
				return m
			}
		}
		t.Fatal("keycloak has no data volume")
		return nil
	}
	d := find(t, renderK3d(t), "Deployment", idpNS, "zeroray-keycloak")
	if v := dataVolume(d); v["emptyDir"] == nil || v["persistentVolumeClaim"] != nil {
		t.Errorf("default data volume = %v, want emptyDir only", v)
	}
	if get(d, "spec", "strategy") != nil {
		t.Errorf("default strategy = %v, want unset", get(d, "spec", "strategy"))
	}
	d = find(t, renderK3d(t, "--set", "keycloak.bundled.persistence.existingClaim=kc-data"), "Deployment", idpNS, "zeroray-keycloak")
	v := dataVolume(d)
	if v["emptyDir"] != nil || str(v, "persistentVolumeClaim", "claimName") != "kc-data" {
		t.Errorf("data volume = %v, want claim kc-data only", v)
	}
	if got := str(d, "spec", "strategy", "type"); got != "Recreate" {
		t.Errorf("strategy = %q, want Recreate", got)
	}
}

// TestKeycloakChartClaimAndProxy_FR_IDN_01 checks the values the single-node
// install uses instead of patching the Deployment: a chart-created data
// claim kept on uninstall, the forwarded headers of a TLS-terminating front
// and the separate admin console URL.
func TestKeycloakChartClaimAndProxy_FR_IDN_01(t *testing.T) {
	objs := renderK3d(t, "--set", "keycloak.bundled.persistence.size=2Gi",
		"--set", "keycloak.bundled.proxyHeaders=xforwarded",
		"--set", "keycloak.bundled.adminHostname=http://localhost:8080")
	pvc := find(t, objs, "PersistentVolumeClaim", idpNS, "zeroray-keycloak-data")
	if got := str(pvc, "spec", "resources", "requests", "storage"); got != "2Gi" {
		t.Errorf("claim size = %q, want 2Gi", got)
	}
	if got := str(pvc, "metadata", "annotations", "helm.sh/resource-policy"); got != "keep" {
		t.Errorf("claim resource-policy = %q, want keep", got)
	}
	d := find(t, objs, "Deployment", idpNS, "zeroray-keycloak")
	if got := str(d, "spec", "strategy", "type"); got != "Recreate" {
		t.Errorf("strategy = %q, want Recreate", got)
	}
	var claim string
	for _, v := range list(podSpec(d), "volumes") {
		if str(v, "name") == "data" {
			claim = str(v, "persistentVolumeClaim", "claimName")
		}
	}
	if claim != "zeroray-keycloak-data" {
		t.Errorf("data volume claim = %q, want zeroray-keycloak-data", claim)
	}
	env := map[string]string{}
	for _, e := range list(list(podSpec(d), "containers")[0], "env") {
		env[str(e, "name")] = str(e, "value")
	}
	if env["KC_PROXY_HEADERS"] != "xforwarded" || env["KC_HOSTNAME_ADMIN"] != "http://localhost:8080" {
		t.Errorf("KC_PROXY_HEADERS = %q, KC_HOSTNAME_ADMIN = %q", env["KC_PROXY_HEADERS"], env["KC_HOSTNAME_ADMIN"])
	}
	// An existing claim wins; no claim is created then.
	objs = renderK3d(t, "--set", "keycloak.bundled.persistence.size=2Gi", "--set", "keycloak.bundled.persistence.existingClaim=kc-data")
	for _, o := range objs {
		if o.kind() == "PersistentVolumeClaim" && o.ns() == idpNS {
			t.Errorf("claim %s rendered although existingClaim is set", o.name())
		}
	}
	if e := keycloakEnvNames(objs); e["KC_PROXY_HEADERS"] {
		t.Error("KC_PROXY_HEADERS set without keycloak.bundled.proxyHeaders")
	}
}

func keycloakEnvNames(objs []object) map[string]bool {
	out := map[string]bool{}
	for _, o := range objs {
		if o.kind() == "Deployment" && o.name() == "zeroray-keycloak" {
			for _, e := range list(list(podSpec(o), "containers")[0], "env") {
				out[str(e, "name")] = true
			}
		}
	}
	return out
}

// TestSingleNodeProfile_NFR_OPS_01 checks values-single-node.yaml, the
// profile of deploy/single-node/install.sh (ADR-0058): one data plane
// replica and Keycloak as ClusterIP behind the front, Keycloak trusting the
// front's forwarded headers with its data on a claim, the break-glass token
// off by default, the bundled dependencies and the private ACME CA, and the
// k3d-only Keycloak load balancer sources off.
func TestSingleNodeProfile_NFR_OPS_01(t *testing.T) {
	root := repoRoot(t)
	objs, err := render(t, "-f", filepath.Join(root, "deploy/helm/zeroray/values-single-node.yaml"),
		"--set", "baseDomain=demo.example.com",
		"--set-file", "keycloak.bundled.realmTemplate="+filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"))
	if err != nil {
		t.Fatalf("helm template: %v", err)
	}
	dp := find(t, objs, "Deployment", dpNS, "zeroray-dataplane")
	if r := fmt.Sprint(get(dp, "spec", "replicas")); r != "1" {
		t.Errorf("data plane replicas = %s, want 1", r)
	}
	for _, s := range []object{find(t, objs, "Service", dpNS, "zeroray-dataplane"), find(t, objs, "Service", idpNS, "zeroray-keycloak")} {
		if got := str(s, "spec", "type"); got != "ClusterIP" {
			t.Errorf("Service %s/%s type = %q, want ClusterIP (the front owns the node ports)", s.ns(), s.name(), got)
		}
	}
	find(t, objs, "PersistentVolumeClaim", idpNS, "zeroray-keycloak-data")
	find(t, objs, "StatefulSet", cpNS, "zeroray-postgresql")
	find(t, objs, "Deployment", cpNS, "zeroray-acme-ca")
	if e := keycloakEnvNames(objs); !e["KC_PROXY_HEADERS"] || !e["KC_HOSTNAME_ADMIN"] {
		t.Errorf("Keycloak env %v lacks KC_PROXY_HEADERS or KC_HOSTNAME_ADMIN", e)
	}
	if env := controlplaneEnv(t, objs); env["ZERORAY_IDENTITY_BREAK_GLASS_TOKEN_FILE"] != nil {
		t.Error("break-glass token is on by default; install.sh enables it only during setup (ADR-0058)")
	}
	for _, o := range objs {
		if o.kind() == "NetworkPolicy" && o.ns() == idpNS && strings.Contains(fmt.Sprint(o), "svccontroller.k3s.cattle.io") {
			t.Errorf("NetworkPolicy %s admits K3s ServiceLB pods; loadBalancerSources is development and CI only", o.name())
		}
	}
	raw, err := os.ReadFile(filepath.Join(root, "deploy/single-node/install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"values-single-node.yaml", "controlplane.breakGlassToken.generate=$BREAK_GLASS", "disable_break_glass", "dataplane.edge.enabled=true", "@sha256:",
		// The front sees real client addresses only on host ports; K3s
		// ServiceLB masquerades (ADR-0058 decision 5).
		"hostPort: 80", "hostPort: 443", "type: ClusterIP",
		// Bundle mode: integrity check and no pull fallback (decision 3).
		"sha256sum -c", "images.pullPolicy=Never", "io.cri-containerd.pinned=pinned", "disable-network-policy",
		// The pod network bridge address is not a trusted proxy (ADR-0058
		// decision 6): locally forwarded requests keep a client address.
		"address_exclude(ipaddress.ip_network(net[1]))"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("deploy/single-node/install.sh does not contain %q", want)
		}
	}
	for _, unwanted := range []string{"type: LoadBalancer", "externalTrafficPolicy: Local"} {
		if strings.Contains(string(raw), unwanted) {
			t.Errorf("deploy/single-node/install.sh contains %q: the front must not sit behind K3s ServiceLB", unwanted)
		}
	}
}

// TestBundleImages_NFR_OPS_01 checks that build-bundle.sh finds every
// third-party image the single-node installation runs, each pinned by
// digest exactly as values.yaml and install.sh pin it (ADR-0058), so a
// layout change cannot silently drop an image from the bundle.
func TestBundleImages_NFR_OPS_01(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	root := repoRoot(t)
	cmd := exec.Command("bash", filepath.Join(root, "deploy/single-node/build-bundle.sh"), "--print-images")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build-bundle.sh --print-images: %v\n%s", err, out)
	}
	values, err := os.ReadFile(filepath.Join(root, "deploy/helm/zeroray/values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := yaml.Unmarshal(values, &v); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, name := range []string{"postgresql", "keycloak", "minio"} {
		img := get(v, "images", name)
		want[name] = fmt.Sprintf("%s:%s %s", str(img, "repository"), str(img, "tag"), str(img, "digest"))
	}
	script, err := os.ReadFile(filepath.Join(root, "deploy/single-node/install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^FRONT_IMAGE=\$\{FRONT_IMAGE:-([^@}]+)@(sha256:[0-9a-f]{64})\}$`).FindStringSubmatch(string(script))
	if m == nil {
		t.Fatal("install.sh: FRONT_IMAGE is not pinned by digest")
	}
	want["traefik"] = m[1] + " " + m[2]
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			t.Fatalf("unexpected line %q", line)
		}
		got[f[0]] = f[1] + " " + f[2]
	}
	for name, w := range want {
		if got[name] != w {
			t.Errorf("bundle image %s = %q, want %q", name, got[name], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("bundle images %v, want exactly %v", got, want)
	}
}

// TestDataplaneForwardedProxies_FR_POL_02 checks the chart side of trusted
// X-Forwarded-For proxies (FR-POL-02 client address conditions, ADR-0059,
// #173): off by default and in the k3d
// profile, rendered from dataplane.forwarded.trustedCIDRs into
// server.forwarded.trusted_cidrs, never trusting every address, and in the
// single-node profile paired with a public port open only to the front.
func TestDataplaneForwardedProxies_FR_POL_02(t *testing.T) {
	dpConfig := func(objs []object) map[string]any {
		t.Helper()
		var cfg map[string]any
		if err := yaml.Unmarshal([]byte(str(find(t, objs, "ConfigMap", dpNS, "zeroray-dataplane"), "data", "config.yaml")), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	if got := get(dpConfig(renderK3d(t)), "server", "forwarded"); got != nil {
		t.Errorf("k3d profile trusts forwarding proxies: %v", got)
	}
	objs := renderK3d(t, "--set-json", `dataplane.forwarded.trustedCIDRs=["10.42.0.0/24","fd00::/64"]`)
	if got := fmt.Sprint(get(dpConfig(objs), "server", "forwarded", "trusted_cidrs")); got != "[10.42.0.0/24 fd00::/64]" {
		t.Errorf("server.forwarded.trusted_cidrs = %s", got)
	}
	root := repoRoot(t)
	realm := "keycloak.bundled.realmTemplate=" + filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl")
	for _, bad := range []string{`["0.0.0.0/0"]`, `["::/0"]`, `["pod-network"]`} {
		if _, err := render(t, "-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"), "--set-file", realm,
			"--set-json", "dataplane.forwarded.trustedCIDRs="+bad); err == nil || !strings.Contains(err.Error(), "dataplane.forwarded.trustedCIDRs") {
			t.Errorf("trustedCIDRs=%s: err = %v, want a refusal", bad, err)
		}
	}
	sn, err := render(t, "-f", filepath.Join(root, "deploy/helm/zeroray/values-single-node.yaml"), "--set", "baseDomain=demo.example.com",
		"--set-file", realm, "--set-json", `dataplane.forwarded.trustedCIDRs=["10.42.0.0/24"]`)
	if err != nil {
		t.Fatalf("helm template: %v", err)
	}
	np := find(t, sn, "NetworkPolicy", dpNS, "zeroray-dataplane")
	rules := list(np, "spec", "ingress")
	if len(rules) == 0 {
		t.Fatal("data plane NetworkPolicy has no ingress rules")
	}
	from := fmt.Sprint(list(rules[0], "from"))
	if !strings.Contains(from, "zeroray-front") || strings.Contains(from, "ipBlock") {
		t.Errorf("single-node public port admits %s, want only the front namespace", from)
	}
}

// TestSingleNodeTrustedProxies_FR_POL_02 runs the installer's computation
// of dataplane.forwarded.trustedCIDRs on fixed node data: each pod CIDR is
// trusted except its bridge address (cni0, the first host address), which
// stays untrusted so that locally forwarded requests keep a client address
// (ADR-0058 decision 6), and nothing outside the pod CIDRs is trusted.
func TestSingleNodeTrustedProxies_FR_POL_02(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy/single-node/install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)trustedCIDRs=\$\(kubectl get nodes -o json \| python3 -c '\n(.*?)'\)"\)`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("install.sh: trustedCIDRs computation not found")
	}
	cmd := exec.Command(py, "-c", string(m[1]))
	cmd.Stdin = strings.NewReader(`{"items": [{"spec": {"podCIDR": "10.42.0.0/24"}}, {"spec": {"podCIDR": "fd00:42::/120"}}, {"spec": {}}]}`)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("trustedCIDRs computation: %v", err)
	}
	var list []string
	if err := json.Unmarshal(out, &list); err != nil {
		t.Fatalf("output %q: %v", out, err)
	}
	var trusted []netip.Prefix
	for _, c := range list {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("prefix %q: %v", c, err)
		}
		trusted = append(trusted, p)
	}
	covered := func(a netip.Addr) bool {
		for _, p := range trusted {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	for _, pod := range []string{"10.42.0.0/24", "fd00:42::/120"} {
		p := netip.MustParsePrefix(pod)
		bridge := p.Addr().Next()
		for a := p.Addr(); p.Contains(a); a = a.Next() {
			if got, want := covered(a), a != bridge; got != want {
				t.Errorf("%s: trusted = %v, want %v", a, got, want)
			}
		}
	}
	for _, a := range []string{"10.42.1.1", "10.41.255.255", "10.43.0.1", "fd00:42::100", "192.0.2.1"} {
		if covered(netip.MustParseAddr(a)) {
			t.Errorf("%s outside the pod CIDRs is trusted", a)
		}
	}
}

// TestSingleNodeGeoIP_FR_POL_02 checks that the single-node installer
// provisions a GeoIP country database for country rules (ADR-0058 decision
// 9, ADR-0032): DB-IP Lite by default, refreshed by a timer, format-checked,
// mounted through a claim (restricted Pod Security) and configured only when
// the file exists.
func TestSingleNodeGeoIP_FR_POL_02(t *testing.T) {
	root := repoRoot(t)
	script, err := os.ReadFile(filepath.Join(root, "deploy/single-node/install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"GEOIP=${GEOIP:-dbip}",
		"https://download.db-ip.com/free/dbip-country-lite-$m.mmdb.gz",
		"GeoLite2-Country",
		`$'\xab\xcd\xefMaxMind.com'`, // format check before the replace
		"GEOIP_UNIT=zeroray-geoip-update", `"/etc/systemd/system/$GEOIP_UNIT.timer"`,
		"--proto '=https' --proto-redir '=https'", // no downgrade to HTTP
		`"$url.sha256"`, // MaxMind checksum
		"GEOIP_USER=zeroray-geoip", "User=$GEOIP_USER", "ProtectSystem=strict", "CapabilityBoundingSet=\n", "NoNewPrivileges=yes",
		"--no-same-owner", `! -L "$f"`, // archive member is a regular file
		`rm -f "$STATE_DIR/maxmind-account"`,
		`systemctl disable --now "$GEOIP_UNIT.timer"`,
		"hostPath: {path: $GEOIP_DIR, type: Directory}",
		"GEOIP_PV=zeroray-geoip", `"persistentVolumeClaim":{"claimName":"'"$GEOIP_PV"'","readOnly":true}`,
		`[[ "$GEOIP" != off && -s "$GEOIP_DIR/country.mmdb" ]] || return 0`,
	} {
		if !strings.Contains(string(script), want) {
			t.Errorf("install.sh does not contain %q", want)
		}
	}
	guide, err := os.ReadFile(filepath.Join(root, "deploy/single-node/README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ReplaceAll(string(guide), "\n", " "), "IP Geolocation by DB-IP") {
		t.Error("guide lacks the DB-IP attribution")
	}
}

// TestSingleNodeSecondFactor_FR_IDN_04 checks that the single-node
// installer keeps a second factor mandatory with security keys first by
// default and TOTP as the alternative (ADR-0058 decision 7), and that the
// guide tells operators to accept the security key's amr value hwk in
// policy MFA rules.
func TestSingleNodeSecondFactor_FR_IDN_04(t *testing.T) {
	root := repoRoot(t)
	script, err := os.ReadFile(filepath.Join(root, "deploy/single-node/install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"SECOND_FACTOR=${SECOND_FACTOR:-webauthn}",
		"webauthn-register", "CONFIGURE_TOTP", "default=false", // enrolment comes from the flow
		`\"requirement\":\"REQUIRED\"`, // conditional-user-configured: a second factor is mandatory
		"webauthn-authenticator", "auth-otp-form",
		"zeroraySecondFactor", // switch users only when the setting is new or changed
		"webAuthnPolicyAuthenticatorAttachment=cross-platform",  // a YubiKey, not Apple Passwords
		"webAuthnPolicyUserVerificationRequirement=discouraged", // a touch, no key PIN
		"accessCodeLifespanUserAction=900",                      // time for a first login with key registration
		"delete_credential",                                     // users can remove credentials
		"zeroray browser second factor setup",                   // users without a second factor set one up
		"conditional-credential", `"included":"false"`,          // ... when no second factor was used in the login
		"zeroray-totp", "zeroray-security-key", // per-user alternative role
		"deny-access-authenticator", `directGrantFlow="$DG"`, // password grants refused
		"directAccessGrantsEnabled=false",                                     // ... on every client
		`--rolename "default-roles-$REALM"`,                                   // account console roles
		`-o "$first" -l 100`,                                                  // every page of users
		`"group_id":"zeroray-policy-admins"`, `"role":"Policy Administrator"`, // separation of duties (FR-ADM-02)
		"k create groups $R -s name=zeroray-policy-admins",
	} {
		if !strings.Contains(string(script), want) {
			t.Errorf("install.sh does not contain %q", want)
		}
	}
	guide, err := os.ReadFile(filepath.Join(root, "deploy/single-node/README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(guide), "Users without a security key") {
		t.Error("guide does not describe the fallback for users without a security key")
	}
	if !strings.Contains(string(guide), "must therefore list `hwk` and `otp`") {
		t.Error("guide does not tell operators to accept hwk in policy MFA rules")
	}
}

// TestExistingClusterProfile_NFR_OPS_01 checks values-existing-cluster.yaml,
// the values of the manual installation into an existing cluster
// (deploy/kubernetes/README.md): namespaces and Secrets created by the
// operator, the data plane and the admin UI on their own load balancer
// addresses with the client address kept, the admin UI limited to the
// administrators' networks, the wildcard certificate on both listeners,
// Keycloak behind the operator's ingress controller, and the break-glass
// token off unless the setup turns it on.
func TestExistingClusterProfile_NFR_OPS_01(t *testing.T) {
	root := repoRoot(t)
	objs, err := render(t, "-f", filepath.Join(root, "deploy/kubernetes/values-existing-cluster.yaml"),
		"--set", "baseDomain=demo.example.com",
		"--set", "controlplane.identity.adminURL=https://admin.demo.example.com",
		"--set", "keycloak.bundled.hostname=https://keycloak.demo.example.com",
		"--set-file", "keycloak.bundled.realmTemplate="+filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"))
	if err != nil {
		t.Fatalf("helm template: %v", err)
	}
	for _, o := range objs {
		if o.kind() == "Namespace" {
			t.Errorf("Namespace %s rendered; the guide creates the namespaces before the install (step 4)", o.name())
		}
	}
	for _, s := range []object{find(t, objs, "Service", dpNS, "zeroray-dataplane"), find(t, objs, "Service", cpNS, "zeroray-controlplane")} {
		if got := str(s, "spec", "type"); got != "LoadBalancer" {
			t.Errorf("Service %s/%s type = %q, want LoadBalancer", s.ns(), s.name(), got)
		}
		if got := str(s, "spec", "externalTrafficPolicy"); got != "Local" {
			t.Errorf("Service %s/%s externalTrafficPolicy = %q, want Local (client address for policies and rate limits)", s.ns(), s.name(), got)
		}
	}
	if got := str(find(t, objs, "Service", idpNS, "zeroray-keycloak"), "spec", "type"); got != "ClusterIP" {
		t.Errorf("Keycloak Service type = %q, want ClusterIP (published through the ingress controller)", got)
	}
	if e := keycloakEnvNames(objs); !e["KC_PROXY_HEADERS"] || !e["KC_HOSTNAME_ADMIN"] {
		t.Errorf("Keycloak env %v lacks KC_PROXY_HEADERS or KC_HOSTNAME_ADMIN", e)
	}
	find(t, objs, "PersistentVolumeClaim", idpNS, "zeroray-keycloak-data")
	find(t, objs, "Deployment", cpNS, "zeroray-acme-ca")
	if env := controlplaneEnv(t, objs); env["ZERORAY_IDENTITY_BREAK_GLASS_TOKEN_FILE"] != nil {
		t.Error("break-glass token is on by default; the guide turns it on only for the setup (steps 6 to 10)")
	}
	adminLimited := false
	for _, o := range objs {
		switch o.kind() {
		case "Deployment", "StatefulSet":
			if !strings.Contains(fmt.Sprint(get(o, "spec", "template", "spec", "imagePullSecrets")), "zeroray-registry") {
				t.Errorf("%s %s/%s has no pull Secret zeroray-registry", o.kind(), o.ns(), o.name())
			}
		case "NetworkPolicy":
			if o.ns() == cpNS && strings.Contains(fmt.Sprint(o), "203.0.113.0/24") {
				adminLimited = true
			}
		}
	}
	if !adminLimited {
		t.Error("no NetworkPolicy limits the Admin API to the administrators' networks (adminIngressFrom ipBlock)")
	}
	if !strings.Contains(fmt.Sprint(objs), "zeroray-tls") {
		t.Error("rendered chart does not use the wildcard certificate Secret zeroray-tls")
	}
}

// TestExistingClusterKeycloakSetup_FR_IDN_04 checks the realm script of the
// manual installation (ADR-0060 decision 6): besides the security key next
// to TOTP (amr hwk), a login that used no second factor must pass a
// conditional subflow whose authenticator is REQUIRED (so a user without a
// credential registers one before the login completes), and the realm's
// direct grant flow only denies, so a password alone yields no token. The
// script itself was run against Keycloak 26.8.2 (ADR-0060, Consequences);
// this test guards those pieces against removal.
func TestExistingClusterKeycloakSetup_FR_IDN_04(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "deploy/kubernetes/keycloak-realm-setup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	for _, want := range []string{
		// Setup subflow (same as deploy/single-node/install.sh): conditional,
		// "no otp or webauthn used", then the default or the alternative
		// factor as REQUIRED by realm role.
		`S="zeroray browser second factor setup"`, `subflow "$P" "$S" 30`,
		`step "$FS" conditional-credential 0 "no second factor used" '{"credentials":"otp##webauthn","included":"false"}'`,
		`step "$FD" conditional-user-role 0`, `step "$FA" conditional-user-role 0`,
		`auth "$FD" "$default_auth"`, `auth "$FA" "$alt_auth"`,
		`-s enabled=true -s defaultAction="$default"`,
		// Password grant denied for every client, and no client overrides
		// the realm's flows.
		"deny-access-authenticator", `directGrantFlow="$DG"`, "directAccessGrantsEnabled=false",
		"authenticationFlowBindingOverrides",
		// Security key policy and the second factor's amr value.
		`default.reference.value"=hwk`, "webAuthnPolicyAuthenticatorAttachment=cross-platform",
		"webAuthnPolicyUserVerificationRequirement=discouraged",
		"default-roles-$REALM", "zeroray-policy-admins",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("keycloak-realm-setup.sh does not contain %q", want)
		}
	}
	// The client override check runs before the script changes anything.
	if o, u := strings.Index(script, "authenticationFlowBindingOverrides"), strings.Index(script, "k update "); o < 0 || u < 0 || o > u {
		t.Error("keycloak-realm-setup.sh must check client flow overrides before its first change")
	}
	// The second-factor subflow must never be made optional or disabled.
	for _, unwanted := range []string{`\"requirement\":\"DISABLED\"`, `\"requirement\":\"OPTIONAL\"`} {
		if strings.Contains(script, unwanted) {
			t.Errorf("keycloak-realm-setup.sh sets %s on a flow execution", unwanted)
		}
	}
	guide, err := os.ReadFile(filepath.Join(root, "deploy/kubernetes/README.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"keycloak-realm-setup.sh", "Policy Administrator", "values-existing-cluster.yaml",
		"`hwk` and `otp`", "*Reset password* with *Temporary* on", "grep -o unauthorized_client", "ADR-0060", "Do not change these by hand"} {
		if !strings.Contains(string(guide), want) {
			t.Errorf("deploy/kubernetes/README.md does not mention %q", want)
		}
	}
}

// TestExistingClusterKeycloakIngress_FR_IDN_01 checks that in the manual
// installation only the configured ingress controller reaches Keycloak,
// which trusts forwarded headers (ADR-0060 decision 3, ADR-0059): the
// rendered policy admits exactly the values' peer and not every namespace.
func TestExistingClusterKeycloakIngress_FR_IDN_01(t *testing.T) {
	root := repoRoot(t)
	objs, err := render(t, "-f", filepath.Join(root, "deploy/kubernetes/values-existing-cluster.yaml"),
		"--set", "baseDomain=demo.example.com",
		"--set", "keycloak.bundled.hostname=https://keycloak.demo.example.com",
		"--set-file", "keycloak.bundled.realmTemplate="+filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"))
	if err != nil {
		t.Fatalf("helm template: %v", err)
	}
	found := false
	for _, o := range objs {
		if o.kind() != "NetworkPolicy" || o.ns() != idpNS {
			continue
		}
		for _, rule := range list(o, "spec", "ingress") {
			for _, port := range list(rule, "ports") {
				if fmt.Sprint(get(port, "port")) != "8080" {
					continue
				}
				from := list(rule, "from")
				found = true
				if len(from) != 1 || str(from[0], "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") != "ingress-controller-namespace" ||
					str(from[0], "podSelector", "matchLabels", "app.kubernetes.io/name") != "ingress-controller-pod-label" {
					t.Errorf("Keycloak port 8080 admits %v, want only the ingress controller from keycloak.bundled.ingressFrom", from)
				}
			}
		}
	}
	if !found {
		t.Error("no NetworkPolicy rule for Keycloak port 8080")
	}
}

// The GeoIP manifest of the existing-cluster guide fills the volume zeroray-geoip with a checked country
// database that the chart mounts read-only (FR-POL-02 country rule, ADR-0060 decision 10). The values file keeps
// controlplane.geoip commented out, because a configured file that does not exist yet stops the control plane.
func TestExistingClusterGeoIP_FR_POL_02(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "deploy/kubernetes/geoip.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]object{}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		var o map[string]any
		if err := dec.Decode(&o); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("decode geoip.yaml: %v", err)
		}
		if o != nil {
			if object(o).ns() != cpNS {
				t.Errorf("%s in namespace %q, want %s", object(o).kind(), object(o).ns(), cpNS)
			}
			kinds[object(o).kind()] = o
		}
	}
	if str(kinds["PersistentVolumeClaim"], "metadata", "name") != "zeroray-geoip" {
		t.Error("geoip.yaml has no PersistentVolumeClaim zeroray-geoip")
	}
	for _, rule := range list(kinds["NetworkPolicy"], "spec", "egress") {
		for _, port := range list(rule, "ports") {
			if fmt.Sprint(get(port, "port")) != "443" {
				t.Errorf("GeoIP NetworkPolicy allows egress port %v, want only 443", get(port, "port"))
			}
		}
	}
	for _, rule := range list(kinds["NetworkPolicy"], "spec", "egress") {
		for _, peer := range list(rule, "to") {
			except := fmt.Sprint(list(peer, "ipBlock", "except"))
			if !strings.Contains(except, "10.0.0.0/8") && !strings.Contains(except, "fc00::/7") {
				t.Errorf("GeoIP egress to %v does not exclude private ranges", get(peer, "ipBlock"))
			}
		}
	}
	if list(kinds["NetworkPolicy"], "spec", "ingress") != nil {
		t.Error("GeoIP NetworkPolicy admits ingress")
	}
	pod := get(kinds["CronJob"], "spec", "jobTemplate", "spec", "template", "spec")
	podObj, _ := pod.(map[string]any)
	if get(podObj, "securityContext", "runAsNonRoot") != true || str(podObj, "securityContext", "seccompProfile", "type") != "RuntimeDefault" {
		t.Error("GeoIP pod is not restricted (runAsNonRoot, seccomp RuntimeDefault)")
	}
	ctrs := list(podObj, "containers")
	if len(ctrs) != 1 {
		t.Fatalf("GeoIP CronJob has %d containers, want 1", len(ctrs))
	}
	c := ctrs[0]
	if !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(str(c, "image")) {
		t.Errorf("GeoIP image %q is not pinned by digest", str(c, "image"))
	}
	if get(c, "securityContext", "allowPrivilegeEscalation") != false || get(c, "securityContext", "readOnlyRootFilesystem") != true {
		t.Error("GeoIP container allows privilege escalation or a writable root file system")
	}
	script := fmt.Sprint(list(c, "args"))
	for _, want := range []string{"download.db-ip.com/free/dbip-country-lite-", "abcdef4d61784d696e642e636f6d",
		`mv -f "$tmp/country.mmdb" /geoip/country.mmdb`, "IP Geolocation by DB-IP",
		// HTTPS only, also after redirects, with a time limit.
		`--proto '=https' --proto-redir '=https' --max-time`,
		// MaxMind: checksum, safe extraction, key on a pipe only, stale runs removed.
		`"$url.sha256"`, "sha256sum", "--no-same-owner", `[ ! -L "$f" ]`, "auth | get -K - ", "rm -rf /geoip/.update.*"} {
		if !strings.Contains(script, want) {
			t.Errorf("GeoIP script lacks %q", want)
		}
	}
	claimOK := false
	for _, v := range list(podObj, "volumes") {
		claimOK = claimOK || str(v, "persistentVolumeClaim", "claimName") == "zeroray-geoip"
	}
	if !claimOK {
		t.Error("GeoIP CronJob does not mount zeroray-geoip")
	}

	values, err := os.ReadFile(filepath.Join(root, "deploy/kubernetes/values-existing-cluster.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(values), "  # geoip:\n") || strings.Contains(string(values), "\n  geoip:") {
		t.Error("values-existing-cluster.yaml must keep controlplane.geoip commented out")
	}
	objs, err := render(t, "-f", filepath.Join(root, "deploy/kubernetes/values-existing-cluster.yaml"),
		"--set", "baseDomain=demo.example.com",
		"--set", "keycloak.bundled.hostname=https://keycloak.demo.example.com",
		"--set-file", "keycloak.bundled.realmTemplate="+filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"),
		"--set", "controlplane.geoip.volume.persistentVolumeClaim.claimName=zeroray-geoip",
		"--set", "controlplane.geoip.volume.persistentVolumeClaim.readOnly=true",
		"--set", "controlplane.geoip.file=country.mmdb")
	if err != nil {
		t.Fatalf("helm template: %v", err)
	}
	if got := str(controlPlaneConfig(t, objs), "policy", "geoip_database"); got != "/etc/zeroray/geoip/country.mmdb" {
		t.Errorf("policy.geoip_database = %q, want /etc/zeroray/geoip/country.mmdb", got)
	}
	guide, err := os.ReadFile(filepath.Join(root, "deploy/kubernetes/README.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"kubectl apply -f kubernetes/geoip.yaml", "create job geoip-first --from=cronjob/zeroray-geoip-update",
		"claimName: zeroray-geoip", "file: country.mmdb", "https://portal.<domain>/logged-out"} {
		if !strings.Contains(string(guide), want) {
			t.Errorf("guide lacks %q", want)
		}
	}
}

// TestAuditCheckpointInterval_FR_AUD_03 checks that
// controlplane.audit.checkpointInterval becomes audit.checkpoint_interval of
// the control plane configuration, that it is left out by default (the
// control plane's hourly default), that values outside 1m to 24h or not in
// whole minutes or hours fail the render, and that the k3d install sets a
// short interval for the feature tour (siem.checkpoint-anchoring).
func TestAuditCheckpointInterval_FR_AUD_03(t *testing.T) {
	cpCfg := func(objs []object) map[string]any {
		t.Helper()
		var cfg map[string]any
		if err := yaml.Unmarshal([]byte(str(find(t, objs, "ConfigMap", cpNS, "zeroray-controlplane"), "data", "config.yaml")), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	if _, ok := cpCfg(renderK3d(t))["audit"]; ok {
		t.Error("audit section rendered without controlplane.audit.checkpointInterval")
	}
	for _, v := range []string{"1m", "2m", "90m", "24h"} {
		if got := str(cpCfg(renderK3d(t, "--set", "controlplane.audit.checkpointInterval="+v)), "audit", "checkpoint_interval"); got != v {
			t.Errorf("checkpointInterval=%s: audit.checkpoint_interval = %q", v, got)
		}
	}
	root := repoRoot(t)
	for _, v := range []string{"0m", "25h", "1441m", "30s", "soon", "1h30m"} {
		_, err := render(t, "-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
			"--set-file", "keycloak.bundled.realmTemplate="+filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"),
			"--set", "controlplane.audit.checkpointInterval="+v)
		if err == nil || !strings.Contains(err.Error(), "checkpointInterval") {
			t.Errorf("checkpointInterval=%s: err = %v, want a checkpointInterval error", v, err)
		}
	}
	b, err := os.ReadFile(filepath.Join(root, "deploy/ci/k3d-install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "--set controlplane.audit.checkpointInterval=2m") {
		t.Error("k3d-install.sh no longer sets controlplane.audit.checkpointInterval=2m for the feature tour")
	}
}
