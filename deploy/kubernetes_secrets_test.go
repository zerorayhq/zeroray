package deploy_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestKubernetesSecretImport_FR_CRT_03 checks that the chart passes the TLS
// Secrets it references to the control plane's import (pki.kubernetes_secrets,
// issue #385), so they are listed under /certificates and warned about before
// they expire: dataplane.tls.existingSecret with topology single plus
// controlplane.pki.kubernetesSecrets, read with a service account that may get
// exactly those Secrets, a token mounted only into the control plane
// container, and egress to the Kubernetes API server.
func TestKubernetesSecretImport_FR_CRT_03(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		objs := renderK3d(t)
		if v := get(controlPlaneConfig(t, objs), "pki", "kubernetes_secrets"); v != nil {
			t.Errorf("pki.kubernetes_secrets = %v without referenced Secrets", v)
		}
		dep := find(t, objs, "Deployment", cpNS, "zeroray-controlplane")
		if sa := str(podSpec(dep), "serviceAccountName"); sa != "" {
			t.Errorf("serviceAccountName = %q without referenced Secrets", sa)
		}
		for _, o := range objs {
			if o.kind() == "Role" && o.name() == "zeroray-cp-read-tls-"+cpNS {
				t.Errorf("Role rendered in %s without referenced Secrets", o.ns())
			}
		}
	})

	t.Run("single", func(t *testing.T) {
		objs := renderK3d(t, "--set", "dataplane.tls.existingSecret=portal-tls",
			"--set-json", `controlplane.pki.kubernetesSecrets=["apps/wildcard-tls","zeroray-dataplane/extra-tls"]`,
			"--set", "controlplane.pki.acme.dnsPropagationDelay=30s")
		cfg := controlPlaneConfig(t, objs)
		got := fmt.Sprint(get(cfg, "pki", "kubernetes_secrets"))
		if want := "[zeroray-dataplane/portal-tls apps/wildcard-tls zeroray-dataplane/extra-tls]"; got != want {
			t.Errorf("pki.kubernetes_secrets = %s, want %s", got, want)
		}
		if str(cfg, "pki", "acme", "dns_propagation_delay") != "30s" {
			t.Error("pki.acme lost next to pki.kubernetes_secrets")
		}

		sa := find(t, objs, "ServiceAccount", cpNS, "zeroray-controlplane")
		if get(sa, "automountServiceAccountToken") != false {
			t.Error("control plane ServiceAccount automounts its token")
		}
		for ns, names := range map[string][]string{dpNS: {"extra-tls", "portal-tls"}, "apps": {"wildcard-tls"}} {
			role := find(t, objs, "Role", ns, "zeroray-cp-read-tls-"+cpNS)
			rules := list(role, "rules")
			if len(rules) != 1 {
				t.Fatalf("Role %s/ has %d rules, want 1", ns, len(rules))
			}
			if fmt.Sprint(get(rules[0], "resources")) != "[secrets]" || fmt.Sprint(get(rules[0], "verbs")) != "[get]" ||
				fmt.Sprint(get(rules[0], "resourceNames")) != fmt.Sprint(names) {
				t.Errorf("Role in %s = %v, want get on secrets %v only", ns, rules[0], names)
			}
			rb := find(t, objs, "RoleBinding", ns, "zeroray-cp-read-tls-"+cpNS)
			subj := list(rb, "subjects")
			if len(subj) != 1 || str(subj[0], "name") != "zeroray-controlplane" || str(subj[0], "namespace") != cpNS {
				t.Errorf("RoleBinding in %s subjects = %v", ns, subj)
			}
		}

		dep := find(t, objs, "Deployment", cpNS, "zeroray-controlplane")
		spec := podSpec(dep)
		if str(spec, "serviceAccountName") != "zeroray-controlplane" || get(spec, "automountServiceAccountToken") != false {
			t.Errorf("pod serviceAccountName = %q, automount = %v", str(spec, "serviceAccountName"), get(spec, "automountServiceAccountToken"))
		}
		const saDir = "/var/run/secrets/kubernetes.io/serviceaccount"
		mountedIn := func(key string) []string {
			var names []string
			for _, c := range list(spec, key) {
				for _, m := range list(c, "volumeMounts") {
					if str(m, "name") == "kube-api-access" && str(m, "mountPath") == saDir && get(m, "readOnly") == true {
						names = append(names, str(c, "name"))
					}
				}
			}
			return names
		}
		if got := mountedIn("containers"); !slices.Equal(got, []string{"controlplane"}) {
			t.Errorf("API token mounted in containers %v, want [controlplane]", got)
		}
		if got := mountedIn("initContainers"); len(got) != 0 {
			t.Errorf("API token mounted in init containers %v", got)
		}
		var tokenVol bool
		for _, v := range list(spec, "volumes") {
			if str(v, "name") == "kube-api-access" {
				src := list(v, "projected", "sources")
				tokenVol = len(src) == 2 && str(src[0], "serviceAccountToken", "path") == "token" &&
					str(src[1], "configMap", "name") == "kube-root-ca.crt"
			}
		}
		if !tokenVol {
			t.Error("no projected service account token volume with the cluster CA")
		}

		policy := find(t, objs, "NetworkPolicy", cpNS, "zeroray-controlplane")
		if !egressPort(policy, 6443) {
			t.Errorf("control plane NetworkPolicy has no egress to the API server port 6443: %v", get(policy, "spec", "egress"))
		}
		if egressPort(find(t, renderK3d(t), "NetworkPolicy", cpNS, "zeroray-controlplane"), 6443) {
			t.Error("API server egress opened without referenced Secrets")
		}

		// apiServerEgressTo limits the rule to the API server's addresses, so
		// a restricted externalEgressTo is not widened.
		limited := find(t, renderK3d(t, "--set", "dataplane.tls.existingSecret=portal-tls",
			"--set-json", `controlplane.networkPolicy.apiServerEgressTo=["10.43.0.1/32","172.18.0.0/24"]`),
			"NetworkPolicy", cpNS, "zeroray-controlplane")
		found := false
		for _, r := range list(limited, "spec", "egress") {
			if !strings.Contains(fmt.Sprint(get(r, "ports")), "6443") {
				continue
			}
			found = true
			if got := fmt.Sprint(get(r, "to")); got != "[map[ipBlock:map[cidr:10.43.0.1/32]] map[ipBlock:map[cidr:172.18.0.0/24]]]" {
				t.Errorf("API server egress to = %s, want the two CIDRs only", got)
			}
		}
		if !found {
			t.Error("no API server egress rule with apiServerEgressTo")
		}
	})

	t.Run("management", func(t *testing.T) {
		// The DMZ cluster's Secrets are out of reach of the control plane.
		objs, err := render(t, append(splitBase(t), "--set", "topology=management",
			"--set-json", `controlplane.edgeLink.targets=["172.18.0.200:8443"]`,
			"--set-json", `controlplane.networkPolicy.edgeTo=["172.18.0.200/32"]`,
			"--set", "dataplane.tls.existingSecret=portal-tls")...)
		if err != nil {
			t.Fatalf("helm template: %v", err)
		}
		if v := get(controlPlaneConfig(t, objs), "pki", "kubernetes_secrets"); v != nil {
			t.Errorf("management imports the DMZ Secret: %v", v)
		}
	})

	t.Run("invalid", func(t *testing.T) {
		for _, ref := range []string{"no-namespace", "a/b/c", "Upper/x", "/x"} {
			if _, err := render(t, "--set-json", fmt.Sprintf(`controlplane.pki.kubernetesSecrets=[%q]`, ref)); err == nil {
				t.Errorf("reference %q rendered, want an error", ref)
			}
		}
	})
}

// egressPort reports whether a NetworkPolicy has an egress rule with the TCP
// port.
func egressPort(policy object, port int) bool {
	for _, r := range list(policy, "spec", "egress") {
		for _, p := range list(r, "ports") {
			if fmt.Sprint(get(p, "port")) == fmt.Sprint(port) {
				return true
			}
		}
	}
	return false
}

// TestRayEnvExample_FR_CON_01 checks deploy/ray/.env.example, which the
// comment in compose.yaml and the ray guide tell operators to copy (issue
// #385): it exists, lists every variable the shipped Compose files read, and
// holds placeholders only, never a token value.
func TestRayEnvExample_FR_CON_01(t *testing.T) {
	dir := filepath.Join(repoRoot(t), "deploy/ray")
	raw, err := os.ReadFile(filepath.Join(dir, ".env.example"))
	if err != nil {
		t.Fatal(err)
	}
	example := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimPrefix(strings.TrimSpace(line), "#")
		if k, v, ok := strings.Cut(line, "="); ok && regexp.MustCompile(`^ZERORAY_[A-Z_]+$`).MatchString(k) {
			example[k] = v
		}
	}
	ref := regexp.MustCompile(`\$\{(ZERORAY_[A-Z_]+)`)
	for _, f := range []string{"compose.yaml", "compose.server-ca.yaml"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ref.FindAllStringSubmatch(string(b), -1) {
			if _, ok := example[m[1]]; !ok {
				t.Errorf("%s reads %s, which .env.example does not list", f, m[1])
			}
		}
	}
	if v := example["ZERORAY_ENROLLMENT_TOKEN"]; !strings.HasPrefix(v, "<") {
		t.Errorf("ZERORAY_ENROLLMENT_TOKEN = %q, want a <placeholder>", v)
	}
	// Optional (ADR-0094, NFR-SEC-03): listed commented out, so a copied
	// .env keeps trust on first use until the fingerprints are filled in.
	if !regexp.MustCompile(`(?m)^#ZERORAY_ENROLLMENT_CA_FINGERPRINTS=<`).Match(raw) {
		t.Error(".env.example does not list ZERORAY_ENROLLMENT_CA_FINGERPRINTS commented out with a placeholder")
	}
	if !strings.Contains(string(mustRead(t, filepath.Join(dir, "compose.yaml"))), "cp .env.example .env") {
		t.Error("compose.yaml no longer explains how to create .env from .env.example")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
