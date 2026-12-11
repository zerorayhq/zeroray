package deploy_test

import (
	"fmt"
	"strings"
	"testing"
)

// networkHSMArgs are the values of the network HSM mode (ADR-0082) with a
// vendor module from a hostPath, as docs/operations/install.md shows them.
func networkHSMArgs(replicas string) []string {
	return []string{
		"--set", "controlplane.replicas=" + replicas,
		"--set", "controlplane.pkcs11.initSoftHSM=false",
		"--set", "controlplane.pkcs11.keyProvider=true",
		"--set", "controlplane.pkcs11.existingSecret=hsm-pin",
		"--set", "controlplane.pkcs11.tokenLabel=zeroray-partition",
		"--set", "controlplane.pkcs11.modulePath=/opt/pkcs11/libvendor-pkcs11.so",
		"--set-json", `controlplane.pkcs11.moduleVolume={"hostPath":{"path":"/opt/vendor-pkcs11","type":"Directory"}}`,
		"--set-json", `controlplane.pkcs11.moduleEnv=[{"name":"VENDOR_PKCS11_CONF","value":"/opt/pkcs11/vendor.conf"}]`,
	}
}

func controlPlaneContainer(t *testing.T, d object) any {
	t.Helper()
	for _, c := range list(podSpec(d), "containers") {
		if str(c, "name") == "controlplane" {
			return c
		}
	}
	t.Fatal("no controlplane container")
	return nil
}

// val renders a scalar of a manifest (numbers included) as text.
func val(v any, path ...string) string {
	x := get(v, path...)
	if x == nil {
		return ""
	}
	return fmt.Sprint(x)
}

func hasObject(objs []object, kind, ns, name string) bool {
	for _, o := range objs {
		if o.kind() == kind && o.name() == name && o.ns() == ns {
			return true
		}
	}
	return false
}

// TestControlPlaneSoftHSMSingleReplica_NFR_HA_02: with the SoftHSM2 token
// (the default) the control plane keeps one replica, the Recreate strategy,
// the token volume and its init container, and gets no PodDisruptionBudget;
// more replicas are refused and the message points at the network HSM mode
// (ADR-0082).
func TestControlPlaneSoftHSMSingleReplica_NFR_HA_02(t *testing.T) {
	objs := renderK3d(t)
	d := find(t, objs, "Deployment", cpNS, "zeroray-controlplane")
	if got := str(d, "spec", "strategy", "type"); got != "Recreate" {
		t.Errorf("strategy = %q, want Recreate", got)
	}
	if !hasObject(objs, "PersistentVolumeClaim", cpNS, "zeroray-controlplane-token") {
		t.Error("no token volume claim")
	}
	if hasObject(objs, "PodDisruptionBudget", cpNS, "zeroray-controlplane") {
		t.Error("PodDisruptionBudget rendered for one replica")
	}
	if inits := list(podSpec(d), "initContainers"); len(inits) == 0 || str(inits[0], "name") != "token-init" {
		t.Errorf("no token-init container first: %v", inits)
	}
	if get(podSpec(d), "affinity") != nil {
		t.Errorf("affinity = %v, want none for one replica", get(podSpec(d), "affinity"))
	}
	_, err := render(t, "--set", "controlplane.replicas=2")
	if err == nil || !strings.Contains(err.Error(), "controlplane.replicas must be 1") || !strings.Contains(err.Error(), "initSoftHSM=false") {
		t.Errorf("two replicas with SoftHSM2: %v, want a refusal naming the network HSM mode", err)
	}
}

// TestControlPlaneNetworkHSM_NFR_HA_02: in the network HSM mode the control
// plane runs two replicas that both serve requests (section 5.1, NFR-HA-02,
// ADR-0082): no token volume and no SoftHSM2 init, the module mounted
// read-only from its volume with its environment, a RollingUpdate strategy
// that starts a new pod before an old one stops, a preferred anti-affinity
// by node and a PodDisruptionBudget that keeps one pod.
func TestControlPlaneNetworkHSM_NFR_HA_02(t *testing.T) {
	objs := renderK3d(t, networkHSMArgs("2")...)
	d := find(t, objs, "Deployment", cpNS, "zeroray-controlplane")
	if got := val(d, "spec", "replicas"); got != "2" {
		t.Errorf("replicas = %q, want 2", got)
	}
	if got := str(d, "spec", "strategy", "type"); got != "RollingUpdate" {
		t.Errorf("strategy = %q, want RollingUpdate", got)
	}
	if got := val(d, "spec", "strategy", "rollingUpdate", "maxUnavailable"); got != "0" {
		t.Errorf("maxUnavailable = %q, want 0", got)
	}
	if got := val(d, "spec", "strategy", "rollingUpdate", "maxSurge"); got != "1" {
		t.Errorf("maxSurge = %q, want 1", got)
	}
	if hasObject(objs, "PersistentVolumeClaim", cpNS, "zeroray-controlplane-token") {
		t.Error("token volume claim rendered in network HSM mode")
	}
	spec := podSpec(d)
	for _, c := range list(spec, "initContainers") {
		if str(c, "name") == "token-init" {
			t.Error("token-init container in network HSM mode")
		}
	}
	for _, v := range list(spec, "volumes") {
		switch str(v, "name") {
		case "token", "token-init-secrets":
			t.Errorf("volume %s in network HSM mode", str(v, "name"))
		case "pkcs11-module":
			if str(v, "hostPath", "path") != "/opt/vendor-pkcs11" {
				t.Errorf("module volume = %v", v)
			}
		case "secrets":
			for _, src := range list(v, "projected", "sources") {
				if str(src, "secret", "name") == "hsm-pin" {
					if items := list(src, "secret", "items"); len(items) != 1 || str(items[0], "key") != "pin" {
						t.Errorf("PIN items = %v, want only key pin of hsm-pin", items)
					}
				}
			}
		}
	}
	c := controlPlaneContainer(t, d)
	var mounted bool
	for _, m := range list(c, "volumeMounts") {
		switch str(m, "name") {
		case "token":
			t.Error("token mounted in network HSM mode")
		case "pkcs11-module":
			mounted = str(m, "mountPath") == "/opt/pkcs11" && get(m, "readOnly") == true
		}
		if str(m, "subPath") == "softhsm2.conf" {
			t.Error("softhsm2.conf mounted in network HSM mode")
		}
	}
	if !mounted {
		t.Error("module volume not mounted read-only at /opt/pkcs11")
	}
	env := map[string]string{}
	for _, e := range list(c, "env") {
		env[str(e, "name")] = str(e, "value")
	}
	if env["VENDOR_PKCS11_CONF"] != "/opt/pkcs11/vendor.conf" {
		t.Errorf("module environment missing: %v", env)
	}
	if _, ok := env["SOFTHSM2_CONF"]; ok {
		t.Error("SOFTHSM2_CONF set in network HSM mode")
	}
	cm := find(t, objs, "ConfigMap", cpNS, "zeroray-controlplane")
	if _, ok := get(cm, "data").(map[string]any)["softhsm2.conf"]; ok {
		t.Error("softhsm2.conf rendered in network HSM mode")
	}
	kp := get(controlPlaneConfig(t, objs), "key_provider", "pkcs11")
	if str(kp, "module_path") != "/opt/pkcs11/libvendor-pkcs11.so" || str(kp, "token_label") != "zeroray-partition" {
		t.Errorf("key_provider.pkcs11 = %v", kp)
	}
	term := get(spec, "affinity", "podAntiAffinity", "preferredDuringSchedulingIgnoredDuringExecution")
	terms, _ := term.([]any)
	if len(terms) != 1 || str(terms[0], "podAffinityTerm", "topologyKey") != "kubernetes.io/hostname" ||
		str(terms[0], "podAffinityTerm", "labelSelector", "matchLabels", "app.kubernetes.io/component") != "controlplane" {
		t.Errorf("anti-affinity = %v, want preferred spreading by hostname", term)
	}
	pdb := find(t, objs, "PodDisruptionBudget", cpNS, "zeroray-controlplane")
	if got := val(pdb, "spec", "minAvailable"); got != "1" {
		t.Errorf("PodDisruptionBudget minAvailable = %q, want 1", got)
	}
	if got := str(pdb, "spec", "selector", "matchLabels", "app.kubernetes.io/component"); got != "controlplane" {
		t.Errorf("PodDisruptionBudget selects %q", got)
	}
	gen := find(t, objs, "Secret", cpNS, "zeroray-generated")
	if str(gen, "data", "pkcs11-pin") != "" || str(gen, "data", "pkcs11-so-pin") != "" {
		t.Error("token PINs generated in network HSM mode")
	}
}

// TestControlPlaneNetworkHSMOptions_NFR_HA_02 covers the remaining switches
// of the network HSM mode: one replica rolls too but needs no
// PodDisruptionBudget, an own affinity replaces the default spreading, the
// module mount can be writable, the HSM's ports open an egress flow in the
// control plane NetworkPolicy, and values the mode cannot work with are
// refused.
func TestControlPlaneNetworkHSMOptions_NFR_HA_02(t *testing.T) {
	objs := renderK3d(t, networkHSMArgs("1")...)
	d := find(t, objs, "Deployment", cpNS, "zeroray-controlplane")
	if got := str(d, "spec", "strategy", "type"); got != "RollingUpdate" {
		t.Errorf("one replica: strategy = %q, want RollingUpdate", got)
	}
	if hasObject(objs, "PodDisruptionBudget", cpNS, "zeroray-controlplane") {
		t.Error("one replica: PodDisruptionBudget rendered")
	}

	args := append(networkHSMArgs("3"),
		"--set", "controlplane.pkcs11.moduleReadOnly=false",
		"--set", "controlplane.podDisruptionBudget.minAvailable=2",
		"--set-json", `controlplane.affinity={"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"hsm-client","operator":"Exists"}]}]}}}`,
		"--set-json", `controlplane.pkcs11.networkEgress={"ports":[1792],"to":[{"ipBlock":{"cidr":"10.20.30.0/28"}}]}`)
	objs = renderK3d(t, args...)
	d = find(t, objs, "Deployment", cpNS, "zeroray-controlplane")
	if get(podSpec(d), "affinity", "podAntiAffinity") != nil || get(podSpec(d), "affinity", "nodeAffinity") == nil {
		t.Errorf("affinity = %v, want only the configured node affinity", get(podSpec(d), "affinity"))
	}
	for _, m := range list(controlPlaneContainer(t, d), "volumeMounts") {
		if str(m, "name") == "pkcs11-module" && get(m, "readOnly") != false {
			t.Errorf("module mount = %v, want writable", m)
		}
	}
	if got := val(find(t, objs, "PodDisruptionBudget", cpNS, "zeroray-controlplane"), "spec", "minAvailable"); got != "2" {
		t.Errorf("minAvailable = %q, want 2", got)
	}
	np := find(t, objs, "NetworkPolicy", cpNS, "zeroray-controlplane")
	if !egressToCIDR(np, "10.20.30.0/28", 1792) {
		t.Errorf("no egress to the HSM on 1792: %v", get(np, "spec", "egress"))
	}
	// Without networkEgress no HSM flow is added.
	np = find(t, renderK3d(t, networkHSMArgs("2")...), "NetworkPolicy", cpNS, "zeroray-controlplane")
	if egressToCIDR(np, "10.20.30.0/28", 1792) {
		t.Error("HSM egress rendered without controlplane.pkcs11.networkEgress")
	}

	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no key provider": {[]string{"--set", "controlplane.replicas=2", "--set", "controlplane.pkcs11.initSoftHSM=false"}, "needs controlplane.pkcs11.keyProvider=true"},
		"no module": {[]string{"--set", "controlplane.replicas=2", "--set", "controlplane.pkcs11.initSoftHSM=false",
			"--set", "controlplane.pkcs11.keyProvider=true"}, "needs controlplane.pkcs11.moduleVolume"},
		"generated PIN": {[]string{"--set", "controlplane.replicas=2", "--set", "controlplane.pkcs11.initSoftHSM=false",
			"--set", "controlplane.pkcs11.keyProvider=true",
			"--set-json", `controlplane.pkcs11.moduleVolume={"hostPath":{"path":"/opt/vendor-pkcs11"}}`}, "needs controlplane.pkcs11.existingSecret"},
		"relative mount": {append(networkHSMArgs("2"), "--set", "controlplane.pkcs11.moduleMountPath=pkcs11"), "moduleMountPath must be an absolute path"},
		"bad HSM port":   {append(networkHSMArgs("2"), "--set-json", `controlplane.pkcs11.networkEgress={"ports":[70000]}`), "is not a TCP port"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := render(t, c.args...)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("render error = %v, want one containing %q", err, c.want)
			}
		})
	}
}
