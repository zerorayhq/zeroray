package deploy_test

// Tests of the removal mode of the single-node installer (UNINSTALL=1,
// issue #131, NFR-OPS-01): the script runs in dry run against stub
// commands (kubectl, helm, k3s, systemctl, id), so nothing on the host or in
// a cluster changes, and the tests check the planned steps and that the
// stubs saw no changing command.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The stubs log every call to $STUB_LOG and answer the read-only queries of
// the removal. STUB_CLUSTER=down makes the K3s API unreachable and K3s not
// installed (everything already removed).
var uninstallStubs = map[string]string{
	"kubectl": `#!/bin/sh
echo "kubectl $*" >> "$STUB_LOG"
[ "${STUB_CLUSTER:-up}" = up ] || exit 1
case "$*" in
  "get --raw /readyz") echo ok ;;
  "get pods -A -o json") cat <<'JSON'
{"items": [
 {"metadata": {"namespace": "zeroray-controlplane"},
  "spec": {"containers": [{"image": "ghcr.io/zerorayhq/zeroray/controlplane:abcd1234"}, {"image": "postgres:17.2"}]},
  "status": {"containerStatuses": [{"imageID": "docker.io/library/postgres@sha256:1111"}]}},
 {"metadata": {"namespace": "kube-system"},
  "spec": {"containers": [{"image": "rancher/mirrored-coredns-coredns:1.12.0"}]}},
 {"metadata": {"namespace": "other-app"},
  "spec": {"containers": [{"image": "ghcr.io/example/app:1"}]},
  "status": {"containerStatuses": [{"imageID": "docker.io/library/postgres@sha256:1111"}]}}
]}
JSON
  ;;
  "get pv -o json") cat <<'JSON'
{"items": [
 {"metadata": {"name": "pvc-db"}, "spec": {"claimRef": {"namespace": "zeroray-controlplane"}, "persistentVolumeReclaimPolicy": "Retain", "hostPath": {"path": "/var/lib/rancher/k3s/storage/pvc-db"}}},
 {"metadata": {"name": "zeroray-geoip"}, "spec": {"claimRef": {"namespace": "zeroray-controlplane"}, "persistentVolumeReclaimPolicy": "Retain", "hostPath": {"path": "/var/lib/zeroray/geoip"}}},
 {"metadata": {"name": "pvc-other"}, "spec": {"claimRef": {"namespace": "other-app"}, "persistentVolumeReclaimPolicy": "Delete", "hostPath": {"path": "/var/lib/rancher/k3s/storage/pvc-other"}}}
]}
JSON
  ;;
  "get namespace zeroray-ray"|"get namespace zeroray-front"|"get namespace zeroray-controlplane") ;;
  "get namespace "*) exit 1 ;;
  "-n kube-system get configmap coredns-custom -o jsonpath="*) echo "rewrite stop name exact keycloak.demo.example.com" ;;
  get*) ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 3 ;;
esac
`,
	"helm": `#!/bin/sh
echo "helm $*" >> "$STUB_LOG"
case "$1" in status) exit 0 ;; *) echo "unexpected helm call: $*" >&2; exit 3 ;; esac
`,
	"k3s": `#!/bin/sh
echo "k3s $*" >> "$STUB_LOG"
case "$*" in
  "ctr -n k8s.io images ls -q") printf '%s\n' ghcr.io/zerorayhq/zeroray/dataplane:abcd1234 docker.io/library/busybox:1 ;;
  "crictl inspecti -o json "*)
    # One image id per image: postgres by tag and by digest is one image.
    case "$5" in *postgres*) id=pg ;; *) id=$(echo "$5" | tr -c 'a-z0-9\n' x) ;; esac
    echo "{\"status\": {\"id\": \"sha256:$id\"}}" ;;
  *) echo "unexpected k3s call: $*" >&2; exit 3 ;;
esac
`,
	"systemctl": `#!/bin/sh
echo "systemctl $*" >> "$STUB_LOG"
[ "${STUB_CLUSTER:-up}" = up ] || exit 1
case "$1" in is-active|is-enabled) exit 0 ;; *) echo "unexpected systemctl call: $*" >&2; exit 3 ;; esac
`,
	"id": `#!/bin/sh
echo "id $*" >> "$STUB_LOG"
[ "${STUB_CLUSTER:-up}" = up ] && [ "$1" = zeroray-geoip ]
`,
}

type uninstallRun struct {
	out, calls string
	stateDir   string
}

func runUninstallDryRun(t *testing.T, env ...string) uninstallRun {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the installer runs on Linux")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range uninstallStubs {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// python3 from wherever the test host has it, ahead of the system path.
	if err := os.Symlink(py, filepath.Join(bin, "python3")); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "zeroray-install")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "installed-k3s"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stubLog := filepath.Join(dir, "calls.log")
	cmd := exec.Command(bash, filepath.Join(repoRoot(t), "deploy/single-node/install.sh"))
	cmd.Env = append([]string{
		"PATH=" + bin + ":/usr/bin:/bin",
		"HOME=" + dir,
		"STUB_LOG=" + stubLog,
		"STATE_DIR=" + state,
		"UNINSTALL=1",
		"DRY_RUN=1",
	}, env...)
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("install.sh UNINSTALL=1 DRY_RUN=1 %v: %v\n%s", env, err, out)
	}
	t.Logf("install.sh UNINSTALL=1 DRY_RUN=1 %v:\n%s", env, out)
	calls, _ := os.ReadFile(stubLog)
	if _, err := os.Stat(state); err != nil {
		t.Errorf("dry run touched STATE_DIR: %v", err)
	}
	return uninstallRun{out: string(out), calls: string(calls), stateDir: state}
}

func (r uninstallRun) expect(t *testing.T, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(r.out, w) {
			t.Errorf("output lacks %q\n%s", w, r.out)
		}
	}
}

func (r uninstallRun) reject(t *testing.T, unwanted ...string) {
	t.Helper()
	for _, u := range unwanted {
		if strings.Contains(r.out, u) {
			t.Errorf("output contains %q\n%s", u, r.out)
		}
	}
}

// readOnly fails when a stub saw a changing command: a dry run only reads.
func (r uninstallRun) readOnly(t *testing.T) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(r.calls), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		ok := false
		switch f[0] {
		case "kubectl":
			ok = slicesHas(f, "get")
		case "helm":
			ok = f[1] == "status"
		case "k3s":
			ok = strings.Contains(line, "images ls") || strings.Contains(line, "inspecti")
		case "systemctl":
			ok = f[1] == "is-active" || f[1] == "is-enabled"
		case "id":
			ok = true
		}
		if !ok {
			t.Errorf("dry run ran a changing command: %s", line)
		}
	}
}

func slicesHas(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// TestSingleNodeUninstallWithData_NFR_OPS_01: with UNINSTALL_DATA=1 and
// UNINSTALL_K3S=1 the plan removes the release, the namespaces, the
// installation's volumes (not another application's), only the CoreDNS key
// of the installation, its images (not one another pod runs), the GeoIP
// refresh and user, the K3s drop-in, the data directories and K3s, which
// this script installed (marker).
func TestSingleNodeUninstallWithData_NFR_OPS_01(t *testing.T) {
	r := runUninstallDryRun(t, "UNINSTALL_DATA=1", "UNINSTALL_K3S=1")
	r.readOnly(t)
	r.expect(t,
		"would uninstall Helm release zeroray (namespace zeroray)",
		"would delete namespaces zeroray-ray zeroray-front zeroray-controlplane with their volumes",
		"would delete PersistentVolume pvc-db (Retain)",
		"would delete volume directory /var/lib/rancher/k3s/storage/pvc-db",
		"would delete PersistentVolume zeroray-geoip",
		"would remove key zeroray.override from ConfigMap kube-system/coredns-custom (other keys stay)",
		"would remove image ghcr.io/zerorayhq/zeroray/controlplane:abcd1234",
		"would remove image ghcr.io/zerorayhq/zeroray/dataplane:abcd1234",
		"image docker.io/library/postgres:17.2: used by a pod outside ZeroRay, kept",
		"would remove image docker.io/library/traefik:v3.3.4",
		"would remove system user zeroray-geoip",
		"/etc/rancher/k3s/config.yaml.d/50-zeroray.yaml",
		"would delete "+r.stateDir,
		"/usr/local/bin/k3s-uninstall.sh", // "would uninstall K3s" or "not present", by the host
		"data deleted",
	)
	r.reject(t, "pvc-other", "busybox", "coredns-coredns", "example/app", "kept K3s", "would remove image docker.io/library/postgres")
}

// TestSingleNodeUninstallKeepsData_NFR_OPS_01: without UNINSTALL_DATA and
// without a terminal the data stays (namespaces, volumes, DATA_DIR,
// STATE_DIR) and the output says so; K3s stays even with UNINSTALL_K3S=1.
func TestSingleNodeUninstallKeepsData_NFR_OPS_01(t *testing.T) {
	r := runUninstallDryRun(t, "UNINSTALL_K3S=1")
	r.readOnly(t)
	r.expect(t,
		"UNINSTALL_DATA is not set; the data stays",
		"would uninstall Helm release zeroray",
		"would delete the front (namespace zeroray-front; its certificate volume stays)",
		"would delete the ray (namespace zeroray-ray; its key volume stays)",
		"kept: namespaces zeroray-ray zeroray-front zeroray-controlplane with their volumes",
		"would remove key zeroray.override",
		"kept: /var/lib/zeroray and "+r.stateDir,
		"kept K3s: UNINSTALL_K3S=1 needs the data deleted too",
		"/etc/rancher/k3s/config.yaml.d/50-zeroray.yaml",
		"the data stays",
	)
	r.reject(t, "would delete namespaces", "would delete PersistentVolume", "would delete "+r.stateDir, "uninstall K3s", "k3s-uninstall.sh not present")
	// UNINSTALL_DATA=0 keeps the data without asking.
	r = runUninstallDryRun(t, "UNINSTALL_DATA=0")
	r.reject(t, "would delete namespaces", "would delete "+r.stateDir)
}

// TestSingleNodeUninstallIdempotent_NFR_OPS_01: when everything is gone
// already (no K3s API, no K3s service, no user) the removal succeeds and
// reports each part as absent.
func TestSingleNodeUninstallIdempotent_NFR_OPS_01(t *testing.T) {
	r := runUninstallDryRun(t, "STUB_CLUSTER=down", "UNINSTALL_DATA=1")
	r.readOnly(t)
	r.expect(t, "cluster steps skipped", "user zeroray-geoip: not present", "removal finished")
	r.reject(t, "would uninstall Helm release", "would remove image")
}

// TestSingleNodeUninstallSharedNames_NFR_OPS_01 checks that install and
// removal use one set of names: the removal-relevant objects are defined
// once at the top and nowhere spelled out again, and the guide documents
// the mode. The script is shellcheck-clean when shellcheck is installed.
func TestSingleNodeUninstallSharedNames_NFR_OPS_01(t *testing.T) {
	root := repoRoot(t)
	path := filepath.Join(root, "deploy/single-node/install.sh")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	for literal, def := range map[string]string{
		"config.yaml.d/50-zeroray.yaml":        "K3S_DROPIN=$K3S_DIR/config.yaml.d/50-zeroray.yaml",
		"zeroray.override":                     "COREDNS_KEY=zeroray.override",
		"/usr/local/sbin/zeroray-geoip-update": "GEOIP_SCRIPT=/usr/local/sbin/zeroray-geoip-update",
		"registries.yaml":                      "K3S_REGISTRIES=$K3S_DIR/registries.yaml",
	} {
		if n := strings.Count(script, literal); n != 1 || !strings.Contains(script, def) {
			t.Errorf("install.sh: %q appears %d times, want once in %q", literal, n, def)
		}
	}
	for _, want := range []string{
		`ZERORAY_NAMESPACES=("$CONN_NS" "$FRONT_NS" "$DP_NS" "$IDP_NS" "$CP_NS" "$RELEASE_NS")`,
		`: > "$STATE_DIR/$MARK_K3S"`, `: > "$STATE_DIR/$MARK_HELM"`, `: > "$STATE_DIR/$MARK_REGISTRIES"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("install.sh does not contain %q", want)
		}
	}
	guide, err := os.ReadFile(filepath.Join(root, "deploy/single-node/README.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"UNINSTALL=1", "UNINSTALL_DATA=1", "UNINSTALL_K3S=1", "DRY_RUN=1"} {
		if !strings.Contains(string(guide), want) {
			t.Errorf("guide does not document %s", want)
		}
	}
	sc, err := exec.LookPath("shellcheck")
	if err != nil {
		t.Log("shellcheck not found: lint skipped")
		return
	}
	if out, err := exec.Command(sc, path).CombinedOutput(); err != nil {
		t.Errorf("shellcheck install.sh: %v\n%s", err, out)
	}
}
