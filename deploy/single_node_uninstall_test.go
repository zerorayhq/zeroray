package deploy_test

// Tests of the removal mode of the single-node installer (UNINSTALL=1,
// issue #131, NFR-OPS-01): the script runs in dry run against stub
// commands (kubectl, helm, k3s, systemctl, id), so nothing on the host or in
// a cluster changes, and the tests check the planned steps and that the
// stubs saw no changing command. The removal needs root, also in dry run:
// the tests run as root, through passwordless sudo (GitHub runners), or
// skip.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
 {"metadata": {"name": "pvc-odd"}, "spec": {"claimRef": {"namespace": "zeroray-idp"}, "persistentVolumeReclaimPolicy": "Retain", "hostPath": {"path": "/var/lib/rancher/k3s/storage//etc"}}},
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
  "--version") echo "k3s version ${STUB_K3S_VERSION:-v1.31.5+k3s1} (0000000)" ;;
  "ctr -n k8s.io images ls -q") printf '%s\n' ghcr.io/zerorayhq/zeroray/dataplane:abcd1234 docker.io/library/busybox:1 \
    docker.io/rancher/mirrored-pause:3.6 evil.example/ghcr.io/zerorayhq/zeroray/x:1 ;;
  "crictl inspecti -o json "*)
    # postgres by tag and by digest is one image; the front image also
    # carries a tag of its own outside the installation.
    case "$5" in
      *postgres*) echo '{"status": {"id": "sha256:pg", "repoTags": ["docker.io/library/postgres:17.2"], "repoDigests": ["docker.io/library/postgres@sha256:1111"]}}' ;;
      *traefik*) echo '{"status": {"id": "sha256:traefik", "repoTags": ["docker.io/library/traefik:v3.3.4", "docker.io/library/traefik:mine"]}}' ;;
      *) echo "{\"status\": {\"id\": \"sha256:$(echo "$5" | tr -c 'a-z0-9\n' x)\", \"repoTags\": [\"$5\"]}}" ;;
    esac ;;
  "crictl inspecti "*) exit 0 ;;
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
	err        error
}

// stateSetup prepares STATE_DIR in a test directory and returns its path.
type stateSetup func(t *testing.T, dir string) string

// stateWith makes a state directory with these files (sentinel, markers).
func stateWith(files ...string) stateSetup {
	return func(t *testing.T, dir string) string {
		state := filepath.Join(dir, "zeroray-install")
		if err := os.Mkdir(state, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if err := os.WriteFile(filepath.Join(state, f), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return state
	}
}

// stateAt uses a fixed STATE_DIR (absent or protected directories).
func stateAt(path string) stateSetup {
	return func(*testing.T, string) string { return path }
}

var newState = stateWith(".zeroray-install-state", "installed-k3s")

// runInstaller runs install.sh as root with the stubs first on PATH and the
// given environment, without UNINSTALL or DRY_RUN unless env sets them.
func runInstaller(t *testing.T, state stateSetup, env ...string) uninstallRun {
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
	stateDir := state(t, dir)
	stubLog := filepath.Join(dir, "calls.log")
	full := append([]string{
		// /usr/local/bin is listed after the stubs so install.sh does not
		// prepend it (GitHub runners have a real helm there).
		"PATH=" + bin + ":/usr/local/bin:/usr/bin:/bin",
		"HOME=" + dir,
		"STUB_LOG=" + stubLog,
		"STATE_DIR=" + stateDir,
	}, env...)
	script := filepath.Join(repoRoot(t), "deploy/single-node/install.sh")
	var cmd *exec.Cmd
	switch {
	case os.Geteuid() == 0:
		cmd = exec.Command(bash, script)
		cmd.Env = full
	case exec.Command("sudo", "-n", "true").Run() == nil:
		cmd = exec.Command("sudo", append(append([]string{"-n", "env", "-i"}, full...), bash, script)...)
	default:
		t.Skip("the removal runs as root: run the test as root or with passwordless sudo")
	}
	out, err := cmd.CombinedOutput()
	t.Logf("install.sh %v: %v\n%s", env, err, out)
	calls, _ := os.ReadFile(stubLog)
	return uninstallRun{out: string(out), calls: string(calls), stateDir: stateDir, err: err}
}

// runUninstallDryRun runs UNINSTALL=1 DRY_RUN=1 and expects success.
func runUninstallDryRun(t *testing.T, state stateSetup, env ...string) uninstallRun {
	t.Helper()
	r := runInstaller(t, state, append([]string{"UNINSTALL=1", "DRY_RUN=1"}, env...)...)
	if r.err != nil {
		t.Fatalf("install.sh UNINSTALL=1 DRY_RUN=1 %v: %v\n%s", env, r.err, r.out)
	}
	r.readOnly(t)
	return r
}

// refused checks a run that must stop before any step: it failed, said so,
// and no stub was called.
func (r uninstallRun) refused(t *testing.T, why string) {
	t.Helper()
	if r.err == nil {
		t.Errorf("install.sh succeeded, want a refusal (%s)\n%s", why, r.out)
	}
	if !strings.Contains(r.out, why) {
		t.Errorf("output lacks %q\n%s", why, r.out)
	}
	if strings.TrimSpace(r.calls) != "" {
		t.Errorf("commands ran before the refusal:\n%s", r.calls)
	}
	r.reject(t, "would ", "removing the single-node installation")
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
			ok = strings.Contains(line, "images ls") || strings.Contains(line, "inspecti") || line == "k3s --version"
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
	r := runUninstallDryRun(t, newState, "UNINSTALL_DATA=1", "UNINSTALL_K3S=1")
	r.expect(t,
		"would uninstall Helm release zeroray (namespace zeroray)",
		"would delete namespaces zeroray-ray zeroray-front zeroray-controlplane with their volumes",
		"would delete PersistentVolume pvc-db (Retain)",
		"would delete volume directory /var/lib/rancher/k3s/storage/pvc-db",
		"would delete PersistentVolume zeroray-geoip",
		"would remove key zeroray.override from ConfigMap kube-system/coredns-custom (other keys stay)",
		"would remove image ghcr.io/zerorayhq/zeroray/controlplane:abcd1234",
		"would remove image ghcr.io/zerorayhq/zeroray/dataplane:abcd1234",
		"image docker.io/library/postgres:17.2: used outside ZeroRay or the K3s sandbox image, kept",
		"would untag docker.io/library/traefik:v3.3.4 (the image keeps its other names: docker.io/library/traefik:mine)",
		"would delete PersistentVolume pvc-odd (Retain)",
		"would remove system user zeroray-geoip",
		"/etc/rancher/k3s/config.yaml.d/50-zeroray.yaml",
		"/etc/rancher/k3s/config.yaml.d/40-zeroray-node-name.yaml", // "would remove" or "not present", by the host
		"would delete "+r.stateDir,
		"/usr/local/bin/k3s-uninstall.sh", // "would uninstall K3s" or "not present", by the host
		"data deleted",
	)
	r.reject(t, "pvc-other", "busybox", "coredns-coredns", "example/app", "kept K3s", "would remove image docker.io/library/postgres",
		"would remove image docker.io/library/traefik", "storage//etc", "evil.example", "mirrored-pause")
}

// TestSingleNodeUninstallKeepsData_NFR_OPS_01: without UNINSTALL_DATA and
// without a terminal the data stays (namespaces, volumes, DATA_DIR,
// STATE_DIR) and the output says so; K3s stays even with UNINSTALL_K3S=1.
func TestSingleNodeUninstallKeepsData_NFR_OPS_01(t *testing.T) {
	r := runUninstallDryRun(t, newState, "UNINSTALL_K3S=1")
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
	r = runUninstallDryRun(t, newState, "UNINSTALL_DATA=0")
	r.reject(t, "would delete namespaces", "would delete "+r.stateDir)
}

// TestSingleNodeUninstallIdempotent_NFR_OPS_01: when everything is gone
// already (no K3s API, no K3s service, no user) the removal succeeds and
// reports each part as absent.
func TestSingleNodeUninstallIdempotent_NFR_OPS_01(t *testing.T) {
	r := runUninstallDryRun(t, func(_ *testing.T, dir string) string { return filepath.Join(dir, "gone") },
		"STUB_CLUSTER=down", "UNINSTALL_DATA=1")
	r.expect(t, "cluster steps skipped", "user zeroray-geoip: not present", "gone: not present", "removal finished")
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
		"config.yaml.d/50-zeroray.yaml":           "K3S_DROPIN=$K3S_DIR/config.yaml.d/50-zeroray.yaml",
		"zeroray.override":                        "COREDNS_KEY=zeroray.override",
		"/usr/local/sbin/zeroray-geoip-update":    "GEOIP_SCRIPT=/usr/local/sbin/zeroray-geoip-update",
		"registries.yaml":                         "K3S_REGISTRIES=$K3S_DIR/registries.yaml",
		"config.yaml.d/40-zeroray-node-name.yaml": "K3S_NODE_DROPIN=$K3S_DIR/config.yaml.d/40-zeroray-node-name.yaml",
		"/usr/local/lib/zeroray":                  "HELM_DIR=/usr/local/lib/zeroray",
	} {
		if n := strings.Count(script, literal); n != 1 || !strings.Contains(script, def) {
			t.Errorf("install.sh: %q appears %d times, want once in %q", literal, n, def)
		}
	}
	for _, want := range []string{
		`ZERORAY_NAMESPACES=("$CONN_NS" "$FRONT_NS" "$OP_NS" "$DP_NS" "$IDP_NS" "$CP_NS" "$RELEASE_NS")`,
		`: > "$STATE_DIR/$MARK_K3S"`, `: > "$STATE_DIR/$MARK_REGISTRIES"`, "HELM=$HELM_DIR/helm",
		"STATE_SENTINEL=.zeroray-install-state", `: > "$STATE_DIR/$STATE_SENTINEL"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("install.sh does not contain %q", want)
		}
	}
	// The installer calls only its own Helm ($HELM), never a helm on the
	// PATH, and writes no Helm into /usr/local/bin (#175).
	if m := regexp.MustCompile(`(?m)^[^#\n]*(?:^|[\s;&|(])helm (?:upgrade|uninstall|install|rollback|status)\b`).FindAllString(script, -1); len(m) > 0 {
		t.Errorf("install.sh calls helm from the PATH: %q", m)
	}
	if strings.Contains(script, `: > "$STATE_DIR/$MARK_HELM"`) || regexp.MustCompile(`install [^\n]*"\$HELM_BIN"`).MatchString(script) {
		t.Error("install.sh still installs Helm as $HELM_BIN")
	}
	guide, err := os.ReadFile(filepath.Join(root, "deploy/single-node/README.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"UNINSTALL=1", "UNINSTALL_DATA=1", "UNINSTALL_K3S=1", "DRY_RUN=1", "UNINSTALL_UNMARKED=1", "40-zeroray-node-name.yaml"} {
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

// TestSingleNodeUninstallLegacyState_NFR_OPS_01: a state directory of an
// earlier version (no sentinel) loses only the installer's known files; a
// file of someone else keeps the directory.
func TestSingleNodeUninstallLegacyState_NFR_OPS_01(t *testing.T) {
	r := runUninstallDryRun(t, stateWith("join-ca-fingerprint", "pf.log", "notes.txt"), "UNINSTALL_DATA=1")
	r.expect(t, "would delete the installer's files in "+r.stateDir+" (no .zeroray-install-state: earlier version or shared directory): ",
		"join-ca-fingerprint", "pf.log", "would delete "+r.stateDir+" if nothing else is left in it")
	r.reject(t, "notes.txt", "would delete "+r.stateDir+"\n")
}

// TestSingleNodeUninstallRefusesStateDir_NFR_OPS_01: a STATE_DIR that is a
// system or user directory, spelled any way, or a directory without the
// sentinel and without installer files, stops the removal before any step.
func TestSingleNodeUninstallRefusesStateDir_NFR_OPS_01(t *testing.T) {
	for _, dir := range []string{"/", "/var/lib//", "/var/./lib", "/var/lib/../lib", "/etc/ssl", "/home/alice", "/root/.ssh",
		"/var/lib/kubelet", "/var/lib/rancher/k3s", "/usr/local"} {
		t.Run(strings.ReplaceAll(dir, "/", "_"), func(t *testing.T) {
			r := runInstaller(t, stateAt(dir), "UNINSTALL=1", "DRY_RUN=1", "UNINSTALL_DATA=1")
			r.refused(t, "is a system or user directory")
		})
	}
	t.Run("relative", func(t *testing.T) {
		runInstaller(t, stateAt("var/lib/zeroray-install"), "UNINSTALL=1", "DRY_RUN=1").refused(t, "must be an absolute path")
	})
	t.Run("foreign", func(t *testing.T) {
		runInstaller(t, stateWith("id_ed25519"), "UNINSTALL=1", "DRY_RUN=1", "UNINSTALL_DATA=1").
			refused(t, "has neither .zeroray-install-state nor files of this installer")
	})
	t.Run("symlink to a protected directory", func(t *testing.T) {
		// realpath resolves a symbolic link to a protected directory.
		link := func(t *testing.T, dir string) string {
			l := filepath.Join(dir, "state")
			if err := os.Symlink("/etc", l); err != nil {
				t.Fatal(err)
			}
			return l
		}
		runInstaller(t, link, "UNINSTALL=1", "DRY_RUN=1", "UNINSTALL_DATA=1").refused(t, "is a system or user directory")
	})
}

// TestSingleNodeUninstallSwitches_NFR_OPS_01: UNINSTALL, DRY_RUN and
// UNINSTALL_K3S take "", 0 or 1, and 0 is off: UNINSTALL=0 runs the install
// (which stops at its first check here), DRY_RUN=0 is no dry run. Other
// values stop the script before anything runs.
func TestSingleNodeUninstallSwitches_NFR_OPS_01(t *testing.T) {
	r := runInstaller(t, newState, "UNINSTALL=0")
	if r.err == nil {
		t.Fatalf("install without DOMAIN succeeded\n%s", r.out)
	}
	r.reject(t, "removing the single-node installation", "would ")
	if !strings.Contains(r.out, "FAIL") || strings.TrimSpace(r.calls) != "" {
		t.Errorf("UNINSTALL=0 did not stop at the install's first check\n%s\n%s", r.out, r.calls)
	}
	for _, bad := range []string{"UNINSTALL=yes", "UNINSTALL=true", "DRY_RUN=2", "DRY_RUN=no", "UNINSTALL_K3S=yes"} {
		t.Run(bad, func(t *testing.T) {
			name := bad[:strings.Index(bad, "=")]
			runInstaller(t, newState, "UNINSTALL=1", "DRY_RUN=1", bad).refused(t, fmt.Sprintf("%s must be 1, 0 or empty", name))
		})
	}
	// DRY_RUN=0 is a real run: an invalid UNINSTALL_DATA stops it right
	// after the banner, which must not announce a dry run.
	r = runInstaller(t, stateWith(".zeroray-install-state"), "UNINSTALL=1", "DRY_RUN=0", "UNINSTALL_DATA=yes")
	if r.err == nil || !strings.Contains(r.out, "UNINSTALL_DATA must be 1") {
		t.Fatalf("invalid UNINSTALL_DATA accepted\n%s", r.out)
	}
	r.reject(t, "dry run")
	if strings.TrimSpace(r.calls) != "" {
		t.Errorf("commands ran before the refusal:\n%s", r.calls)
	}
}

// TestSingleNodeUninstallRegistryMatch_NFR_OPS_01: images of REGISTRY are
// matched by prefix, never the K3s pause image even inside REGISTRY, and a
// REGISTRY of one path component matches nothing.
func TestSingleNodeUninstallRegistryMatch_NFR_OPS_01(t *testing.T) {
	r := runUninstallDryRun(t, newState, "REGISTRY=docker.io/rancher")
	r.expect(t, "image docker.io/rancher/mirrored-pause:3.6: used outside ZeroRay or the K3s sandbox image, kept")
	r.reject(t, "would remove image docker.io/rancher/mirrored-pause")
	r = runUninstallDryRun(t, newState, "REGISTRY=ghcr.io")
	r.expect(t, "REGISTRY ghcr.io has fewer than two path components")
	r.reject(t, "evil.example", "dataplane:abcd1234")
}

// TestSingleNodeUninstallNeedsRoot_NFR_OPS_01: the dry run needs root too.
func TestSingleNodeUninstallNeedsRoot_NFR_OPS_01(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("runs only as a regular user")
	}
	cmd := exec.Command("bash", filepath.Join(repoRoot(t), "deploy/single-node/install.sh"))
	cmd.Env = []string{"PATH=/usr/bin:/bin", "UNINSTALL=1", "DRY_RUN=1", "STATE_DIR=" + t.TempDir()}
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "run as root (sudo), also with DRY_RUN=1") {
		t.Errorf("dry run as a regular user: %v\n%s", err, out)
	}
}

// TestSingleNodeUninstallStateLink_NFR_OPS_01: a STATE_DIR given as a
// symbolic link deletes its target and then the link.
func TestSingleNodeUninstallStateLink_NFR_OPS_01(t *testing.T) {
	var target string
	link := func(t *testing.T, dir string) string {
		target = newState(t, dir)
		l := filepath.Join(dir, "state-link")
		if err := os.Symlink(target, l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	r := runUninstallDryRun(t, link, "UNINSTALL_DATA=1")
	r.expect(t, "would delete "+target, "would remove the symbolic link "+r.stateDir)
}

// TestSingleNodeInstallMarksStateDir_NFR_OPS_01: the install marks
// STATE_DIR with the sentinel only while it holds nothing but the
// installer's files, removes a sentinel from a directory shared with other
// files, and refuses system and user directories (mark_state_dir, run from
// the sourced script).
func TestSingleNodeInstallMarksStateDir_NFR_OPS_01(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the installer runs on Linux")
	}
	script := filepath.Join(repoRoot(t), "deploy/single-node/install.sh")
	mark := func(t *testing.T, state string) (string, error) {
		t.Helper()
		cmd := exec.Command("bash", "-c", `source "$1" && STATE_DIR=$2 && mark_state_dir`, "test", script, state)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir()}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	sentinel := func(state string) bool {
		_, err := os.Stat(filepath.Join(state, ".zeroray-install-state"))
		return err == nil
	}
	for name, files := range map[string][]string{
		"new":      nil,
		"empty":    {},
		"legacy":   {"join-ca-fingerprint", "realm.json.tmpl", "pf.log", "x.tmp"},
		"marked":   {".zeroray-install-state", "installed-k3s"},
		"shared":   {"install.sh", "VERSION"},
		"poisoned": {".zeroray-install-state", "join-ca-fingerprint", "data.db"},
	} {
		t.Run(name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state")
			if files != nil {
				if err := os.Mkdir(state, 0o700); err != nil {
					t.Fatal(err)
				}
				for _, f := range files {
					if err := os.WriteFile(filepath.Join(state, f), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			out, err := mark(t, state)
			if err != nil {
				t.Fatalf("mark_state_dir: %v\n%s", err, out)
			}
			shared := name == "shared" || name == "poisoned"
			if sentinel(state) == shared {
				t.Errorf("sentinel present = %v, want %v\n%s", sentinel(state), !shared, out)
			}
			if shared != strings.Contains(out, "stays unmarked, and UNINSTALL=1 removes only this installer's files") {
				t.Errorf("warning about a shared STATE_DIR: got %q", out)
			}
		})
	}
	for _, dir := range []string{"/srv", "/opt", "/etc/zeroray", "/var/lib//", "/home/alice"} {
		t.Run("refuses "+dir, func(t *testing.T) {
			out, err := mark(t, dir)
			if err == nil || !strings.Contains(out, "is a system or user directory") {
				t.Errorf("STATE_DIR=%s accepted: %v\n%s", dir, err, out)
			}
		})
	}
}

// TestSingleNodeUninstallUnmarkedK3s_NFR_OPS_01 (#168): K3s on a host that
// an installer before markers (v0.1.0-rc.1, rc.2) set up has no marker. With
// its pinned version and that installer's state it is a candidate: kept
// unless UNINSTALL_UNMARKED=1 (or a typed confirmation) says to remove it.
// K3s recorded as found by the first marker-aware run, or of another
// version, is the user's and stays.
func TestSingleNodeUninstallUnmarkedK3s_NFR_OPS_01(t *testing.T) {
	rc2 := stateWith("join-ca-fingerprint", "realm.json.tmpl", "ray-group")
	r := runUninstallDryRun(t, rc2, "UNINSTALL_DATA=1", "UNINSTALL_K3S=1")
	// The line names the host's own /usr/local/bin/helm too when that is an
	// unmarked Helm version (HELM_BIN is fixed): a host with Helm v3.19.0
	// there, such as the cloud runner, must pass as well.
	if !regexp.MustCompile(`K3s v1\.31\.5\+k3s1( and /usr/local/bin/helm \S+)? carry no marker of this installer but match an installer before markers; UNINSTALL_UNMARKED is not set`).MatchString(r.out) {
		t.Errorf("output lacks the unmarked K3s notice\n%s", r.out)
	}
	r.expect(t, "kept K3s v1.31.5+k3s1: no marker of this installer; if an installer before v0.1.0 (rc.1, rc.2) installed it, rerun with UNINSTALL_UNMARKED=1")
	r.reject(t, "uninstall K3s", "it goes too")

	r = runUninstallDryRun(t, rc2, "UNINSTALL_DATA=1", "UNINSTALL_K3S=1", "UNINSTALL_UNMARKED=1")
	r.expect(t, "K3s v1.31.5+k3s1: installed by an installer before markers (confirmed), it goes too",
		"/usr/local/bin/k3s-uninstall.sh") // "would uninstall K3s" or "not present", by the host
	r.reject(t, "kept K3s")

	r = runUninstallDryRun(t, rc2, "UNINSTALL_DATA=1", "UNINSTALL_K3S=1", "UNINSTALL_UNMARKED=0")
	r.expect(t, "kept K3s v1.31.5+k3s1: no marker")
	r.reject(t, "uninstall K3s", "carry no marker")

	// Without UNINSTALL_K3S=1 K3s is not considered at all.
	r = runUninstallDryRun(t, rc2, "UNINSTALL_DATA=1", "UNINSTALL_UNMARKED=1")
	r.reject(t, "K3s v1.31.5+k3s1", "uninstall K3s")

	for name, c := range map[string]struct {
		state stateSetup
		env   []string
	}{
		"found by the first marker-aware run": {stateWith(".zeroray-install-state", "found-k3s"), nil},
		"another version":                     {rc2, []string{"STUB_K3S_VERSION=v1.30.9+k3s1"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := runUninstallDryRun(t, c.state, append([]string{"UNINSTALL_DATA=1", "UNINSTALL_K3S=1", "UNINSTALL_UNMARKED=1"}, c.env...)...)
			r.expect(t, "kept K3s: not installed by this script; remove it with /usr/local/bin/k3s-uninstall.sh")
			r.reject(t, "it goes too", "uninstall K3s (")
		})
	}
	// An invalid value stops the script before anything runs, the data
	// prompt included.
	runInstaller(t, rc2, "UNINSTALL=1", "DRY_RUN=1", "UNINSTALL_UNMARKED=yes").
		refused(t, "UNINSTALL_UNMARKED must be 1")
}
