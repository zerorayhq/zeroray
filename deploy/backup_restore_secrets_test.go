package deploy_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// kubectlStub logs each call (arguments, then the manifest it applies) and
// answers nothing; restore.sh secrets only applies.
// It refuses a manifest whose metadata.namespace differs from -n, as
// kubectl does.
const kubectlStub = `#!/bin/bash
echo "CALL $*" >>"$STUB_LOG"
if [[ " $* " == *" apply -f - "* ]]; then
  body=$(cat)
  printf '%s\n' "$body" >>"$STUB_LOG"
  ns=""
  args=("$@")
  for ((i = 0; i < ${#args[@]}; i++)); do [[ "${args[i]}" == -n ]] && ns=${args[i+1]}; done
  if [[ -n "$ns" && "$body" == *'"namespace"'* && "$body" != *"\"namespace\": \"$ns\""* ]]; then
    echo "the namespace from the provided object does not match $ns" >&2
    exit 1
  fi
fi
exit 0
`

// TestRestoreSecretsByComponent_FR_REC_03 (issue #307): backup.sh names the
// chart's self-signed certificates by component, so names with hyphens
// cannot collide, and restore.sh writes each into that component's
// namespace of the installation it restores, in the data plane's own
// cluster (DP_KUBE_CONTEXT) in the split topology. Files of older backups
// (self-signed-<namespace>-<name>.json) still restore into their recorded
// namespace.
func TestRestoreSecretsByComponent_FR_REC_03(t *testing.T) {
	needBash(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not found")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	secrets := filepath.Join(dir, "secrets")
	secret := func(ns, name string) string {
		return `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"` + name + `","namespace":"` + ns + `"},"data":{}}`
	}
	writeFile(t, filepath.Join(secrets, "generated.json"), secret("old-cp", "zeroray-generated"), 0o600)
	writeFile(t, filepath.Join(secrets, "join.json"), secret("old-dp", "zeroray-dataplane-join"), 0o600)
	writeFile(t, filepath.Join(secrets, "self-signed_dp_zeroray-dataplane-tls.json"), secret("old-dp", "zeroray-dataplane-tls"), 0o600)
	writeFile(t, filepath.Join(secrets, "self-signed_cp_a-b.json"), secret("old-cp", "a-b"), 0o600)
	writeFile(t, filepath.Join(secrets, "self-signed-zeroray-idp-legacy-cert.json"), secret("zeroray-idp", "legacy-cert"), 0o600)
	stub := filepath.Join(dir, "kubectl")
	writeFile(t, stub, kubectlStub, 0o755)
	log := filepath.Join(dir, "calls.log")

	cmd := exec.Command("bash", filepath.Join(root, "deploy/backup/restore.sh"), "secrets", secrets)
	cmd.Env = append(os.Environ(), "KUBECTL="+stub, "STUB_LOG="+log, "KUBE_CONTEXT=mgmt", "DP_KUBE_CONTEXT=dmz",
		"CP_NS=new-cp", "DP_NS=new-dp", "IDP_NS=zeroray-idp")
	out, err := cmd.CombinedOutput()
	calls, _ := os.ReadFile(log)
	t.Logf("%s\ncalls:\n%s", out, calls)
	if err != nil {
		t.Fatalf("restore.sh secrets: %v", err)
	}
	c := string(calls)
	for _, want := range []string{
		"CALL --context dmz -n new-dp apply -f -\n" + `{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "zeroray-dataplane-tls", "namespace": "new-dp"}`,
		"CALL --context mgmt -n new-cp apply -f -\n" + `{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "a-b", "namespace": "new-cp"}`,
		"CALL --context mgmt -n zeroray-idp apply -f -\n" + `{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "legacy-cert", "namespace": "zeroray-idp"}`,
		"CALL --context dmz -n new-dp apply -f -\n" + `{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "zeroray-dataplane-join", "namespace": "new-dp"}`,
		"CALL --context mgmt -n new-cp apply -f -\n" + `{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "zeroray-generated", "namespace": "new-cp"}`,
	} {
		if !strings.Contains(c, want) {
			t.Errorf("restore.sh did not run:\n%s", want)
		}
	}
	// The data plane namespace is created in the DMZ cluster only.
	if !strings.Contains(c, "CALL --context dmz apply -f -\napiVersion: v1\nkind: Namespace\nmetadata:\n  name: new-dp\n") {
		t.Error("the data plane namespace was not created in the data plane's cluster")
	}
	if strings.Contains(c, "CALL --context mgmt apply -f -\napiVersion: v1\nkind: Namespace\nmetadata:\n  name: new-dp\n") {
		t.Error("the data plane namespace was created in the management cluster")
	}
	for _, want := range []string{"restored self-signed certificate new-dp/zeroray-dataplane-tls", "restored self-signed certificate new-cp/a-b",
		"restored self-signed certificate zeroray-idp/legacy-cert"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("restore.sh did not log %q", want)
		}
	}
}

// TestBackupNamesSelfSignedByComponent_FR_REC_03: backup.sh writes the file
// names that restore.sh reads.
func TestBackupNamesSelfSignedByComponent_FR_REC_03(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy/backup/backup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"$secrets/self-signed_${role}_$name.json"`) || !strings.Contains(string(b), "for role in cp dp idp; do") {
		t.Error("backup.sh does not name the self-signed certificates self-signed_<cp|dp|idp>_<name>.json")
	}
}
