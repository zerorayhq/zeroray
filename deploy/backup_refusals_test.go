package deploy_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// refusalKubectlStub logs each call and answers the few reads that
// restore.sh data makes before it loads anything: the control plane's
// replicas (STUB_REPLICAS), the database pod (a CloudNativePG primary) and
// the table count of the database (STUB_TABLES).
const refusalKubectlStub = `#!/bin/bash
echo "CALL $*" >>"$STUB_LOG"
args=" $* "
case "$args" in
  *" get deploy/zeroray-controlplane -o jsonpath={.spec.replicas} "*) echo "${STUB_REPLICAS:-0}" ;;
  *" get pods -l cnpg.io/cluster=zeroray-pg,"*) echo "zeroray-pg-1" ;;
  *" psql "*) echo "${STUB_TABLES:-0}" ;;
  *" pg_restore "*) cat >/dev/null ;;
esac
exit 0
`

type scriptRun struct {
	err   error
	out   string
	calls string
}

func runBackupScript(t *testing.T, script string, env []string, args ...string) scriptRun {
	t.Helper()
	needBash(t)
	dir := t.TempDir()
	stub := filepath.Join(dir, "kubectl")
	writeFile(t, stub, refusalKubectlStub, 0o755)
	log := filepath.Join(dir, "calls.log")
	cmd := exec.Command("bash", append([]string{filepath.Join(repoRoot(t), "deploy/backup", script)}, args...)...)
	cmd.Env = append(append(os.Environ(), "KUBECTL="+stub, "STUB_LOG="+log, "KUBE_CONTEXT=", "DP_KUBE_CONTEXT="), env...)
	out, err := cmd.CombinedOutput()
	calls, _ := os.ReadFile(log)
	return scriptRun{err: err, out: string(out), calls: string(calls)}
}

// TestBackupRefusesOnePlace_FR_REC_03 (review control DA-22, ADR-0055):
// backup.sh refuses to write the data and the secrets directory when one is
// inside the other or both are on one filesystem, unless --same-place is
// given, and it refuses before it reads anything from the cluster. Every
// CI drill passes --same-place, so only this test covers the refusal.
func TestBackupRefusesOnePlace_FR_REC_03(t *testing.T) {
	base := t.TempDir()
	for _, tc := range []struct {
		name, data, secrets, want string
	}{
		{"data inside secrets", "s/data", "s", "is inside"},
		{"secrets inside data", "d", "d/secrets", "is inside"},
		{"one filesystem", "data", "secrets", "are on the same filesystem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(base, strings.ReplaceAll(tc.name, " ", "-"))
			r := runBackupScript(t, "backup.sh", nil, filepath.Join(root, tc.data), filepath.Join(root, tc.secrets))
			if r.err == nil || !strings.Contains(r.out, tc.want) || !strings.Contains(r.out, "--same-place") {
				t.Fatalf("backup.sh did not refuse (want %q): err=%v\n%s", tc.want, r.err, r.out)
			}
			if r.calls != "" {
				t.Errorf("backup.sh called kubectl before refusing:\n%s", r.calls)
			}
		})
	}
	// With --same-place the same layout passes the check and the backup
	// starts (the stub has no database pod, so it stops there).
	t.Run("same place allowed", func(t *testing.T) {
		root := filepath.Join(base, "allowed")
		r := runBackupScript(t, "backup.sh", nil, "--same-place", filepath.Join(root, "s/data"), filepath.Join(root, "s"))
		if strings.Contains(r.out, "store the two parts apart") || !strings.Contains(r.calls, "get pods") {
			t.Fatalf("backup.sh --same-place did not get past the check: err=%v\n%s\n%s", r.err, r.out, r.calls)
		}
	})
}

// restoreDataDir writes a minimal backup data directory: a database dump
// and the manifest with its SHA-256 sum, as backup.sh writes them.
func restoreDataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	dump := "PGDMP test dump"
	writeFile(t, filepath.Join(dir, "database.dump"), dump, 0o600)
	sum := sha256.Sum256([]byte(dump))
	writeFile(t, filepath.Join(dir, "manifest.txt"),
		"zeroray backup 2026-12-23T00:00:00Z database=zeroray\n"+hex.EncodeToString(sum[:])+"  database.dump\n", 0o600)
	return dir
}

// TestRestoreDataRefusesLiveInstallation_FR_REC_03 (review control DA-22,
// ADR-0055): restore.sh data refuses while the control plane runs (it
// would have created a new master key and schema) and refuses a database
// that already has tables; in both cases nothing is loaded. Into a stopped
// control plane and an empty database it loads the dump.
func TestRestoreDataRefusesLiveInstallation_FR_REC_03(t *testing.T) {
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Skip("sha256sum not found")
	}
	dir := restoreDataDir(t)

	t.Run("running control plane", func(t *testing.T) {
		r := runBackupScript(t, "restore.sh", []string{"STUB_REPLICAS=1"}, "data", dir)
		if r.err == nil || !strings.Contains(r.out, "replicas=1") {
			t.Fatalf("restore.sh data did not refuse a running control plane: err=%v\n%s", r.err, r.out)
		}
		if strings.Contains(r.calls, " psql ") || strings.Contains(r.calls, " pg_restore ") {
			t.Errorf("restore.sh data touched the database of a running control plane:\n%s", r.calls)
		}
	})
	t.Run("populated database", func(t *testing.T) {
		r := runBackupScript(t, "restore.sh", []string{"STUB_TABLES=42"}, "data", dir)
		if r.err == nil || !strings.Contains(r.out, "already has 42 tables") {
			t.Fatalf("restore.sh data did not refuse a populated database: err=%v\n%s", r.err, r.out)
		}
		if strings.Contains(r.calls, " pg_restore ") {
			t.Errorf("restore.sh data loaded into a populated database:\n%s", r.calls)
		}
	})
	t.Run("empty database", func(t *testing.T) {
		r := runBackupScript(t, "restore.sh", nil, "data", dir)
		if r.err != nil || !strings.Contains(r.calls, " pg_restore ") {
			t.Fatalf("restore.sh data into an empty database: err=%v\n%s\n%s", r.err, r.out, r.calls)
		}
	})
}
