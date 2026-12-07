package deploy_test

// Tests of issue #230: the single-node installer runs the upstream K3s
// install and uninstall scripts with their output in a private log file
// instead of on the terminal, shows one progress line, and prints the tail
// of the log and its path only when the script fails (NFR-OPS-01). The
// installer's functions run from the sourced script against stub scripts,
// so nothing on the host changes.

import (
	"os/exec"
	"strings"
	"testing"
)

// noisyK3sScript writes a stand-in for an upstream K3s script at $1: it
// prints a set -x trace, the harmless warnings seen on real hosts and 40
// numbered lines, records the INSTALL_K3S_* settings it got, and exits
// with $2.
const noisyK3sScript = `noisy_script() {
  cat > "$1" <<EOF
#!/bin/sh
env | grep '^INSTALL_K3S_' | sort > "\$TEST_DIR/upstream-env"
echo '+ systemctl reset-failed k3s' >&2
echo 'Failed to reset failed state of unit k3s.service: Unit k3s.service not loaded.' >&2
echo "\$0: 1107: [: Illegal number:" >&2
i=1; while [ \$i -le 40 ]; do echo "upstream line \$i"; i=\$((i + 1)); done
exit $2
EOF
  chmod 755 "$1"
}
`

// k3sInstallSnippet runs install_k3s on a host without K3s, with the steps
// around the upstream script (download, node pin, node wait, Traefik
// cleanup) replaced, so only the run of the install script is real.
const k3sInstallSnippet = noisyK3sScript + `NODE_NAME=demo-1
download_k3s() { noisy_script "$STATE_DIR/k3s-install.sh" "$UPSTREAM_RC"; }
pin_node_name() { return 0; }
wait_node_ready() { :; }
stale_nodes_hint() { :; }
kubectl() { return 1; }
( install_k3s ) && echo "rc=0" || echo "rc=$?"
[[ -e "$STATE_DIR/$MARK_K3S" ]] && echo "marker written" || echo "no marker"
[[ -e "$STATE_DIR/k3s-install.sh" ]] && echo "install script kept" || echo "install script removed"
echo "log mode $(stat -c %a "$STATE_DIR/k3s-install.log")"
installer_state_entry k3s-install.log && echo "log is a state entry"
echo "--- env"; cat "$TEST_DIR/upstream-env"
echo "--- log"; cat "$STATE_DIR/k3s-install.log"
`

func skipWithHostK3s(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("k3s"); err == nil {
		t.Skip("K3s is installed on this host; install_k3s would take the existing-K3s path")
	}
	if _, err := exec.LookPath("stat"); err != nil {
		t.Skip("stat not found")
	}
}

// terminal is the part of the output before the test's own dumps, which is
// what an operator sees on the terminal.
func terminal(out string) string {
	if i := strings.Index(out, "--- env"); i >= 0 {
		return out[:i]
	}
	return out
}

// TestSingleNodeQuietK3sInstall_NFR_OPS_01 (#230): a successful K3s
// install shows one progress line naming the log; the upstream trace and
// warnings land only in the log (mode 0600, a state entry of the
// installer), and the pinned release settings still reach the script.
func TestSingleNodeQuietK3sInstall_NFR_OPS_01(t *testing.T) {
	skipWithHostK3s(t)
	r, dir := runSourced(t, "", k3sInstallSnippet, "UPSTREAM_RC=0")
	term := terminal(r.out)
	for _, w := range []string{"K3s: installing v1.31.5+k3s1 (node demo-1; output in " + dir + "/state/k3s-install.log)",
		"rc=0", "marker written", "install script removed", "log mode 600", "log is a state entry"} {
		if !strings.Contains(term, w) {
			t.Errorf("terminal output lacks %q\n%s", w, term)
		}
	}
	for _, w := range []string{"Illegal number", "reset failed state", "+ systemctl", "upstream line", "FAIL"} {
		if strings.Contains(term, w) {
			t.Errorf("terminal output shows upstream noise %q\n%s", w, term)
		}
	}
	for _, w := range []string{"INSTALL_K3S_BIN_DIR=/usr/local/bin", "INSTALL_K3S_SKIP_DOWNLOAD=binary", "INSTALL_K3S_VERSION=v1.31.5+k3s1",
		"Illegal number", "upstream line 1\n", "upstream line 40"} {
		if !strings.Contains(r.out, w) {
			t.Errorf("the install script's settings or log lack %q\n%s", w, r.out)
		}
	}
}

// TestSingleNodeK3sInstallFailureShowsLog_NFR_OPS_01 (#230): when the K3s
// install script fails, the installer prints the last lines of its log and
// the log's path, stops, and writes no K3s marker.
func TestSingleNodeK3sInstallFailureShowsLog_NFR_OPS_01(t *testing.T) {
	skipWithHostK3s(t)
	r, dir := runSourced(t, "", k3sInstallSnippet, "UPSTREAM_RC=3")
	term := terminal(r.out)
	logPath := dir + "/state/k3s-install.log"
	for _, w := range []string{"k3s-install.sh failed (exit status 3); last lines of " + logPath,
		"    upstream line 40", "    upstream line 16",
		"FAIL: the K3s v1.31.5+k3s1 install script failed; its output: " + logPath, "rc=1", "no marker", "log mode 600"} {
		if !strings.Contains(term, w) {
			t.Errorf("terminal output lacks %q\n%s", w, term)
		}
	}
	// Only the tail: the first lines stay in the log.
	if strings.Contains(term, "upstream line 15\n") || strings.Contains(term, "Illegal number") {
		t.Errorf("more than the log's tail was printed\n%s", term)
	}
}

// k3sUninstallSnippet runs uninstall_k3s against a stand-in for
// k3s-uninstall.sh; TMPDIR is the test's, so a kept log can be checked.
const k3sUninstallSnippet = noisyK3sScript + `mkdir -p "$TEST_DIR/tmp"
export TMPDIR=$TEST_DIR/tmp
K3S_UNINSTALL=$TEST_DIR/k3s-uninstall.sh
noisy_script "$K3S_UNINSTALL" "$UPSTREAM_RC"
( act "uninstall K3s ($K3S_UNINSTALL)" uninstall_k3s ) && echo "rc=0" || echo "rc=$?"
for f in "$TMPDIR"/*; do [[ -e "$f" ]] && echo "kept log $f mode $(stat -c %a "$f")"; done
echo "tmp done"
`

// TestSingleNodeQuietK3sUninstall_NFR_OPS_01 (#230): the removal of K3s
// shows its step line and "K3s removed" instead of the upstream set -x
// trace; on success no log stays behind (STATE_DIR is already gone), on
// failure the tail and the kept private log are shown.
func TestSingleNodeQuietK3sUninstall_NFR_OPS_01(t *testing.T) {
	if _, err := exec.LookPath("stat"); err != nil {
		t.Skip("stat not found")
	}
	t.Run("success is quiet and leaves no log", func(t *testing.T) {
		r, dir := runSourced(t, "", k3sUninstallSnippet, "UPSTREAM_RC=0")
		for _, w := range []string{"uninstall K3s (" + dir + "/k3s-uninstall.sh)", "K3s removed", "rc=0", "tmp done"} {
			if !strings.Contains(r.out, w) {
				t.Errorf("output lacks %q\n%s", w, r.out)
			}
		}
		for _, w := range []string{"+ systemctl", "reset failed state", "Illegal number", "upstream line", "kept log", "FAIL"} {
			if strings.Contains(r.out, w) {
				t.Errorf("output shows %q\n%s", w, r.out)
			}
		}
	})
	t.Run("failure prints the tail and keeps the log", func(t *testing.T) {
		r, dir := runSourced(t, "", k3sUninstallSnippet, "UPSTREAM_RC=2")
		for _, w := range []string{"k3s-uninstall.sh failed (exit status 2); last lines of " + dir + "/tmp/zeroray-k3s-uninstall.",
			"    upstream line 40", "FAIL: " + dir + "/k3s-uninstall.sh failed; its output: " + dir + "/tmp/zeroray-k3s-uninstall.",
			"rc=1", "kept log " + dir + "/tmp/zeroray-k3s-uninstall.", " mode 600"} {
			if !strings.Contains(r.out, w) {
				t.Errorf("output lacks %q\n%s", w, r.out)
			}
		}
		if strings.Contains(r.out, "K3s removed") {
			t.Errorf("a failed removal reported success\n%s", r.out)
		}
	})
}
