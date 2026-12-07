package deploy_test

// Tests of issue #238: a rerun of the single-node installer after the
// upstream K3s install script failed finishes the K3s install, although the
// k3s binary the failed run placed is already on the PATH; a K3s of the
// user's is still only started, never installed over (NFR-OPS-01). The
// installer's functions run from the sourced script against stubs, so
// nothing on the host changes.

import (
	"strings"
	"testing"
)

// k3sRerunPrelude replaces the steps around the upstream script like
// k3sInstallSnippet does; download_k3s also places a k3s stub on the PATH,
// as the real one places /usr/local/bin/k3s before the script runs, and
// its sha256 is the pinned one for this host's architecture
// (place_pinned_k3s puts the same binary there without an install).
// systemctl answers is-active and cat from STUB_ACTIVE and STUB_UNIT
// (1 = yes) and logs every call.
const k3sRerunPrelude = noisyK3sScript + `NODE_NAME=demo-1
place_pinned_k3s() { printf '#!/bin/sh\necho pinned k3s\n' > "$TEST_DIR/bin/k3s"; chmod 755 "$TEST_DIR/bin/k3s"; hash -r; }
printf -v "K3S_SHA256_$(host_arch)" '%s' "$(printf '#!/bin/sh\necho pinned k3s\n' | sha256sum | cut -d' ' -f1)"
download_k3s() {
  noisy_script "$STATE_DIR/k3s-install.sh" "$UPSTREAM_RC"
  place_pinned_k3s
  echo "download_k3s ran" >> "$STUB_LOG"
}
systemctl() {
  echo "systemctl $*" >> "$STUB_LOG"
  case "$1" in
    is-active) [[ "${STUB_ACTIVE:-}" == 1 ]] ;;
    cat) [[ "${STUB_UNIT:-}" == 1 ]] ;;
    *) return 0 ;;
  esac
}
wait_k3s_api() { echo "wait_k3s_api" >> "$STUB_LOG"; }
pin_node_name() { return 0; }
wait_node_ready() { :; }
stale_nodes_hint() { :; }
kubectl() { return 1; }
`

const k3sRerunResult = `[[ -e "$STATE_DIR/$MARK_K3S" ]] && echo "marker written" || echo "no marker"
[[ -e "$STATE_DIR/k3s-install.sh" ]] && echo "install script kept" || echo "install script removed"
`

// TestSingleNodeRerunFinishesK3sInstall_NFR_OPS_01 (#238): the first run
// fails in the upstream install script after the k3s binary was placed;
// the rerun installs K3s again instead of trying to start a service that
// was never created, and writes the K3s marker.
func TestSingleNodeRerunFinishesK3sInstall_NFR_OPS_01(t *testing.T) {
	skipWithHostK3s(t)
	for _, stale := range []bool{false, true} {
		setup := ""
		if stale {
			// N1: the first run found a K3s that the user removed since;
			// the install drops that record, so its failure stays resumable.
			setup = `: > "$STATE_DIR/$MARK_FOUND_K3S"
`
		}
		t.Run(map[bool]string{false: "fresh host", true: "stale found-k3s record"}[stale], func(t *testing.T) {
			rerunFinishes(t, setup)
		})
	}
}

func rerunFinishes(t *testing.T, setup string) {
	t.Helper()
	r, dir := runSourced(t, "", k3sRerunPrelude+setup+`UPSTREAM_RC=3
( install_k3s ) && echo "first rc=0" || echo "first rc=$?"
hash -r; command -v k3s >/dev/null && echo "k3s on the PATH after the failure"
`+k3sRerunResult+`echo "--- rerun" >> "$STUB_LOG"; echo "--- rerun"
UPSTREAM_RC=0
( install_k3s ) && echo "second rc=0" || echo "second rc=$?"
`+k3sRerunResult)
	first, second, _ := strings.Cut(r.out, "--- rerun")
	for _, w := range []string{"first rc=1", "k3s on the PATH after the failure", "no marker", "install script kept",
		"FAIL: the K3s v1.31.5+k3s1 install script failed; its output: " + dir + "/state/k3s-install.log. Fix the cause shown there and rerun the installer"} {
		if !strings.Contains(first, w) {
			t.Errorf("first run output lacks %q\n%s", w, first)
		}
	}
	for _, w := range []string{"K3s: the install of an earlier run did not finish; installing again", "K3s: installing v1.31.5+k3s1",
		"second rc=0", "marker written", "install script removed"} {
		if !strings.Contains(second, w) {
			t.Errorf("rerun output lacks %q\n%s", w, second)
		}
	}
	_, rerunCalls, _ := strings.Cut(r.calls, "--- rerun")
	if !strings.Contains(rerunCalls, "download_k3s ran") {
		t.Errorf("the rerun did not install K3s\n%s", rerunCalls)
	}
	if strings.Contains(rerunCalls, "systemctl start k3s") || strings.Contains(rerunCalls, "wait_k3s_api") {
		t.Errorf("the rerun treated the unfinished install as a K3s to start\n%s", rerunCalls)
	}
}

// TestSingleNodeKeepsExistingK3s_NFR_OPS_01 (#238): a k3s on the PATH that
// is not an unfinished install of this installer is started, never
// installed over, also when an install script lies in STATE_DIR but the
// first run recorded the K3s as the user's; one without a systemd service
// stops with a message that says how to recover.
func TestSingleNodeKeepsExistingK3s_NFR_OPS_01(t *testing.T) {
	cases := []struct {
		name, setup string
		env         []string
		want        []string
		wantCalls   []string
		fails       bool
	}{
		{name: "stopped K3s of the user's is started", env: []string{"STUB_UNIT=1"},
			want: []string{"K3s: starting", "rc=0"}, wantCalls: []string{"systemctl start k3s", "wait_k3s_api"}},
		{name: "running K3s is used as it is", env: []string{"STUB_ACTIVE=1"},
			want: []string{"rc=0"}, wantCalls: []string{"wait_k3s_api"}},
		{name: "found K3s with an install script in STATE_DIR is not installed over",
			setup: `place_pinned_k3s; : > "$STATE_DIR/k3s-install.sh"; : > "$STATE_DIR/$MARK_FOUND_K3S"`, env: []string{"STUB_UNIT=1"},
			want: []string{"K3s: starting", "rc=0"}, wantCalls: []string{"systemctl start k3s"}},
		{name: "installed K3s with its marker is not installed again",
			setup: `place_pinned_k3s; : > "$STATE_DIR/k3s-install.sh"; : > "$STATE_DIR/$MARK_K3S"`, env: []string{"STUB_ACTIVE=1"},
			want: []string{"rc=0"}, wantCalls: []string{"wait_k3s_api"}},
		{name: "K3s the user installed after a failed run (not the pinned binary) is started, not installed",
			setup: `: > "$STATE_DIR/k3s-install.sh"`, env: []string{"STUB_UNIT=1"},
			want: []string{"K3s: starting", "rc=0"}, wantCalls: []string{"systemctl start k3s", "wait_k3s_api"}},
		{name: "pinned binary with a running k3s service is used, not installed",
			setup: `place_pinned_k3s; : > "$STATE_DIR/k3s-install.sh"`, env: []string{"STUB_ACTIVE=1"},
			want: []string{"rc=0"}, wantCalls: []string{"wait_k3s_api"}},
		{name: "k3s without a service stops with a recovery hint",
			want:  []string{"FAIL: k3s is on the PATH (", "but there is no k3s systemd service (or systemd is not running)", "remove ", "and rerun the installer, which installs K3s", "rc=1"},
			fails: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, _ := runSourced(t, "v1.31.5+k3s1", k3sRerunPrelude+c.setup+`
( install_k3s ) && echo "rc=0" || echo "rc=$?"
`, c.env...)
			for _, w := range c.want {
				if !strings.Contains(r.out, w) {
					t.Errorf("output lacks %q\n%s", w, r.out)
				}
			}
			for _, w := range c.wantCalls {
				if !strings.Contains(r.calls, w) {
					t.Errorf("calls lack %q\n%s", w, r.calls)
				}
			}
			if strings.Contains(r.calls, "download_k3s ran") || strings.Contains(r.out, "K3s: installing") {
				t.Errorf("an existing K3s was installed over\n%s\n%s", r.out, r.calls)
			}
			if c.fails && strings.Contains(r.calls, "systemctl start k3s") {
				t.Errorf("tried to start a K3s service that does not exist\n%s", r.calls)
			}
		})
	}
}
