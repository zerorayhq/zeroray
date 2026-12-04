//go:build linux

package pki

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

const hardenChildEnv = "ZERORAY_TEST_HARDEN_CHILD"

// TestHardenProcessMemory covers NFR-SEC-04 and FR-CRT-04 (ADR-0071): after
// HardenProcessMemory the process writes no core dump (RLIMIT_CORE 0, soft
// and hard) and is not dumpable, so processes of the same user cannot
// ptrace it or read its memory. It runs in a child process of the test
// binary, because the settings are process-wide and the key scan tests read
// this process's own memory.
func TestHardenProcessMemory(t *testing.T) {
	if os.Getenv(hardenChildEnv) != "" {
		if d, err := processDumpable(); err != nil || !d {
			t.Fatalf("child not dumpable before hardening: %v %v", d, err)
		}
		if err := HardenProcessMemory(); err != nil {
			t.Fatal(err)
		}
		var lim syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &lim); err != nil || lim.Cur != 0 || lim.Max != 0 {
			t.Fatalf("RLIMIT_CORE %+v, %v", lim, err)
		}
		if d, err := processDumpable(); err != nil || d {
			t.Fatalf("dumpable after hardening: %v %v", d, err)
		}
		if os.Geteuid() != 0 {
			// /proc/<pid> of a non-dumpable process belongs to root.
			if _, err := os.Open("/proc/self/environ"); err == nil {
				t.Fatal("/proc/self/environ still readable by the process owner")
			}
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHardenProcessMemory$", "-test.count=1", "-test.v") // #nosec G204 -- this test binary
	cmd.Env = append(os.Environ(), hardenChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestHardenProcessMemory") {
		t.Fatalf("child: %v\n%s", err, out)
	}
}

// processDumpable reports the dumpable flag of this process
// (prctl PR_GET_DUMPABLE).
func processDumpable() (bool, error) {
	const prGetDumpable = 3
	r, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
	if errno != 0 {
		return false, errno
	}
	return r != 0, nil
}
