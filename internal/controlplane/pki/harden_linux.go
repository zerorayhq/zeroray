//go:build linux

package pki

import (
	"fmt"
	"syscall"
)

// prSetDumpable is the prctl(2) option that sets the dumpable flag
// (linux/prctl.h).
const prSetDumpable = 4

// HardenProcessMemory makes the memory of this process harder to read for
// anything but the process itself (ADR-0071). The control plane loads the
// PKCS#11 module in process; with a software token such as SoftHSM2 the
// token's register values and working memory are part of this process's
// memory. It sets the core file size limit to zero, so a crash writes no
// core dump, and clears the dumpable flag, so processes of the same user
// cannot ptrace it or read its /proc/<pid>/mem, environ and maps (root with
// CAP_SYS_PTRACE still can). Call it once at startup, before the token is
// opened.
func HardenProcessMemory() error {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("pki: disable core dumps: %w", err)
	}
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return fmt.Errorf("pki: clear the dumpable flag: %w", errno)
	}
	return nil
}
