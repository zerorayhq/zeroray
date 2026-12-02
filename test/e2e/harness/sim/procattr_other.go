//go:build !linux

package sim

import "os/exec"

// setParentDeathSignal is a no-op outside Linux, which has no parent-death
// signal; the test cleanups still stop the child.
func setParentDeathSignal(*exec.Cmd) {}
