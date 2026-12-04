//go:build !linux

package pki

// HardenProcessMemory is a no-op outside Linux, where the control plane is
// not supported in production (ADR-0071).
func HardenProcessMemory() error { return nil }
