package edgeapi

import "time"

// SetRayRevocationSignLimits replaces the signing limits of
// SignRayRevocations for a test and returns a function that restores them.
func SetRayRevocationSignLimits(perSignature, budget time.Duration) func() {
	t, b := rayRevocationSignTimeout, rayRevocationSignBudget
	rayRevocationSignTimeout, rayRevocationSignBudget = perSignature, budget
	return func() { rayRevocationSignTimeout, rayRevocationSignBudget = t, b }
}
