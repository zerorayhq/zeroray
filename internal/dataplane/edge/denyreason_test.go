package edge

import (
	"testing"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// FR-IDN-04 (#100): until the portal handles second_factor_required, the data
// plane treats it as policy_denied, as the contract requires of consumers that
// do not know the value; it must never fall through to error.
func TestDenyReason_SecondFactorRequiredFallsBackToPolicyDenied_FR_IDN_04(t *testing.T) {
	if got := denyReason(edgev1.DenyReason_DENY_REASON_SECOND_FACTOR_REQUIRED); got != "policy_denied" {
		t.Fatalf("denyReason(SECOND_FACTOR_REQUIRED) = %q, want policy_denied", got)
	}
	if got := denyReason(edgev1.DenyReason_DENY_REASON_POLICY_DENIED); got != "policy_denied" {
		t.Fatalf("denyReason(POLICY_DENIED) = %q, want policy_denied", got)
	}
}
