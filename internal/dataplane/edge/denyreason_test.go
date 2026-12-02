package edge

import (
	"testing"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// FR-IDN-04 (#90): second_factor_required reaches the portal as its own
// reason, so the denied page can offer a fresh login with a second factor;
// policy_denied stays as it is.
func TestDenyReason_SecondFactorRequired_FR_IDN_04(t *testing.T) {
	if got := denyReason(edgev1.DenyReason_DENY_REASON_SECOND_FACTOR_REQUIRED); got != "second_factor_required" {
		t.Fatalf("denyReason(SECOND_FACTOR_REQUIRED) = %q, want second_factor_required", got)
	}
	if got := denyReason(edgev1.DenyReason_DENY_REASON_POLICY_DENIED); got != "policy_denied" {
		t.Fatalf("denyReason(POLICY_DENIED) = %q, want policy_denied", got)
	}
}
