package edge

import (
	"testing"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
)

// TestRejectReasonBounded covers FR-MON-02 and observability.md section
// 3.2: stream_rejects_total labels come from the contract's rejection codes
// only; a code outside the enum is "other", so a ray cannot create a
// series per integer.
func TestRejectReasonBounded(t *testing.T) {
	for code, want := range map[tunnelv1.StreamRejectCode]string{
		tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_TARGET_UNREACHABLE: "target_unreachable",
		tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED:        "unspecified",
		tunnelv1.StreamRejectCode(9999):                                 "other",
		tunnelv1.StreamRejectCode(-7):                                   "other",
	} {
		if got := rejectReason(code); got != want {
			t.Errorf("rejectReason(%d) = %q, want %q", code, got, want)
		}
	}
}
