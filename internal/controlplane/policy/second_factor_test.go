package policy

import (
	"testing"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestDecisionSecondFactorRequired_FR_IDN_04: a deny caused only by a
// second-factor rule reaches the data plane as
// DENY_REASON_SECOND_FACTOR_REQUIRED and the IF-8 access event as
// second_factor_required (api/spec/policy-evaluation.md section 4.2); a
// deny that a group rule causes stays policy_denied.
func TestDecisionSecondFactorRequired_FR_IDN_04(t *testing.T) {
	h := newHarness(t, nil)
	alice := session("0193a6f0-0000-7000-8000-00000000d101", "0193a6f0-0000-7000-8000-00000000e101", "grp-ops")
	alice.Amr = []string{"pwd"}
	h.sessions.put("tok-alice", alice)

	const hwk = `{"rule":"mfa","methods":["hwk"]}`
	mfaOnly := h.createPolicy(t, "Ops with key", KindPolicy, `{"all":[`+groupRule("grp-ops")+`,`+hwk+`]}`)
	groupToo := h.createPolicy(t, "Finance with key", KindPolicy, `{"all":[`+groupRule("grp-finance")+`,`+hwk+`]}`)
	appMFA, appGroup := newAppID(), newAppID()
	h.apps.put(app(appMFA, "ops", mfaOnly))
	h.apps.put(app(appGroup, "finance", groupToo))
	c := edgev1.NewAccessServiceClient(serve(t, h))

	if got := authorize(t, c, "tok-alice", appMFA).GetDenial().GetReason(); got != edgev1.DenyReason_DENY_REASON_SECOND_FACTOR_REQUIRED {
		t.Errorf("mfa-only deny: reason %v, want SECOND_FACTOR_REQUIRED", got)
	}
	if got := authorize(t, c, "tok-alice", appGroup).GetDenial().GetReason(); got != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
		t.Errorf("group deny: reason %v, want POLICY_DENIED", got)
	}
	reasons := map[string]bool{}
	for _, ev := range h.audit.all() {
		if d, ok := ev["details"].(map[string]any); ok {
			if r, ok := d["reason"].(string); ok {
				reasons[r] = true
			}
		}
	}
	if !reasons["second_factor_required"] || !reasons["policy_denied"] {
		t.Errorf("audited reasons %v, want second_factor_required and policy_denied", reasons)
	}

	if got := denyReason("second_factor_required"); got != edgev1.DenyReason_DENY_REASON_SECOND_FACTOR_REQUIRED {
		t.Errorf("denyReason = %v", got)
	}
}
