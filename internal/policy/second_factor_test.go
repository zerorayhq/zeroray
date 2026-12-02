package policy

import (
	"slices"
	"testing"
	"time"
)

// Vectors for the second_factor_required refinement of policy_denied
// (api/spec/policy-evaluation.md section 4.2, FR-IDN-04). They cover the
// cases section 4.2 asks the shared suite to add: AND with a pending
// webhook, an mfa rule under a NOT, a sub-policy referenced at both
// polarities, and mfa rules that short-circuiting skips.
func TestSecondFactorRequired_FR_IDN_04(t *testing.T) {
	const (
		subMFA = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0d01" // mfa(hwk)
		mHwk   = `{"rule":"mfa","methods":["hwk"]}`
		mOtp   = `{"rule":"mfa","methods":["otp"]}`
		mAcr   = `{"rule":"mfa","acr":["urn:example:acr:mfa"]}`
		wDeny  = `{"rule":"webhook","endpoint":"` + whA + `","on_pending":"deny"}`
		wAllow = `{"rule":"webhook","endpoint":"` + whA + `","on_pending":"allow"}`
	)
	subs := MapResolver{}
	d, err := Parse([]byte(doc(mHwk)))
	if err != nil {
		t.Fatal(err)
	}
	subs[subMFA] = d

	type tc struct {
		name     string
		root     string
		amr      []string
		webhooks map[string]Verdict
		wantRoot Value
		reason   string
		calls    []string
	}
	cases := []tc{
		{name: "mfa_alone_false", root: mHwk, amr: []string{"pwd"}, wantRoot: False, reason: ReasonSecondFactorRequired},
		{name: "mfa_no_claims", root: mAcr, wantRoot: False, reason: ReasonSecondFactorRequired},
		{name: "mfa_true_allows", root: mHwk, amr: []string{"pwd", "hwk"}, wantRoot: True},
		{name: "and_group_false_mfa_false", root: all(gF, mHwk), amr: []string{"pwd"}, wantRoot: False, reason: ReasonPolicyDenied},
		{name: "and_group_true_mfa_false", root: all(gT, mHwk), amr: []string{"pwd"}, wantRoot: False, reason: ReasonSecondFactorRequired},
		{name: "or_two_mfa_false", root: anyOf(mHwk, mOtp), amr: []string{"pwd"}, wantRoot: False, reason: ReasonSecondFactorRequired},
		{name: "non_mfa_false_only", root: gF, wantRoot: False, reason: ReasonPolicyDenied},
		// AND with a pending webhook: the counterfactual root is pending,
		// which is not false.
		{name: "and_mfa_false_webhook_pending", root: all(mHwk, wP), amr: []string{"pwd"}, wantRoot: False,
			reason: ReasonSecondFactorRequired, calls: []string{}},
		// The webhook keeps its decision value: on_pending deny without a
		// verdict stays false.
		{name: "and_mfa_false_webhook_on_pending_deny", root: all(mHwk, wDeny), amr: []string{"pwd"}, wantRoot: False,
			reason: ReasonPolicyDenied, calls: []string{}},
		{name: "and_mfa_false_webhook_on_pending_allow", root: all(mHwk, wAllow), amr: []string{"pwd"}, wantRoot: False,
			reason: ReasonSecondFactorRequired, calls: []string{}},
		{name: "and_mfa_false_webhook_cached_deny", root: all(mHwk, wP), amr: []string{"pwd"},
			webhooks: map[string]Verdict{whA: VerdictDeny}, wantRoot: False, reason: ReasonPolicyDenied},
		// The webhook is skipped by short-circuiting but its cached allow
		// counts; no call is started for the counterfactual.
		{name: "and_mfa_false_webhook_cached_allow", root: all(mHwk, wP), amr: []string{"pwd"},
			webhooks: map[string]Verdict{whA: VerdictAllow}, wantRoot: False, reason: ReasonSecondFactorRequired},
		// An mfa rule under a NOT is never taken as true.
		{name: "not_mfa_spec_example", root: all(not(mOtp), mHwk), amr: []string{"otp"}, wantRoot: False, reason: ReasonPolicyDenied},
		{name: "not_mfa_true", root: not(mOtp), amr: []string{"otp"}, wantRoot: False, reason: ReasonPolicyDenied},
		{name: "double_not_mfa_is_positive", root: not(not(mHwk)), amr: []string{"pwd"}, wantRoot: False, reason: ReasonSecondFactorRequired},
		// A sub-policy referenced at both polarities: each reference is a
		// separate occurrence. Without hwk the positive occurrence flips
		// and the negative one keeps false, so NOT gives true.
		{name: "ref_both_polarities_no_hwk", root: all(ref(subMFA), not(ref(subMFA))), amr: []string{"pwd"}, wantRoot: False,
			reason: ReasonSecondFactorRequired},
		// With hwk nothing is flipped; the NOT occurrence decides.
		{name: "ref_both_polarities_hwk", root: all(ref(subMFA), not(ref(subMFA))), amr: []string{"hwk"}, wantRoot: False,
			reason: ReasonPolicyDenied},
		{name: "ref_under_not_only", root: all(gT, not(ref(subMFA))), amr: []string{"hwk"}, wantRoot: False, reason: ReasonPolicyDenied},
		// The second mfa rule is skipped by short-circuiting after the
		// first one is false; both are taken as true.
		{name: "short_circuited_second_mfa", root: all(mHwk, mOtp), amr: []string{"pwd"}, wantRoot: False, reason: ReasonSecondFactorRequired},
		// The mfa rule is skipped after a false group rule; the group rule
		// still denies.
		{name: "short_circuited_mfa_after_false_group", root: all(gF, mHwk, mOtp), amr: []string{"pwd"}, wantRoot: False,
			reason: ReasonPolicyDenied},
		// A pending root keeps reason pending.
		{name: "pending_root_unchanged", root: all(gT, wP), amr: []string{"pwd"}, wantRoot: Pending, reason: ReasonPending,
			calls: []string{whA}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, err := Parse([]byte(doc(c.root)))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			in := Input{
				Time:     time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC),
				Subject:  Subject{IDP: idpA, Subject: "alice", Groups: []string{"ops", "dev"}, AMR: c.amr},
				Webhooks: c.webhooks,
			}
			res := Evaluate(d, subs, in)
			if !res.Evaluated || res.Root != c.wantRoot {
				t.Fatalf("root = %v (evaluated %v), want %v", res.Root, res.Evaluated, c.wantRoot)
			}
			if res.Reason != c.reason {
				t.Errorf("reason = %q, want %q", res.Reason, c.reason)
			}
			if c.calls != nil && !slices.Equal(res.WebhookCalls, c.calls) {
				t.Errorf("webhook calls = %v, want %v", res.WebhookCalls, c.calls)
			}
		})
	}
}
