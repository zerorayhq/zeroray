package policy

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// taSuiteCase is a case of api/spec/testdata/policy-evaluation-temporary-access.json:
// the shared suite shape plus temporary_grants and three expected members.
type taSuiteCase struct {
	suiteCase
	Context struct {
		suiteContext
		TemporaryGrants []struct {
			ID        string `json:"id"`
			NotBefore string `json:"not_before"`
			NotAfter  string `json:"not_after"`
		} `json:"temporary_grants"`
	} `json:"context"`
	Expected struct {
		Root                    *string  `json:"root"`
		Decision                string   `json:"decision"`
		Reason                  *string  `json:"reason"`
		WebhookCalls            []string `json:"webhook_calls"`
		RequestableByPolicy     bool     `json:"requestable_by_policy"`
		MaxDurationHours        *int     `json:"max_duration_hours"`
		DependsOnTemporaryGrant bool     `json:"depends_on_temporary_grant"`
	} `json:"expected"`
}

// TestTemporaryAccessSuite runs the temporary access conformance table
// (api/spec/policy-evaluation.md sections 4.3, 4.4 and 7; FR-POL-08,
// FR-POL-09, FR-POL-10): the decision, eligibility (requestable_by_policy),
// the maximum duration over relevant occurrences, and grant dependence.
func TestTemporaryAccessSuite(t *testing.T) {
	data, err := os.ReadFile("../../api/spec/testdata/policy-evaluation-temporary-access.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Subpolicies map[string]json.RawMessage `json:"subpolicies"`
		Cases       []taSuiteCase              `json:"cases"`
	}
	if err := json.Unmarshal(data, &table); err != nil {
		t.Fatal(err)
	}
	if len(table.Cases) < 25 {
		t.Fatalf("temporary access suite has only %d cases", len(table.Cases))
	}
	subs := MapResolver{}
	for id, raw := range table.Subpolicies {
		d, err := Parse(raw)
		if err != nil {
			t.Fatalf("sub-policy %s: %v", id, err)
		}
		subs[id] = d
	}
	for _, tc := range table.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			var doc *Document
			if string(tc.Policy) != "null" {
				d, err := Parse(tc.Policy)
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				doc = d
			}
			in := tc.Context.input(t)
			for _, g := range tc.Context.TemporaryGrants {
				nb, err1 := time.Parse(time.RFC3339, g.NotBefore)
				na, err2 := time.Parse(time.RFC3339, g.NotAfter)
				if err1 != nil || err2 != nil {
					t.Fatalf("grant times: %v %v", err1, err2)
				}
				in.TemporaryGrants = append(in.TemporaryGrants, TemporaryGrant{ID: g.ID, NotBefore: nb, NotAfter: na})
			}
			res := Evaluate(doc, subs, in)
			exp := tc.Expected
			if res.Allowed != (exp.Decision == "allow") {
				t.Errorf("allowed = %v, want %s (reason %q)", res.Allowed, exp.Decision, res.Reason)
			}
			wantReason := ""
			if exp.Reason != nil {
				wantReason = *exp.Reason
			}
			if res.Reason != wantReason {
				t.Errorf("reason = %q, want %q", res.Reason, wantReason)
			}
			if exp.Root == nil {
				if res.Evaluated {
					t.Errorf("root evaluated to %v, want not evaluated", res.Root)
				}
			} else if !res.Evaluated || res.Root.String() != *exp.Root {
				t.Errorf("root = %v, want %s", res.Root, *exp.Root)
			}
			if len(res.WebhookCalls) != len(exp.WebhookCalls) {
				t.Errorf("webhook calls = %v, want %v", res.WebhookCalls, exp.WebhookCalls)
			}
			if res.RequestableByPolicy != exp.RequestableByPolicy {
				t.Errorf("requestable_by_policy = %v, want %v", res.RequestableByPolicy, exp.RequestableByPolicy)
			}
			want := 0
			if exp.MaxDurationHours != nil {
				want = *exp.MaxDurationHours
			}
			if res.MaxDurationHours != want {
				t.Errorf("max_duration_hours = %d, want %d (0 = null)", res.MaxDurationHours, want)
			}
			if res.DependsOnTemporaryGrant != exp.DependsOnTemporaryGrant {
				t.Errorf("depends_on_temporary_grant = %v, want %v", res.DependsOnTemporaryGrant, exp.DependsOnTemporaryGrant)
			}
			if res.DependsOnTemporaryGrant != (res.TemporaryGrant != nil) {
				t.Errorf("temporary grant %+v with dependence %v", res.TemporaryGrant, res.DependsOnTemporaryGrant)
			}
		})
	}
}

// TestTemporaryAccessDependentGrant checks which grant an allow depends on
// when several are active: the one with the latest end, so the IF-5 cap
// uses the longest window (section 4.4, FR-POL-10).
func TestTemporaryAccessDependentGrant(t *testing.T) {
	d, err := Parse([]byte(doc(all(gT, `{"rule":"temporary_access"}`))))
	if err != nil {
		t.Fatal(err)
	}
	in := alice()
	in.TemporaryGrants = []TemporaryGrant{
		{ID: "expired", NotBefore: in.Time.Add(-3 * time.Hour), NotAfter: in.Time.Add(-time.Hour)},
		{ID: "short", NotBefore: in.Time.Add(-time.Hour), NotAfter: in.Time.Add(time.Hour)},
		{ID: "long", NotBefore: in.Time.Add(-time.Hour), NotAfter: in.Time.Add(2 * time.Hour)},
		{ID: "future", NotBefore: in.Time.Add(time.Hour), NotAfter: in.Time.Add(5 * time.Hour)},
	}
	res := Evaluate(d, nil, in)
	if !res.Allowed || !res.DependsOnTemporaryGrant || res.TemporaryGrant == nil || res.TemporaryGrant.ID != "long" {
		t.Fatalf("result %+v, grant %+v", res, res.TemporaryGrant)
	}
	if res.RequestableByPolicy || res.MaxDurationHours != DefaultMaxHours {
		t.Fatalf("requestable %v, max %d", res.RequestableByPolicy, res.MaxDurationHours)
	}
	// Without the group the grant cannot help: deny, not requestable.
	in.Subject.Groups = nil
	res = Evaluate(d, nil, in)
	if res.Allowed || res.RequestableByPolicy || res.MaxDurationHours != 0 || res.DependsOnTemporaryGrant {
		t.Fatalf("result without group %+v", res)
	}
}

// TestTemporaryAccessNoEffectWithoutRule proves that policies without the
// rule are unaffected: no eligibility, no dependence, whatever grants the
// context holds (FR-POL-08).
func TestTemporaryAccessNoEffectWithoutRule(t *testing.T) {
	d, err := Parse([]byte(doc(gT)))
	if err != nil {
		t.Fatal(err)
	}
	in := alice()
	in.TemporaryGrants = []TemporaryGrant{{ID: "g", NotBefore: in.Time.Add(-time.Hour), NotAfter: in.Time.Add(time.Hour)}}
	res := Evaluate(d, nil, in)
	if !res.Allowed || res.RequestableByPolicy || res.MaxDurationHours != 0 || res.DependsOnTemporaryGrant {
		t.Fatalf("result %+v", res)
	}
	c, err := Compile(d, nil)
	if err != nil || c.HasTemporaryAccess() {
		t.Fatalf("HasTemporaryAccess on a policy without the rule: %v", err)
	}
}
