package policy

import (
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"
	_ "time/tzdata"
)

// suiteContext is the context shape of api/spec/testdata/policy-evaluation.json
// (api/spec/policy-evaluation.md section 4.1).
type suiteContext struct {
	Time string `json:"time"`
	User struct {
		IDP     string   `json:"idp"`
		Subject string   `json:"subject"`
		Groups  []string `json:"groups"`
		AMR     []string `json:"amr"`
		ACR     *string  `json:"acr"`
	} `json:"user"`
	Client struct {
		IP      string  `json:"ip"`
		Country *string `json:"country"`
		Browser *struct {
			Family string `json:"family"`
			Major  int    `json:"major"`
		} `json:"browser"`
		OS *string `json:"os"`
	} `json:"client"`
	Webhooks map[string]string `json:"webhooks"`
}

func (c suiteContext) input(t testing.TB) Input {
	t.Helper()
	in := Input{
		Subject: Subject{IDP: c.User.IDP, Subject: c.User.Subject, Groups: c.User.Groups, AMR: c.User.AMR, ACR: c.User.ACR},
	}
	if c.Time != "" {
		tm, err := time.Parse(time.RFC3339, c.Time)
		if err != nil {
			t.Fatal(err)
		}
		in.Time = tm
	}
	if c.Client.IP != "" {
		in.Client.IP = netip.MustParseAddr(c.Client.IP)
	}
	if c.Client.Country != nil {
		in.Client.Country = *c.Client.Country
	}
	if c.Client.Browser != nil {
		in.Client.Browser = &Browser{Family: c.Client.Browser.Family, Major: c.Client.Browser.Major}
	}
	if c.Client.OS != nil {
		in.Client.OS = *c.Client.OS
	}
	in.Webhooks = map[string]Verdict{}
	for k, v := range c.Webhooks {
		in.Webhooks[k] = map[string]Verdict{"allow": VerdictAllow, "deny": VerdictDeny, "error": VerdictError, "none": VerdictNone}[v]
	}
	return in
}

type suiteCase struct {
	Name     string          `json:"name"`
	Policy   json.RawMessage `json:"policy"`
	Context  suiteContext    `json:"context"`
	Expected struct {
		Root         *string  `json:"root"`
		Decision     string   `json:"decision"`
		Reason       *string  `json:"reason"`
		WebhookCalls []string `json:"webhook_calls"`
	} `json:"expected"`
}

func loadSharedSuite(t testing.TB) (MapResolver, []suiteCase) {
	t.Helper()
	data, err := os.ReadFile("../../api/spec/testdata/policy-evaluation.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Subpolicies map[string]json.RawMessage `json:"subpolicies"`
		Cases       []suiteCase                `json:"cases"`
	}
	if err := json.Unmarshal(data, &table); err != nil {
		t.Fatal(err)
	}
	subs := MapResolver{}
	for id, raw := range table.Subpolicies {
		d, err := Parse(raw)
		if err != nil {
			t.Fatalf("sub-policy %s: %v", id, err)
		}
		subs[id] = d
	}
	return subs, table.Cases
}

// suiteSecondFactorPending lists the shared suite cases whose recorded
// reason policy_denied section 4.2 of api/spec/policy-evaluation.md refines
// to second_factor_required (FR-IDN-04). Section 4.2 says their expected
// reason changes together with the engine (#90); the suite file lives under
// api/ and changes only through a contract-change issue, so until then the
// refined reason is checked here. Once the suite records
// second_factor_required for a case, its entry has no effect and can go.
var suiteSecondFactorPending = map[string]bool{
	"mfa_method_absent": true,
	"mfa_no_claims":     true,
	// all[group, ref, any[ip_range false, all[country, mfa false]],
	// time_period, webhook allow]: with the mfa rule taken as true the root
	// is true. Section 4.2 does not list this case, but the rule covers it.
	"spec_example_outside_office_without_mfa": true,
}

// TestSharedEvaluationSuite runs the IF-9 conformance table every engine
// must pass (api/spec/policy-evaluation.md section 7; FR-POL-01, FR-POL-02,
// FR-POL-03, FR-POL-05).
func TestSharedEvaluationSuite(t *testing.T) {
	subs, cases := loadSharedSuite(t)
	if len(cases) < 80 {
		t.Fatalf("shared suite has only %d cases", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			var doc *Document
			if string(tc.Policy) != "null" {
				d, err := Parse(tc.Policy)
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				doc = d
			}
			res := Evaluate(doc, subs, tc.Context.input(t))
			wantAllow := tc.Expected.Decision == "allow"
			if res.Allowed != wantAllow {
				t.Errorf("allowed = %v, want %v (reason %q, err %v)", res.Allowed, wantAllow, res.Reason, res.Err)
			}
			wantReason := ""
			if tc.Expected.Reason != nil {
				wantReason = *tc.Expected.Reason
			}
			if wantReason == ReasonPolicyDenied && suiteSecondFactorPending[tc.Name] {
				// Section 4.2 refines these cases (FR-IDN-04); see
				// suiteSecondFactorPending.
				wantReason = ReasonSecondFactorRequired
			}
			if res.Reason != wantReason {
				t.Errorf("reason = %q, want %q (err %v)", res.Reason, wantReason, res.Err)
			}
			if tc.Expected.Root == nil {
				if res.Evaluated {
					t.Errorf("root evaluated to %v, want not evaluated", res.Root)
				}
			} else if !res.Evaluated || res.Root.String() != *tc.Expected.Root {
				t.Errorf("root = %v (evaluated %v), want %s", res.Root, res.Evaluated, *tc.Expected.Root)
			}
			want := tc.Expected.WebhookCalls
			if want == nil {
				want = []string{}
			}
			got := res.WebhookCalls
			if got == nil {
				got = []string{}
			}
			if !slices.Equal(got, want) {
				t.Errorf("webhook calls = %v, want %v", got, want)
			}
		})
	}
}
