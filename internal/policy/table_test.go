package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// IDs used by the WS3 table. They follow the UUIDv7 pattern of ADR-0005.
const (
	idpA   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0a01"
	idpB   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0a02"
	subOK  = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0b01" // true for alice
	subNo  = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0b02" // false for alice
	subPen = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0b03" // pending (webhook)
	subRef = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0b04" // references subOK
	subCyA = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0b05" // cycle A -> B -> A
	subCyB = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0b06"
	subDis = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0b07" // disabled: absent from the resolver
	subDp4 = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0b08" // root at depth 1, rule at depth 4
	subMis = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0bff" // missing
	whA    = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0c01"
	whB    = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0c02"
)

// Leaf shorthands for alice (idpA, subject "alice", groups ops and dev).
const (
	uT  = `{"rule":"user","idp":"` + idpA + `","in":["alice"]}`
	uF  = `{"rule":"user","idp":"` + idpA + `","in":["bob"]}`
	gT  = `{"rule":"group","idp":"` + idpA + `","in":["ops"]}`
	gF  = `{"rule":"group","idp":"` + idpA + `","in":["finance"]}`
	wP  = `{"rule":"webhook","endpoint":"` + whA + `"}`
	wP2 = `{"rule":"webhook","endpoint":"` + whB + `"}`
)

func all(xs ...string) string   { return `{"all":[` + strings.Join(xs, ",") + `]}` }
func anyOf(xs ...string) string { return `{"any":[` + strings.Join(xs, ",") + `]}` }
func not(x string) string       { return `{"not":` + x + `}` }
func ref(id string) string      { return `{"ref":"` + id + `"}` }
func doc(root string) string    { return `{"schema":"zeroray.policy/v1","root":` + root + `}` }

// nest wraps leaf in n levels of single-child all nodes.
func nest(n int, leaf string) string {
	for range n {
		leaf = all(leaf)
	}
	return leaf
}

func tableResolver(t testing.TB) MapResolver {
	t.Helper()
	m := MapResolver{}
	for id, root := range map[string]string{
		subOK:  gT,
		subNo:  gF,
		subPen: wP,
		subRef: all(uT, ref(subOK)),
		subCyA: ref(subCyB),
		subCyB: all(gT, ref(subCyA)),
		subDp4: nest(3, uT),
	} {
		d, err := Parse([]byte(doc(root)))
		if err != nil {
			t.Fatalf("sub-policy %s: %v", id, err)
		}
		m[id] = d
	}
	return m
}

func alice() Input {
	return Input{
		Time:    time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC),
		Subject: Subject{IDP: idpA, Subject: "alice", Groups: []string{"ops", "dev"}, AMR: []string{"pwd", "otp"}},
		Client:  Client{IP: netip.MustParseAddr("198.51.100.23")},
	}
}

type tcase struct {
	name   string
	reqs   string // requirement IDs the case covers
	root   string // policy root; empty for no policy
	tz     string // document time zone; empty for UTC
	in     func(*Input)
	want   string // true, false, pending or "-" (not evaluated)
	reason string
	calls  []string
}

// wsTable is the WS3 table-driven suite: user, group and webhook rules, all,
// any, not, ref, the structural rules and the pending semantics of section
// 7.4, plus ruleTable for the other eight rule types. It is the 200-case
// suite of the WS3 acceptance criteria; the shared IF-9 table
// (TestSharedEvaluationSuite) runs in addition.
func wsTable() []tcase {
	var cs []tcase
	add := func(c tcase) { cs = append(cs, c) }
	in := func(f func(*Input)) func(*Input) { return f }

	// user rule (FR-POL-02)
	add(tcase{name: "user/listed", reqs: "FR-POL-02", root: uT, want: "true"})
	add(tcase{name: "user/not listed", reqs: "FR-POL-02", root: uF, want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "user/one of several", reqs: "FR-POL-02", root: `{"rule":"user","idp":"` + idpA + `","in":["bob","alice","carol"]}`, want: "true"})
	add(tcase{name: "user/other idp same subject", reqs: "FR-POL-02", root: uT, in: in(func(i *Input) { i.Subject.IDP = idpB }), want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "user/rule for other idp", reqs: "FR-POL-02", root: `{"rule":"user","idp":"` + idpB + `","in":["alice"]}`, want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "user/case sensitive subject", reqs: "FR-POL-02", root: `{"rule":"user","idp":"` + idpA + `","in":["Alice"]}`, want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "user/empty subject", reqs: "FR-POL-02", root: uT, in: in(func(i *Input) { i.Subject.Subject = "" }), want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "user/group name is not a subject", reqs: "FR-POL-02", root: `{"rule":"user","idp":"` + idpA + `","in":["ops"]}`, want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "user/no groups needed", reqs: "FR-POL-02", root: uT, in: in(func(i *Input) { i.Subject.Groups = nil }), want: "true"})
	add(tcase{name: "user/with label", reqs: "FR-POL-02", root: `{"rule":"user","idp":"` + idpA + `","in":["alice"],"label":"Alice"}`, want: "true"})

	// group rule (FR-POL-02)
	add(tcase{name: "group/member", reqs: "FR-POL-02", root: gT, want: "true"})
	add(tcase{name: "group/second group", reqs: "FR-POL-02", root: `{"rule":"group","idp":"` + idpA + `","in":["dev"]}`, want: "true"})
	add(tcase{name: "group/any listed", reqs: "FR-POL-02", root: `{"rule":"group","idp":"` + idpA + `","in":["finance","dev"]}`, want: "true"})
	add(tcase{name: "group/not member", reqs: "FR-POL-02", root: gF, want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "group/no groups", reqs: "FR-POL-02", root: gT, in: in(func(i *Input) { i.Subject.Groups = nil }), want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "group/empty groups", reqs: "FR-POL-02", root: gT, in: in(func(i *Input) { i.Subject.Groups = []string{} }), want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "group/other idp", reqs: "FR-POL-02", root: gT, in: in(func(i *Input) { i.Subject.IDP = idpB }), want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "group/rule for other idp", reqs: "FR-POL-02", root: `{"rule":"group","idp":"` + idpB + `","in":["ops"]}`, want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "group/case sensitive", reqs: "FR-POL-02", root: `{"rule":"group","idp":"` + idpA + `","in":["OPS"]}`, want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "group/subject is not a group", reqs: "FR-POL-02", root: `{"rule":"group","idp":"` + idpA + `","in":["alice"]}`, want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "group/many groups", reqs: "FR-POL-02", root: gT, in: in(func(i *Input) {
		for k := range 500 {
			i.Subject.Groups = append(i.Subject.Groups, fmt.Sprintf("g%d", k))
		}
	}), want: "true"})

	// all (FR-POL-03): every combination of two and three definite children.
	for _, c := range []struct {
		kids []string
		want string
	}{
		{[]string{uT}, "true"}, {[]string{uF}, "false"},
		{[]string{uT, gT}, "true"}, {[]string{uT, gF}, "false"}, {[]string{uF, gT}, "false"}, {[]string{uF, gF}, "false"},
		{[]string{uT, gT, uT}, "true"}, {[]string{uT, gT, gF}, "false"}, {[]string{gF, uT, gT}, "false"},
	} {
		r := ""
		if c.want == "false" {
			r = ReasonPolicyDenied
		}
		add(tcase{name: "all/" + strings.Join(names(c.kids), ","), reqs: "FR-POL-03", root: all(c.kids...), want: c.want, reason: r})
	}
	// any (FR-POL-03)
	for _, c := range []struct {
		kids []string
		want string
	}{
		{[]string{uT}, "true"}, {[]string{uF}, "false"},
		{[]string{uT, gT}, "true"}, {[]string{uT, gF}, "true"}, {[]string{uF, gT}, "true"}, {[]string{uF, gF}, "false"},
		{[]string{uF, gF, uT}, "true"}, {[]string{uF, gF, uF}, "false"},
	} {
		r := ""
		if c.want == "false" {
			r = ReasonPolicyDenied
		}
		add(tcase{name: "any/" + strings.Join(names(c.kids), ","), reqs: "FR-POL-03", root: anyOf(c.kids...), want: c.want, reason: r})
	}
	// not (FR-POL-03)
	add(tcase{name: "not/true", reqs: "FR-POL-03", root: not(uT), want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "not/false", reqs: "FR-POL-03", root: not(uF), want: "true"})
	add(tcase{name: "not/not true", reqs: "FR-POL-03", root: not(not(uT)), want: "true"})
	add(tcase{name: "not/not false", reqs: "FR-POL-03", root: not(not(uF)), want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "not/all", reqs: "FR-POL-03", root: not(all(uT, gF)), want: "true"})
	add(tcase{name: "not/any", reqs: "FR-POL-03", root: not(anyOf(uF, gT)), want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "not/group excludes contractors", reqs: "FR-POL-03", root: all(gT, not(`{"rule":"group","idp":"`+idpA+`","in":["contractors"]}`)), want: "true"})
	add(tcase{name: "not/group excludes member", reqs: "FR-POL-03", root: all(gT, not(`{"rule":"group","idp":"`+idpA+`","in":["dev"]}`)), want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "de morgan/not all = any not", reqs: "FR-POL-03", root: anyOf(not(uT), not(gF)), want: "true"})
	add(tcase{name: "de morgan/not any = all not", reqs: "FR-POL-03", root: all(not(uF), not(gF)), want: "true"})

	// pending semantics (section 7.4 items 1, 2, 4; FR-POL-05)
	pending := func(name, root, want string, calls ...string) {
		r := map[string]string{"true": "", "false": ReasonPolicyDenied, "pending": ReasonPending}[want]
		if calls == nil {
			calls = []string{}
		}
		add(tcase{name: "pending/" + name, reqs: "FR-POL-05", root: root, want: want, reason: r, calls: calls})
	}
	pending("leaf", wP, "pending", whA)
	pending("all true pending", all(uT, wP), "pending", whA)
	pending("all false pending", all(uF, wP), "false")
	pending("all pending false", all(wP, uF), "false")
	pending("all pending pending", all(wP, wP2), "pending", whA, whB)
	pending("any true pending", anyOf(uT, wP), "true")
	pending("any false pending", anyOf(uF, wP), "pending", whA)
	pending("any pending true", anyOf(wP, gT), "true")
	pending("any pending pending", anyOf(wP, wP2), "pending", whA, whB)
	pending("not pending", not(wP), "pending", whA)
	pending("not not pending", not(not(wP)), "pending", whA)
	pending("all of any pending", all(uT, anyOf(uF, wP)), "pending", whA)
	pending("any of all pending", anyOf(uF, all(gT, wP)), "pending", whA)
	pending("any of all false pending", anyOf(uF, all(gF, wP)), "false")
	pending("not of any true pending", not(anyOf(uT, wP)), "false")
	pending("not of all false pending", not(all(uF, wP)), "true")
	pending("same endpoint twice", all(wP, anyOf(uF, wP)), "pending", whA)
	pending("on_pending allow", `{"rule":"webhook","endpoint":"`+whA+`","on_pending":"allow"}`, "true", whA)
	pending("on_pending deny", `{"rule":"webhook","endpoint":"`+whA+`","on_pending":"deny"}`, "false", whA)
	pending("on_pending deny under not", not(`{"rule":"webhook","endpoint":"`+whA+`","on_pending":"deny"}`), "true", whA)
	pending("explicit pending", `{"rule":"webhook","endpoint":"`+whA+`","on_pending":"pending"}`, "pending", whA)
	pending("one relevant of two", all(anyOf(uT, wP), wP2), "pending", whB)
	pending("both irrelevant", anyOf(gT, all(wP, wP2)), "true")
	pending("ref to pending sub-policy", all(uT, ref(subPen)), "pending", whA)
	pending("ref pending skipped by false", all(uF, ref(subPen)), "false")

	verdict := func(name, root string, w map[string]Verdict, want string, calls ...string) {
		r := map[string]string{"true": "", "false": ReasonPolicyDenied, "pending": ReasonPending}[want]
		if calls == nil {
			calls = []string{}
		}
		add(tcase{name: "verdict/" + name, reqs: "FR-POL-05", root: root, in: in(func(i *Input) { i.Webhooks = w }), want: want, reason: r, calls: calls})
	}
	verdict("allow", wP, map[string]Verdict{whA: VerdictAllow}, "true")
	verdict("deny", wP, map[string]Verdict{whA: VerdictDeny}, "false")
	verdict("error default deny", wP, map[string]Verdict{whA: VerdictError}, "false")
	verdict("error on_error allow", `{"rule":"webhook","endpoint":"`+whA+`","on_error":"allow"}`, map[string]Verdict{whA: VerdictError}, "true")
	verdict("explicit none", wP, map[string]Verdict{whA: VerdictNone}, "pending", whA)
	verdict("deny ends all", all(wP, wP2), map[string]Verdict{whA: VerdictDeny}, "false")
	verdict("allow needs second", all(wP, wP2), map[string]Verdict{whA: VerdictAllow}, "pending", whB)
	verdict("allow ends any", anyOf(wP, wP2), map[string]Verdict{whA: VerdictAllow}, "true")
	verdict("deny needs second in any", anyOf(wP, wP2), map[string]Verdict{whA: VerdictDeny}, "pending", whB)
	verdict("error ends all", all(wP, wP2), map[string]Verdict{whA: VerdictError}, "false")
	verdict("other endpoint cached", wP, map[string]Verdict{whB: VerdictAllow}, "pending", whA)
	verdict("not deny", not(wP), map[string]Verdict{whA: VerdictDeny}, "true")

	// ref (FR-POL-03) and structural rules (section 7.4 item 5, FR-POL-01)
	add(tcase{name: "ref/true", reqs: "FR-POL-03", root: ref(subOK), want: "true"})
	add(tcase{name: "ref/false", reqs: "FR-POL-03", root: ref(subNo), want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "ref/in all", reqs: "FR-POL-03", root: all(uT, ref(subOK)), want: "true"})
	add(tcase{name: "ref/negated", reqs: "FR-POL-03", root: not(ref(subNo)), want: "true"})
	add(tcase{name: "ref/nested ref", reqs: "FR-POL-03", root: ref(subRef), want: "true"})
	add(tcase{name: "ref/same sub-policy twice", reqs: "FR-POL-03", root: all(ref(subOK), anyOf(uF, ref(subOK))), want: "true"})
	add(tcase{name: "ref/diamond", reqs: "FR-POL-03", root: all(ref(subRef), ref(subOK)), want: "true"})
	add(tcase{name: "ref/missing", reqs: "FR-POL-01", root: ref(subMis), want: "-", reason: ReasonPolicyInvalid})
	add(tcase{name: "ref/missing under short-circuit", reqs: "FR-POL-01", root: anyOf(uT, ref(subMis)), want: "-", reason: ReasonPolicyInvalid})
	add(tcase{name: "ref/missing under not", reqs: "FR-POL-01", root: not(ref(subMis)), want: "-", reason: ReasonPolicyInvalid})
	add(tcase{name: "ref/disabled", reqs: "FR-POL-01", root: ref(subDis), want: "-", reason: ReasonPolicyInvalid})
	add(tcase{name: "ref/cycle", reqs: "FR-POL-01", root: ref(subCyA), want: "-", reason: ReasonPolicyInvalid})
	add(tcase{name: "ref/cycle entered from B", reqs: "FR-POL-01", root: all(uT, ref(subCyB)), want: "-", reason: ReasonPolicyInvalid})
	add(tcase{name: "ref/cycle behind false", reqs: "FR-POL-01", root: all(uF, ref(subCyA)), want: "-", reason: ReasonPolicyInvalid})
	add(tcase{name: "no policy", reqs: "FR-POL-01", want: "-", reason: ReasonNoPolicy})

	// depth (section 7.4 item 5)
	for d := 1; d <= 10; d++ {
		c := tcase{name: fmt.Sprintf("depth/%d", d), reqs: "FR-POL-01", root: nest(d-1, uT), want: "true"}
		if d > MaxDepth {
			c.want, c.reason = "-", ReasonPolicyInvalid
		}
		add(c)
	}
	// subDp4 has its rule at depth 4 of its own document; a ref at depth d
	// puts that rule at depth d + 4.
	for d := 1; d <= 6; d++ {
		c := tcase{name: fmt.Sprintf("depth/through ref at %d", d), reqs: "FR-POL-01", root: nest(d-1, ref(subDp4)), want: "true"}
		if d+4 > MaxDepth {
			c.want, c.reason = "-", ReasonPolicyInvalid
		}
		add(c)
	}
	add(tcase{name: "depth/not counts", reqs: "FR-POL-01", root: nest(4, not(not(not(not(uF))))), want: "-", reason: ReasonPolicyInvalid})
	add(tcase{name: "depth/not at limit", reqs: "FR-POL-01", root: nest(4, not(not(not(uF)))), want: "true"})

	// Composite policies close to real use.
	add(tcase{name: "composite/ops or named users", reqs: "FR-POL-03", root: anyOf(gT, `{"rule":"user","idp":"`+idpA+`","in":["bob"]}`), want: "true"})
	add(tcase{name: "composite/bob not ops", reqs: "FR-POL-03", root: anyOf(gT, `{"rule":"user","idp":"`+idpA+`","in":["bob"]}`), in: in(func(i *Input) { i.Subject.Subject = "bob"; i.Subject.Groups = nil }), want: "true"})
	add(tcase{name: "composite/carol neither", reqs: "FR-POL-03", root: anyOf(gT, `{"rule":"user","idp":"`+idpA+`","in":["bob"]}`), in: in(func(i *Input) { i.Subject.Subject = "carol"; i.Subject.Groups = []string{"finance"} }), want: "false", reason: ReasonPolicyDenied})
	add(tcase{name: "composite/two idps", reqs: "FR-POL-03", root: anyOf(gT, `{"rule":"group","idp":"`+idpB+`","in":["ops"]}`), in: in(func(i *Input) { i.Subject.IDP = idpB }), want: "true"})
	add(tcase{name: "composite/sub-policy and exclusion", reqs: "FR-POL-03", root: all(ref(subOK), not(uF)), want: "true"})
	return append(cs, ruleTable()...)
}

func names(kids []string) []string {
	out := make([]string, len(kids))
	for i, k := range kids {
		out[i] = map[string]string{uT: "uT", uF: "uF", gT: "gT", gF: "gF"}[k]
	}
	return out
}

// TestWS3Table runs the WS3 table (FR-POL-01, FR-POL-02, FR-POL-03,
// FR-POL-05): at least 200 cases covering all eleven version 1 rule types,
// the three operators and the pending semantics. temporary_access (priority
// L) also has its own suite in temporary_access_test.go.
func TestWS3Table(t *testing.T) {
	subs := tableResolver(t)
	cases := wsTable()
	if len(cases) < 200 {
		t.Fatalf("WS3 suite has %d cases, want at least 200", len(cases))
	}
	covered := map[string]bool{}
	seen := map[string]bool{}
	for _, tc := range cases {
		if seen[tc.name] {
			t.Fatalf("duplicate case name %q", tc.name)
		}
		seen[tc.name] = true
		if tc.root == "" {
			continue
		}
		d, err := Parse([]byte(doc(tc.root)))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		for _, r := range d.Rules() {
			covered[r] = true
		}
	}
	for _, r := range RuleTypes {
		if !covered[r] {
			t.Errorf("no case covers rule type %s", r)
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := alice()
			if tc.in != nil {
				tc.in(&in)
			}
			var d *Document
			if tc.root != "" {
				var err error
				raw := doc(tc.root)
				if tc.tz != "" {
					raw = `{"schema":"zeroray.policy/v1","timezone":"` + tc.tz + `","root":` + tc.root + `}`
				}
				if d, err = Parse([]byte(raw)); err != nil {
					t.Fatalf("parse: %v", err)
				}
			}
			res := Evaluate(d, subs, in)
			if tc.want == "-" {
				if res.Evaluated || res.Allowed {
					t.Fatalf("evaluated = %v, allowed = %v; want not evaluated", res.Evaluated, res.Allowed)
				}
				if tc.reason == ReasonPolicyInvalid && !errors.Is(res.Err, ErrInvalid) {
					t.Errorf("err = %v, want ErrInvalid", res.Err)
				}
			} else if !res.Evaluated || res.Root.String() != tc.want {
				t.Fatalf("root = %v (evaluated %v, err %v), want %s", res.Root, res.Evaluated, res.Err, tc.want)
			}
			if res.Allowed != (tc.want == "true") {
				t.Errorf("allowed = %v", res.Allowed)
			}
			if res.Reason != tc.reason {
				t.Errorf("reason = %q, want %q", res.Reason, tc.reason)
			}
			if tc.calls != nil && strings.Join(res.WebhookCalls, ",") != strings.Join(tc.calls, ",") {
				t.Errorf("webhook calls = %v, want %v", res.WebhookCalls, tc.calls)
			}
			if tc.calls == nil && len(res.WebhookCalls) != 0 {
				t.Errorf("unexpected webhook calls %v", res.WebhookCalls)
			}
		})
	}
}
