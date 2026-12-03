package api

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	_ "time/tzdata" // policy time zones must resolve on hosts without tzdata
)

// This file checks the shared IF-9 evaluation table
// api/spec/testdata/policy-evaluation.json. Every policy and sub-policy in it
// must validate against api/schema/policy.json, and a small test-only oracle
// that follows api/spec/policy-evaluation.md must reach every expected
// result. The oracle exists only to keep the table consistent with the
// written rules; the policy engine itself is WS3's (internal/policy).

const policyTablePath = "spec/testdata/policy-evaluation.json"

type polContext struct {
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

type polExpected struct {
	Root         *string  `json:"root"`
	Decision     string   `json:"decision"`
	Reason       *string  `json:"reason"`
	WebhookCalls []string `json:"webhook_calls"`
}

type polCase struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Policy      json.RawMessage `json:"policy"`
	Context     polContext      `json:"context"`
	Expected    polExpected     `json:"expected"`
}

type polTable struct {
	Subpolicies map[string]json.RawMessage `json:"subpolicies"`
	Cases       []polCase                  `json:"cases"`
}

type polDoc struct {
	Timezone string  `json:"timezone"`
	Root     polNode `json:"root"`
}

type polNode struct {
	All  []polNode `json:"all"`
	Any  []polNode `json:"any"`
	Not  *polNode  `json:"not"`
	Ref  string    `json:"ref"`
	Rule string    `json:"rule"`

	IDP       string         `json:"idp"`
	In        []string       `json:"in"`
	Min       map[string]int `json:"min"`
	From      string         `json:"from"`
	To        string         `json:"to"`
	Days      []string       `json:"days"`
	Methods   []string       `json:"methods"`
	ACR       []string       `json:"acr"`
	Endpoint  string         `json:"endpoint"`
	OnPending string         `json:"on_pending"`
	OnError   string         `json:"on_error"`
}

// Three-valued results.
type polValue int

const (
	polFalse polValue = iota
	polTrue
	polPending
)

func (v polValue) String() string { return [...]string{"false", "true", "pending"}[v] }

func polBool(b bool) polValue {
	if b {
		return polTrue
	}
	return polFalse
}

// polExpanded is a node with references resolved and the time zone of the
// document it was written in.
type polExpanded struct {
	node     *polNode
	loc      *time.Location
	children []*polExpanded
	path     string
}

type polOracle struct {
	subs map[string]polDoc
}

func polLoadLoc(tz string) (*time.Location, error) {
	if tz == "" {
		tz = "UTC"
	}
	return time.LoadLocation(tz)
}

// expand resolves references and enforces the structural rules of section 5
// of policy-evaluation.md: missing references, cycles and depth above 8.
func (o *polOracle) expand(n *polNode, loc *time.Location, depth int, stack []string, path string) (*polExpanded, error) {
	if depth > 8 {
		return nil, fmt.Errorf("depth %d at %s", depth, path)
	}
	e := &polExpanded{node: n, loc: loc, path: path}
	switch {
	case n.All != nil || n.Any != nil:
		kids, kind := n.All, "all"
		if n.Any != nil {
			kids, kind = n.Any, "any"
		}
		for i := range kids {
			c, err := o.expand(&kids[i], loc, depth+1, stack, path+"/"+kind+"/"+strconv.Itoa(i))
			if err != nil {
				return nil, err
			}
			e.children = append(e.children, c)
		}
	case n.Not != nil:
		c, err := o.expand(n.Not, loc, depth+1, stack, path+"/not")
		if err != nil {
			return nil, err
		}
		e.children = []*polExpanded{c}
	case n.Ref != "":
		if slices.Contains(stack, n.Ref) {
			return nil, fmt.Errorf("cycle through %s", n.Ref)
		}
		sub, ok := o.subs[n.Ref]
		if !ok {
			return nil, fmt.Errorf("missing sub-policy %s", n.Ref)
		}
		subLoc, err := polLoadLoc(sub.Timezone)
		if err != nil {
			return nil, err
		}
		c, err := o.expand(&sub.Root, subLoc, depth+1, append(slices.Clone(stack), n.Ref), path+"/ref:"+n.Ref)
		if err != nil {
			return nil, err
		}
		e.children = []*polExpanded{c}
	}
	return e, nil
}

var polWeekdays = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

func polHHMM(s string) int {
	h, _ := strconv.Atoi(s[:2])
	m, _ := strconv.Atoi(s[3:])
	return h*60 + m
}

// rule evaluates a non-webhook rule.
func polRule(n *polNode, loc *time.Location, c *polContext, now time.Time) polValue {
	switch n.Rule {
	case "user":
		return polBool(n.IDP == c.User.IDP && slices.Contains(n.In, c.User.Subject))
	case "group":
		if n.IDP != c.User.IDP {
			return polFalse
		}
		for _, g := range c.User.Groups {
			if slices.Contains(n.In, g) {
				return polTrue
			}
		}
		return polFalse
	case "browser":
		return polBool(c.Client.Browser != nil && slices.Contains(n.In, c.Client.Browser.Family))
	case "browser_min_version":
		if c.Client.Browser == nil {
			return polFalse
		}
		m, ok := n.Min[c.Client.Browser.Family]
		return polBool(ok && c.Client.Browser.Major >= m)
	case "os":
		return polBool(c.Client.OS != nil && slices.Contains(n.In, *c.Client.OS))
	case "date_range":
		d := now.In(loc).Format("2006-01-02")
		return polBool(d >= n.From && d <= n.To)
	case "time_period":
		lt := now.In(loc)
		mins := lt.Hour()*60 + lt.Minute()
		day := polWeekdays[lt.Weekday()]
		prev := polWeekdays[(int(lt.Weekday())+6)%7]
		from, to := polHHMM(n.From), polHHMM(n.To)
		today, yesterday := slices.Contains(n.Days, day), slices.Contains(n.Days, prev)
		switch {
		case from < to:
			return polBool(today && mins >= from && mins < to)
		case from > to:
			return polBool((today && mins >= from) || (yesterday && mins < to))
		default:
			return polBool((today && mins >= from) || (yesterday && mins < from))
		}
	case "country":
		return polBool(c.Client.Country != nil && slices.Contains(n.In, *c.Client.Country))
	case "ip_range":
		ip, err := netip.ParseAddr(c.Client.IP)
		if err != nil {
			return polFalse
		}
		ip = ip.Unmap()
		for _, r := range n.In {
			if p, err := netip.ParsePrefix(r); err == nil && p.Contains(ip) {
				return polTrue
			}
		}
		return polFalse
	case "mfa":
		for _, a := range c.User.AMR {
			if slices.Contains(n.Methods, a) {
				return polTrue
			}
		}
		return polBool(c.User.ACR != nil && slices.Contains(n.ACR, *c.User.ACR))
	}
	panic("unknown rule " + n.Rule)
}

// eval evaluates the tree; assign holds values for webhook leaves without a
// cached verdict, by path.
func polEval(e *polExpanded, c *polContext, now time.Time, assign map[string]polValue) polValue {
	n := e.node
	switch {
	case n.All != nil:
		res := polTrue
		for _, k := range e.children {
			switch polEval(k, c, now, assign) {
			case polFalse:
				return polFalse
			case polPending:
				res = polPending
			}
		}
		return res
	case n.Any != nil:
		res := polFalse
		for _, k := range e.children {
			switch polEval(k, c, now, assign) {
			case polTrue:
				return polTrue
			case polPending:
				res = polPending
			}
		}
		return res
	case n.Not != nil:
		switch v := polEval(e.children[0], c, now, assign); v {
		case polTrue:
			return polFalse
		case polFalse:
			return polTrue
		default:
			return v
		}
	case n.Ref != "":
		return polEval(e.children[0], c, now, assign)
	case n.Rule == "webhook":
		switch c.Webhooks[n.Endpoint] {
		case "allow":
			return polTrue
		case "deny":
			return polFalse
		case "error":
			return polBool(n.OnError == "allow")
		default:
			return assign[e.path]
		}
	default:
		return polRule(n, e.loc, c, now)
	}
}

func polUncachedWebhooks(e *polExpanded, c *polContext, out *[]*polExpanded) {
	if e.node.Rule == "webhook" {
		switch c.Webhooks[e.node.Endpoint] {
		case "allow", "deny", "error":
		default:
			*out = append(*out, e)
		}
	}
	for _, k := range e.children {
		polUncachedWebhooks(k, c, out)
	}
}

func polOnPending(n *polNode) polValue {
	switch n.OnPending {
	case "allow":
		return polTrue
	case "deny":
		return polFalse
	default:
		return polPending
	}
}

// decide returns the root value and the endpoints whose calls are started.
// A call is started for an uncached webhook leaf only if some assignment of
// the other uncached leaves makes the root depend on it.
func polDecide(root *polExpanded, c *polContext, now time.Time) (polValue, []string) {
	var leaves []*polExpanded
	polUncachedWebhooks(root, c, &leaves)
	n := len(leaves)
	total := 1
	for range n {
		total *= 3
	}
	results := make([]polValue, total)
	vals := func(idx int) map[string]polValue {
		m := map[string]polValue{}
		for _, l := range leaves {
			m[l.path] = polValue(idx % 3)
			idx /= 3
		}
		return m
	}
	for i := range total {
		results[i] = polEval(root, c, now, vals(i))
	}
	callSet := map[string]bool{}
	pow := 1
	for _, l := range leaves {
		for i := range total {
			digit := (i / pow) % 3
			for d := 0; d < 3; d++ {
				j := i + (d-digit)*pow
				if results[j] != results[i] {
					callSet[l.node.Endpoint] = true
				}
			}
		}
		pow *= 3
	}
	final := map[string]polValue{}
	for _, l := range leaves {
		final[l.path] = polOnPending(l.node)
	}
	calls := []string{}
	for k := range callSet {
		calls = append(calls, k)
	}
	sort.Strings(calls)
	return polEval(root, c, now, final), calls
}

// polFinalAssign is the assignment of section 3 item 4: every webhook leaf
// without a cached verdict takes its on_pending value.
func polFinalAssign(root *polExpanded, c *polContext) map[string]polValue {
	var leaves []*polExpanded
	polUncachedWebhooks(root, c, &leaves)
	final := map[string]polValue{}
	for _, l := range leaves {
		final[l.path] = polOnPending(l.node)
	}
	return final
}

// polCounterfactual computes the counterfactual root of section 4.2 of
// policy-evaluation.md (FR-IDN-04) on the expanded tree: every mfa
// occurrence with positive polarity and value false is taken as true and
// reported through flipped; every other rule keeps its value, webhooks the
// value the decision used (assign). It evaluates every node, so the result
// cannot depend on short-circuiting.
func polCounterfactual(e *polExpanded, c *polContext, now time.Time, assign map[string]polValue, positive bool, flipped *bool) polValue {
	n := e.node
	switch {
	case n.All != nil, n.Any != nil:
		vals := make([]polValue, len(e.children))
		for i, k := range e.children {
			vals[i] = polCounterfactual(k, c, now, assign, positive, flipped)
		}
		absorbing, neutral := polFalse, polTrue
		if n.Any != nil {
			absorbing, neutral = polTrue, polFalse
		}
		res := neutral
		for _, v := range vals {
			switch v {
			case absorbing:
				return absorbing
			case polPending:
				res = polPending
			}
		}
		return res
	case n.Not != nil:
		switch v := polCounterfactual(e.children[0], c, now, assign, !positive, flipped); v {
		case polTrue:
			return polFalse
		case polFalse:
			return polTrue
		default:
			return v
		}
	case n.Ref != "":
		return polCounterfactual(e.children[0], c, now, assign, positive, flipped)
	case n.Rule == "mfa":
		v := polRule(n, e.loc, c, now)
		if positive && v == polFalse {
			*flipped = true
			return polTrue
		}
		return v
	default:
		// Webhooks read assign exactly as in the decision; other rules are
		// pure.
		return polEval(e, c, now, assign)
	}
}

// polDenyReason refines policy_denied for a false root (section 4.2).
func polDenyReason(root *polExpanded, c *polContext, now time.Time) string {
	flipped := false
	cf := polCounterfactual(root, c, now, polFinalAssign(root, c), true, &flipped)
	if flipped && cf != polFalse {
		return "second_factor_required"
	}
	return "policy_denied"
}

// TestPolicyEvaluationTable validates the shared WS3 suite (FR-POL-01,
// FR-POL-02, FR-POL-03, FR-POL-05, and FR-IDN-04 for the
// second_factor_required reason of section 4.2): every policy validates
// against the IF-9 schema and the oracle reaches every expected result.
func TestPolicyEvaluationTable(t *testing.T) {
	schema, err := compileSchema("schema/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(policyTablePath)
	if err != nil {
		t.Fatal(err)
	}
	var table polTable
	if err := json.Unmarshal(data, &table); err != nil {
		t.Fatal(err)
	}
	validate := func(name string, raw json.RawMessage) {
		p := t.TempDir() + "/policy.json"
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := validateInstance(schema, p); err != nil {
			t.Errorf("%s: policy does not validate: %v", name, err)
		}
	}
	o := &polOracle{subs: map[string]polDoc{}}
	for id, raw := range table.Subpolicies {
		validate("subpolicy "+id, raw)
		var d polDoc
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		o.subs[id] = d
	}
	if len(table.Cases) < 50 {
		t.Errorf("table has %d cases, want at least 50", len(table.Cases))
	}
	rulesSeen := map[string]bool{}
	names := map[string]bool{}
	for _, tc := range table.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			if names[tc.Name] {
				t.Fatalf("duplicate case name")
			}
			names[tc.Name] = true
			if strings.Contains(string(tc.Policy), `"rule"`) {
				var probe map[string]any
				_ = json.Unmarshal(tc.Policy, &probe)
				polCollectRules(probe, rulesSeen)
			}
			now, err := time.Parse(time.RFC3339, tc.Context.Time)
			if err != nil {
				t.Fatal(err)
			}
			var gotRoot *string
			var gotDecision, gotReason string
			calls := []string{}
			if string(tc.Policy) == "null" {
				gotDecision, gotReason = "deny", "no_policy"
			} else {
				validate(tc.Name, tc.Policy)
				var d polDoc
				if err := json.Unmarshal(tc.Policy, &d); err != nil {
					t.Fatal(err)
				}
				loc, err := polLoadLoc(d.Timezone)
				if err != nil {
					t.Fatal(err)
				}
				root, err := o.expand(&d.Root, loc, 1, nil, "/root")
				if err != nil {
					gotDecision, gotReason = "deny", "policy_invalid"
				} else {
					v, c := polDecide(root, &tc.Context, now)
					calls = c
					s := v.String()
					gotRoot = &s
					switch v {
					case polTrue:
						gotDecision = "allow"
					case polFalse:
						gotDecision, gotReason = "deny", polDenyReason(root, &tc.Context, now)
					default:
						gotDecision, gotReason = "deny", "pending"
					}
				}
			}
			exp := tc.Expected
			if (exp.Root == nil) != (gotRoot == nil) || (exp.Root != nil && *exp.Root != *gotRoot) {
				t.Errorf("root %v, want %v", polDeref(gotRoot), polDeref(exp.Root))
			}
			wantReason := ""
			if exp.Reason != nil {
				wantReason = *exp.Reason
			}
			if exp.Decision != gotDecision || wantReason != gotReason {
				t.Errorf("decision %s/%s, want %s/%s", gotDecision, gotReason, exp.Decision, polDeref(exp.Reason))
			}
			if !slices.Equal(exp.WebhookCalls, calls) {
				t.Errorf("webhook calls %v, want %v", calls, exp.WebhookCalls)
			}
		})
	}
	// Section 4.2 names these cases; they must record the refined reason.
	for _, tc := range table.Cases {
		switch tc.Name {
		case "mfa_method_absent", "mfa_no_claims", "spec_example_outside_office_without_mfa":
			if polDeref(tc.Expected.Reason) != "second_factor_required" {
				t.Errorf("%s: reason %s, want second_factor_required (section 4.2)", tc.Name, polDeref(tc.Expected.Reason))
			}
		}
	}
	for _, r := range []string{"user", "group", "browser", "browser_min_version", "os", "date_range", "time_period", "country", "ip_range", "mfa", "webhook"} {
		if !rulesSeen[r] {
			t.Errorf("no case covers rule type %s", r)
		}
	}
}

func polCollectRules(v any, seen map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		if r, ok := x["rule"].(string); ok {
			seen[r] = true
		}
		for _, c := range x {
			polCollectRules(c, seen)
		}
	case []any:
		for _, c := range x {
			polCollectRules(c, seen)
		}
	}
}

func polDeref(s *string) string {
	if s == nil {
		return "<null>"
	}
	return *s
}
