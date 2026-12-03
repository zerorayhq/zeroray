package policy

import (
	"errors"
	"net/netip"
	"slices"
	"sort"
	"time"
)

// Value is a three-valued node result (section 7.4 item 1).
type Value int8

// Node values.
const (
	False Value = iota
	True
	Pending
)

// String returns true, false or pending, as in traces.
func (v Value) String() string {
	switch v {
	case True:
		return "true"
	case Pending:
		return "pending"
	}
	return "false"
}

func boolValue(b bool) Value {
	if b {
		return True
	}
	return False
}

// Reason categories of a decision (api/spec/policy-evaluation.md section 4),
// shared with the Edge API DenyReason and IF-8 details.reason.
const (
	ReasonPolicyDenied        = "policy_denied"
	ReasonPending             = "pending"
	ReasonNoPolicy            = "no_policy"
	ReasonPolicyInvalid       = "policy_invalid"
	ReasonApplicationDisabled = "application_disabled"
	ReasonContextChanged      = "context_changed"
	ReasonError               = "error"
	// ReasonSecondFactorRequired refines policy_denied: the policy denied
	// only because of second-factor (mfa) rules (section 4.2, FR-IDN-04).
	ReasonSecondFactorRequired = "second_factor_required"
)

// Verdict is the webhook verdict cache state for one endpoint (section 2.2).
type Verdict int8

// Verdict cache states.
const (
	VerdictNone  Verdict = iota // no verdict cached; a call may be started
	VerdictAllow                // cached allow
	VerdictDeny                 // cached deny
	VerdictError                // the call failed or timed out
)

func (v Verdict) String() string {
	return [...]string{"none", "allow", "deny", "error"}[v]
}

// Subject is the session user (section 4.1 of policy-evaluation.md).
type Subject struct {
	IDP     string   // identity provider ID of the session
	Subject string   // subject at that identity provider
	Groups  []string // group IDs as the identity provider sends them
	AMR     []string
	ACR     *string // nil when the session has no acr
}

// Browser is a parsed browser.
type Browser struct {
	Family string // chrome, firefox, edge, safari
	Major  int
}

// Client is the enriched client context.
type Client struct {
	IP      netip.Addr // invalid when unknown
	Country string     // ISO 3166-1 alpha-2, empty when unknown
	Browser *Browser   // nil when not recognized
	OS      string     // OS family, empty when not recognized
}

// TemporaryGrant is an approved, unrevoked temporary grant of the user for
// the application being decided (context temporary_grants, section 4.1 of
// policy-evaluation.md, ADR-0069). The engine compares the times; the
// caller selects the grants by user and application.
type TemporaryGrant struct {
	ID        string
	NotBefore time.Time
	NotAfter  time.Time // exclusive
}

// ActiveAt reports whether the grant is active at t: not_before <= t < not_after.
func (g TemporaryGrant) ActiveAt(t time.Time) bool {
	return !t.Before(g.NotBefore) && t.Before(g.NotAfter)
}

// Input is everything a decision depends on besides the documents.
type Input struct {
	Time     time.Time
	Subject  Subject
	Client   Client
	Webhooks map[string]Verdict // by endpoint ID; absent means VerdictNone
	// TemporaryGrants are the user's approved, unrevoked temporary grants
	// for the application (priority L, ADR-0069); nil means none.
	TemporaryGrants []TemporaryGrant
}

// activeGrant returns the active temporary grant with the latest end, or
// nil when no grant is active at the evaluation time.
func (in *Input) activeGrant() *TemporaryGrant {
	var best *TemporaryGrant
	for i := range in.TemporaryGrants {
		g := &in.TemporaryGrants[i]
		if g.ActiveAt(in.Time) && (best == nil || g.NotAfter.After(best.NotAfter)) {
			best = g
		}
	}
	return best
}

// TraceStep is one evaluated node (section 7.4 item 6). Steps are in
// evaluation order, children before their parent; skipped nodes are absent.
type TraceStep struct {
	Path    string `json:"path"`
	Node    string `json:"node"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

// Result is the outcome of evaluating one policy.
type Result struct {
	// Evaluated is false when the policy was not evaluated (no policy or
	// an invalid document set); Root is then meaningless.
	Evaluated bool
	Root      Value
	Allowed   bool
	// Reason is empty on allow, otherwise a Reason* category.
	Reason string
	// DecidingPath is the path of the node that decided the outcome; for an
	// invalid policy it is the offending node.
	DecidingPath string
	Trace        []TraceStep
	// WebhookCalls lists the endpoint IDs whose calls must be started,
	// sorted and without duplicates (section 3 of policy-evaluation.md).
	WebhookCalls []string
	// Err is the structural error for reason policy_invalid.
	Err error

	// Temporary access (priority L, ADR-0069, sections 4.3 and 4.4 of
	// policy-evaluation.md). All zero for a policy without a
	// temporary_access occurrence.

	// RequestableByPolicy reports section 4.3 steps 1 to 3: the user may
	// request time-limited access under this policy in this context.
	RequestableByPolicy bool
	// MaxDurationHours is the longest duration the user may request, or 0
	// (null) when section 4.3 step 1 or 2 fails.
	MaxDurationHours int
	// DependsOnTemporaryGrant reports that the allow holds only because of
	// a temporary grant (section 4.4).
	DependsOnTemporaryGrant bool
	// TemporaryGrant is the active grant the allow depends on: the active
	// grant with the latest end. Nil unless DependsOnTemporaryGrant.
	TemporaryGrant *TemporaryGrant
}

// NoPolicy is the result for an application without a policy (FR-POL-01).
func NoPolicy() Result {
	return Result{Reason: ReasonNoPolicy}
}

// Invalid is the result for a policy that fails Compile or is disabled.
func Invalid(err error) Result {
	r := Result{Reason: ReasonPolicyInvalid, Err: err}
	var ie *InvalidError
	if errors.As(err, &ie) {
		r.DecidingPath = ie.Path
	}
	return r
}

// Evaluate compiles d against r and evaluates it. A nil document is an
// application without policy.
func Evaluate(d *Document, r Resolver, in Input) Result {
	if d == nil {
		return NoPolicy()
	}
	c, err := Compile(d, r)
	if err != nil {
		return Invalid(err)
	}
	return c.Evaluate(in)
}

// MaxRelevanceLeaves bounds the exhaustive relevance search over webhook
// rules without a verdict (3^n evaluations). Above it every such webhook
// is treated as relevant: more calls than strictly needed, never fewer.
const MaxRelevanceLeaves = 8

// Evaluate evaluates the compiled policy.
func (c *Compiled) Evaluate(in Input) Result {
	ev := &evaluator{in: in, memo: map[*cnode]Value{}}

	// Webhook leaves without a verdict, in leaf order.
	var open []*cnode
	if c.webhooks > 0 {
		walk(c.root, func(n *cnode) {
			if n.leaf >= 0 && in.Webhooks[n.n.Endpoint] == VerdictNone {
				open = append(open, n)
			}
		})
	}
	calls := ev.relevant(c.root, open)

	// Final value: every webhook without a verdict takes its on_pending
	// value (section 3 item 4).
	ev.assign = map[*cnode]Value{}
	for _, l := range open {
		ev.assign[l] = onPending(l.n)
	}
	ev.trace = []TraceStep{}
	root, deciding := ev.eval(c.root)
	res := Result{
		Evaluated:    true,
		Root:         root,
		Allowed:      root == True,
		DecidingPath: deciding,
		Trace:        ev.trace,
		WebhookCalls: calls,
	}
	switch root {
	case False:
		res.Reason = ReasonPolicyDenied
		if ev.secondFactorOnly(c.root) {
			res.Reason = ReasonSecondFactorRequired
		}
	case Pending:
		res.Reason = ReasonPending
	}
	if c.temporary > 0 {
		ev.temporaryAccess(c.root, &res)
	}
	return res
}

// temporaryAccess fills the temporary access members of res
// (policy-evaluation.md sections 4.3 and 4.4). Like the second-factor
// counterfactual it uses the expanded tree, where each node is one
// occurrence, and computes every pure rule whether or not
// short-circuiting skipped it. No webhook call is started.
func (ev *evaluator) temporaryAccess(root *cnode, res *Result) {
	var positive, negative []*cnode
	var collect func(n *cnode, pos bool)
	collect = func(n *cnode, pos bool) {
		if n.n.Kind == KindRule && n.n.Rule == RuleTemporaryAccess {
			if pos {
				positive = append(positive, n)
			} else {
				negative = append(negative, n)
			}
			return
		}
		if n.n.Kind == KindNot {
			pos = !pos
		}
		for _, k := range n.children {
			collect(k, pos)
		}
	}
	collect(root, true)

	// Section 4.3 steps 1 and 2: the eligibility root, with user and
	// group rules from the context, temporary_access occurrences from ta
	// and every other rule at its most favourable value.
	eligible := func(ta func(n *cnode, pos bool) Value) bool {
		return ev.assume(root, func(n *cnode, pos bool) Value {
			switch n.n.Rule {
			case RuleTemporaryAccess:
				return ta(n, pos)
			case RuleUser, RuleGroup:
				return ev.pure(n)
			}
			return boolValue(pos)
		}) == True
	}
	if len(positive) > 0 && eligible(func(*cnode, bool) Value { return True }) {
		best, smallest := 0, 0
		for _, p := range positive {
			h := p.n.MaxHoursOrDefault()
			if smallest == 0 || h < smallest {
				smallest = h
			}
			relevant := eligible(func(n *cnode, pos bool) Value {
				if n == p || !pos {
					return True
				}
				return False
			})
			if relevant && h > best {
				best = h
			}
		}
		if best == 0 {
			best = smallest
		}
		res.MaxDurationHours = best
		res.RequestableByPolicy = !res.Allowed
	}

	// Section 4.4: an allow depends on a grant when the root would not be
	// true with every temporary_access occurrence false and the same
	// webhook values as the decision.
	if res.Allowed {
		dep := ev.assume(root, func(n *cnode, _ bool) Value {
			switch {
			case n.n.Rule == RuleTemporaryAccess:
				return False
			case n.leaf >= 0:
				v, _ := ev.webhook(n)
				return v
			}
			return ev.pure(n)
		})
		if dep != True {
			if g := ev.in.activeGrant(); g != nil {
				gc := *g
				res.DependsOnTemporaryGrant, res.TemporaryGrant = true, &gc
			}
		}
	}
}

// pure returns the context value of a non-webhook rule, memoized.
func (ev *evaluator) pure(n *cnode) Value {
	v, ok := ev.memo[n]
	if !ok {
		v = ev.rule(n)
		ev.memo[n] = v
	}
	return v
}

// assume computes the root with every rule occurrence valued by leaf, given
// its polarity, and AND, OR and NOT as in section 1.1 of
// policy-evaluation.md, without short-circuiting.
func (ev *evaluator) assume(n *cnode, leaf func(n *cnode, positive bool) Value) Value {
	var walk func(n *cnode, pos bool) Value
	walk = func(n *cnode, pos bool) Value {
		switch n.n.Kind {
		case KindAll, KindAny:
			decisive, out := False, True
			if n.n.Kind == KindAny {
				decisive, out = True, False
			}
			for _, k := range n.children {
				switch v := walk(k, pos); {
				case v == decisive:
					out = decisive
				case v == Pending && out != decisive:
					out = Pending
				}
			}
			return out
		case KindNot:
			switch v := walk(n.children[0], !pos); v {
			case True:
				return False
			case False:
				return True
			default:
				return v
			}
		case KindRef:
			return walk(n.children[0], pos)
		}
		return leaf(n, pos)
	}
	return walk(n, true)
}

// secondFactorOnly implements api/spec/policy-evaluation.md section 4.2
// (FR-IDN-04) for a root that evaluated to false. The compiled tree is
// already expanded (every ref has its own copy of the sub-policy), so each
// node is one occurrence. Every non-webhook rule is computed from the
// context whether or not short-circuiting skipped it, every false mfa rule
// with positive polarity is taken as true, and webhooks keep the value the
// decision used (ev.assign holds the on_pending values; no call is
// started). The reason is second_factor_required when at least one mfa rule
// was flipped and the counterfactual root is not false.
func (ev *evaluator) secondFactorOnly(root *cnode) bool {
	flipped := false
	var cf func(n *cnode, positive bool) Value
	cf = func(n *cnode, positive bool) Value {
		switch n.n.Kind {
		case KindAll, KindAny:
			decisive, res := False, True
			if n.n.Kind == KindAny {
				decisive, res = True, False
			}
			// No short-circuit: every mfa occurrence must be visited.
			out := res
			for _, k := range n.children {
				switch v := cf(k, positive); {
				case v == decisive:
					out = decisive
				case v == Pending && out != decisive:
					out = Pending
				}
			}
			return out
		case KindNot:
			switch v := cf(n.children[0], !positive); v {
			case True:
				return False
			case False:
				return True
			default:
				return v
			}
		case KindRef:
			return cf(n.children[0], positive)
		}
		if n.leaf >= 0 {
			v, _ := ev.webhook(n)
			return v
		}
		v, ok := ev.memo[n]
		if !ok {
			v = ev.rule(n)
			ev.memo[n] = v
		}
		if v == False && positive && n.n.Rule == RuleMFA {
			flipped = true
			return True
		}
		return v
	}
	r := cf(root, true)
	return flipped && r != False
}

func walk(n *cnode, fn func(*cnode)) {
	fn(n)
	for _, k := range n.children {
		walk(k, fn)
	}
}

func onPending(n *Node) Value {
	switch n.OnPending {
	case "allow":
		return True
	case "deny":
		return False
	}
	return Pending
}

type evaluator struct {
	in     Input
	memo   map[*cnode]Value // non-webhook rule values
	assign map[*cnode]Value // values of webhook leaves without a verdict
	trace  []TraceStep      // nil: do not record
}

// relevant returns the endpoints of the open webhook leaves on which the
// root's value depends for some combination of values of the other open
// leaves (section 3 item 3 of policy-evaluation.md).
func (ev *evaluator) relevant(root *cnode, open []*cnode) []string {
	if len(open) == 0 {
		return []string{}
	}
	set := map[string]bool{}
	if len(open) > MaxRelevanceLeaves {
		for _, l := range open {
			set[l.n.Endpoint] = true
		}
		return sortedKeys(set)
	}
	total := 1
	for range open {
		total *= 3
	}
	results := make([]Value, total)
	ev.assign = make(map[*cnode]Value, len(open))
	for i := range total {
		idx := i
		for _, l := range open {
			ev.assign[l] = Value(idx % 3)
			idx /= 3
		}
		results[i], _ = ev.eval(root)
	}
	pow := 1
	for _, l := range open {
		if set[l.n.Endpoint] {
			pow *= 3
			continue
		}
	search:
		for i := range total {
			digit := (i / pow) % 3
			for d := range 3 {
				if results[i+(d-digit)*pow] != results[i] {
					set[l.n.Endpoint] = true
					break search
				}
			}
		}
		pow *= 3
	}
	return sortedKeys(set)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (ev *evaluator) record(n *cnode, v Value, detail string) {
	if ev.trace != nil {
		ev.trace = append(ev.trace, TraceStep{Path: n.path, Node: n.n.Name(), Outcome: v.String(), Detail: detail})
	}
}

// eval returns the node's value and the path of the node that decided it.
func (ev *evaluator) eval(n *cnode) (Value, string) {
	switch n.n.Kind {
	case KindAll, KindAny:
		// decisive is the value that ends evaluation: false for all, true
		// for any; the other definite value is the default result.
		decisive, def := False, True
		if n.n.Kind == KindAny {
			decisive, def = True, False
		}
		res, deciding := def, n.path
		pendingPath := ""
		for _, k := range n.children {
			v, p := ev.eval(k)
			if v == decisive {
				ev.record(n, v, "")
				return v, p
			}
			if v == Pending && pendingPath == "" {
				res, pendingPath = Pending, p
			}
		}
		if res == Pending {
			deciding = pendingPath
		}
		ev.record(n, res, "")
		return res, deciding
	case KindNot:
		v, p := ev.eval(n.children[0])
		switch v {
		case True:
			v = False
		case False:
			v = True
		}
		ev.record(n, v, "")
		return v, p
	case KindRef:
		v, p := ev.eval(n.children[0])
		ev.record(n, v, n.n.Ref)
		return v, p
	}
	// Rules.
	if n.leaf >= 0 {
		v, detail := ev.webhook(n)
		ev.record(n, v, detail)
		return v, n.path
	}
	v, ok := ev.memo[n]
	if !ok {
		v = ev.rule(n)
		ev.memo[n] = v
	}
	ev.record(n, v, "")
	return v, n.path
}

func (ev *evaluator) webhook(n *cnode) (Value, string) {
	verdict := ev.in.Webhooks[n.n.Endpoint]
	switch verdict {
	case VerdictAllow:
		return True, "verdict allow"
	case VerdictDeny:
		return False, "verdict deny"
	case VerdictError:
		return boolValue(n.n.OnError == "allow"), "verdict error"
	}
	return ev.assign[n], "no verdict"
}

func (ev *evaluator) rule(n *cnode) Value {
	in := &ev.in
	r := n.n
	switch r.Rule {
	case RuleUser:
		return boolValue(r.IDP == in.Subject.IDP && n.set[in.Subject.Subject])
	case RuleGroup:
		if r.IDP != in.Subject.IDP {
			return False
		}
		for _, g := range in.Subject.Groups {
			if n.set[g] {
				return True
			}
		}
		return False
	case RuleMFA:
		for _, a := range in.Subject.AMR {
			if slices.Contains(r.Methods, a) {
				return True
			}
		}
		return boolValue(in.Subject.ACR != nil && slices.Contains(r.ACR, *in.Subject.ACR))
	case RuleBrowser:
		return boolValue(in.Client.Browser != nil && n.set[in.Client.Browser.Family])
	case RuleBrowserMinVersion:
		if in.Client.Browser == nil {
			return False
		}
		m, ok := r.Min[in.Client.Browser.Family]
		return boolValue(ok && in.Client.Browser.Major >= m)
	case RuleOS:
		return boolValue(in.Client.OS != "" && n.set[in.Client.OS])
	case RuleCountry:
		return boolValue(in.Client.Country != "" && n.set[in.Client.Country])
	case RuleIPRange:
		if !in.Client.IP.IsValid() {
			return False
		}
		ip := in.Client.IP.Unmap()
		for _, p := range n.prefixes {
			if p.Contains(ip) {
				return True
			}
		}
		return False
	case RuleTemporaryAccess:
		return boolValue(in.activeGrant() != nil)
	case RuleDateRange:
		d := epochDay(in.Time.In(n.loc))
		return boolValue(d >= n.from && d <= n.to)
	case RuleTimePeriod:
		lt := in.Time.In(n.loc)
		mins := lt.Hour()*60 + lt.Minute()
		today := n.days[lt.Weekday()]
		yesterday := n.days[(lt.Weekday()+6)%7]
		switch {
		case n.from < n.to:
			return boolValue(today && mins >= n.from && mins < n.to)
		case n.from > n.to:
			return boolValue((today && mins >= n.from) || (yesterday && mins < n.to))
		default:
			return boolValue((today && mins >= n.from) || (yesterday && mins < n.from))
		}
	}
	return False
}
