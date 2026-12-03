package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"
	_ "time/tzdata" // time zones must resolve on hosts without a zoneinfo database
)

// MaxDepth is the deepest allowed node (section 7.4 item 5): the root has
// depth 1, each child its parent's depth plus 1, and the root of a
// referenced sub-policy is a child of the ref node.
const MaxDepth = 8

// MaxNodes bounds the size of a compiled policy with its sub-policies
// expanded, so a chain of references cannot make every decision expensive
// (NFR-PERF-03, ADR-0019).
const MaxNodes = 1024

// Resolver returns referenced sub-policies. It reports false for a missing
// sub-policy, a disabled one, or a policy that is not of kind sub-policy
// (api/spec/policy-evaluation.md section 5); all three make the referencing
// policy invalid.
type Resolver interface {
	SubPolicy(id string) (*Document, bool)
}

// MapResolver resolves from a map of enabled sub-policies.
type MapResolver map[string]*Document

// SubPolicy implements Resolver.
func (m MapResolver) SubPolicy(id string) (*Document, bool) {
	d, ok := m[id]
	return d, ok && d != nil
}

// ErrInvalid wraps every structural error: a missing, disabled or wrong-kind
// reference, a reference cycle, depth above MaxDepth, or a parameter value
// the schema cannot check (time zone, CIDR, dates, times).
var ErrInvalid = errors.New("policy: invalid policy")

// InvalidError is a structural error at a node.
type InvalidError struct {
	Path   string // trace path of the offending node
	Reason string
}

func (e *InvalidError) Error() string {
	return fmt.Sprintf("policy: invalid policy at %s: %s", e.Path, e.Reason)
}

// Unwrap makes errors.Is(err, ErrInvalid) true.
func (e *InvalidError) Unwrap() error { return ErrInvalid }

// Compiled is a policy with references resolved and parameters parsed. It
// is immutable and safe for concurrent use.
type Compiled struct {
	root      *cnode
	webhooks  int      // number of webhook leaves
	endpoints []string // webhook endpoint IDs, sorted, without duplicates
	temporary int      // number of temporary_access occurrences
}

// HasTemporaryAccess reports whether the expanded policy holds a
// temporary_access occurrence of either polarity (ADR-0069).
func (c *Compiled) HasTemporaryAccess() bool { return c.temporary > 0 }

// Endpoints returns the webhook endpoint IDs the policy uses, sub-policies
// included, sorted and without duplicates. The caller reads their cached
// verdicts into Input.Webhooks before evaluating.
func (c *Compiled) Endpoints() []string { return slices.Clone(c.endpoints) }

type cnode struct {
	n        *Node
	path     string
	loc      *time.Location
	children []*cnode
	cost     int // evaluation order: lower first; webhook subtrees last

	// Parsed rule parameters.
	set      map[string]bool
	prefixes []netip.Prefix
	from, to int     // time_period minutes; date_range days since epoch
	days     [7]bool // time_period, indexed by time.Weekday
	leaf     int     // index among webhook leaves, -1 otherwise
}

// Compile resolves references through r and checks the structural rules of
// api/spec/policy-evaluation.md section 5. The returned error wraps
// ErrInvalid; a policy that fails to compile is denied with reason
// policy_invalid.
func Compile(d *Document, r Resolver) (*Compiled, error) {
	if d == nil || d.Root == nil {
		return nil, &InvalidError{Path: "/root", Reason: "empty document"}
	}
	if r == nil {
		r = MapResolver(nil)
	}
	c := &compiler{r: r, locs: map[string]*time.Location{}}
	loc, err := c.location(d.Timezone, "/root")
	if err != nil {
		return nil, err
	}
	root, err := c.node(d.Root, loc, 1, nil, "/root")
	if err != nil {
		return nil, err
	}
	var eps []string
	walk(root, func(n *cnode) {
		if n.leaf >= 0 {
			eps = append(eps, n.n.Endpoint)
		}
	})
	slices.Sort(eps)
	return &Compiled{root: root, webhooks: c.webhooks, endpoints: slices.Compact(eps), temporary: c.temporary}, nil
}

type compiler struct {
	r         Resolver
	locs      map[string]*time.Location
	webhooks  int
	temporary int
	nodes     int
}

func (c *compiler) location(tz, path string) (*time.Location, error) {
	if tz == "" {
		tz = "UTC"
	}
	if l, ok := c.locs[tz]; ok {
		return l, nil
	}
	l, err := time.LoadLocation(tz)
	if err != nil || tz == "Local" {
		return nil, &InvalidError{Path: path, Reason: fmt.Sprintf("unknown time zone %q", tz)}
	}
	c.locs[tz] = l
	return l, nil
}

func (c *compiler) node(n *Node, loc *time.Location, depth int, stack []string, path string) (*cnode, error) {
	if depth > MaxDepth {
		return nil, &InvalidError{Path: path, Reason: fmt.Sprintf("depth %d exceeds %d", depth, MaxDepth)}
	}
	if c.nodes++; c.nodes > MaxNodes {
		return nil, &InvalidError{Path: path, Reason: fmt.Sprintf("more than %d nodes with sub-policies expanded", MaxNodes)}
	}
	cn := &cnode{n: n, path: path, loc: loc, leaf: -1}
	switch n.Kind {
	case KindAll, KindAny:
		if len(n.Children) == 0 {
			return nil, &InvalidError{Path: path, Reason: "no children"}
		}
		seg := path + "/" + n.Kind.String() + "/"
		for i, k := range n.Children {
			ck, err := c.node(k, loc, depth+1, stack, seg+strconv.Itoa(i))
			if err != nil {
				return nil, err
			}
			cn.children = append(cn.children, ck)
		}
		// Cheap children first, webhook subtrees last (section 7.4 item 3).
		// The value does not depend on the order (section 3 of
		// policy-evaluation.md); the stable sort keeps document order among
		// equals so traces are predictable.
		slices.SortStableFunc(cn.children, func(a, b *cnode) int { return a.cost - b.cost })
		for _, k := range cn.children {
			cn.cost = max(cn.cost, k.cost)
		}
	case KindNot:
		if len(n.Children) != 1 {
			return nil, &InvalidError{Path: path, Reason: "not needs one child"}
		}
		ck, err := c.node(n.Children[0], loc, depth+1, stack, path+"/not")
		if err != nil {
			return nil, err
		}
		cn.children, cn.cost = []*cnode{ck}, ck.cost
	case KindRef:
		if slices.Contains(stack, n.Ref) {
			return nil, &InvalidError{Path: path, Reason: "reference cycle through " + n.Ref}
		}
		sub, ok := c.r.SubPolicy(n.Ref)
		if !ok || sub == nil || sub.Root == nil {
			return nil, &InvalidError{Path: path, Reason: "missing or disabled sub-policy " + n.Ref}
		}
		subPath := path + "/ref:" + n.Ref
		subLoc, err := c.location(sub.Timezone, subPath)
		if err != nil {
			return nil, err
		}
		ck, err := c.node(sub.Root, subLoc, depth+1, append(slices.Clone(stack), n.Ref), subPath)
		if err != nil {
			return nil, err
		}
		cn.children, cn.cost = []*cnode{ck}, ck.cost
	case KindRule:
		if err := c.rule(cn); err != nil {
			return nil, err
		}
	default:
		return nil, &InvalidError{Path: path, Reason: "unknown node kind"}
	}
	return cn, nil
}

// Rule costs: identity and claim lookups, then context lookups, then clock
// computations, then prefix scans; webhooks always last.
const (
	costIdentity = 1
	costContext  = 2
	costClock    = 3
	costPrefix   = 4
	costWebhook  = 100
)

func (c *compiler) rule(cn *cnode) error {
	n := cn.n
	bad := func(format string, a ...any) error {
		return &InvalidError{Path: cn.path, Reason: fmt.Sprintf(format, a...)}
	}
	toSet := func(xs []string) map[string]bool {
		m := make(map[string]bool, len(xs))
		for _, x := range xs {
			m[x] = true
		}
		return m
	}
	switch n.Rule {
	case RuleUser, RuleGroup:
		if n.IDP == "" || len(n.In) == 0 {
			return bad("%s needs idp and in", n.Rule)
		}
		cn.set, cn.cost = toSet(n.In), costIdentity
	case RuleMFA:
		if len(n.Methods) == 0 && len(n.ACR) == 0 {
			return bad("mfa needs methods or acr")
		}
		cn.cost = costIdentity
	case RuleBrowser, RuleOS, RuleCountry:
		if len(n.In) == 0 {
			return bad("%s needs in", n.Rule)
		}
		cn.set, cn.cost = toSet(n.In), costContext
	case RuleBrowserMinVersion:
		if len(n.Min) == 0 {
			return bad("browser_min_version needs min")
		}
		cn.cost = costContext
	case RuleDateRange:
		from, err1 := time.Parse(time.DateOnly, n.From)
		to, err2 := time.Parse(time.DateOnly, n.To)
		if err1 != nil || err2 != nil {
			return bad("dates must be YYYY-MM-DD")
		}
		if to.Before(from) {
			return bad("date_range from is after to")
		}
		cn.from, cn.to, cn.cost = epochDay(from), epochDay(to), costClock
	case RuleTimePeriod:
		from, ok1 := parseHHMM(n.From, false)
		to, ok2 := parseHHMM(n.To, true)
		if !ok1 || !ok2 {
			return bad("times must be HH:MM (to may be 24:00)")
		}
		if len(n.Days) == 0 {
			return bad("time_period needs days")
		}
		for _, d := range n.Days {
			wd, ok := weekdays[d]
			if !ok {
				return bad("unknown weekday %q", d)
			}
			cn.days[wd] = true
		}
		cn.from, cn.to, cn.cost = from, to, costClock
	case RuleIPRange:
		if len(n.In) == 0 {
			return bad("ip_range needs in")
		}
		for _, s := range n.In {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return bad("invalid CIDR %q", s)
			}
			if p.Masked() != p {
				return bad("CIDR %q has host bits set", s)
			}
			cn.prefixes = append(cn.prefixes, p)
		}
		cn.cost = costPrefix
	case RuleWebhook:
		if n.Endpoint == "" {
			return bad("webhook needs endpoint")
		}
		switch n.OnPending {
		case "", "pending", "allow", "deny":
		default:
			return bad("invalid on_pending %q", n.OnPending)
		}
		switch n.OnError {
		case "", "allow", "deny":
		default:
			return bad("invalid on_error %q", n.OnError)
		}
		cn.leaf, cn.cost = c.webhooks, costWebhook
		c.webhooks++
	case RuleTemporaryAccess:
		if n.MaxHours != nil && (*n.MaxHours < 1 || *n.MaxHours > MaxHoursLimit) {
			return bad("temporary_access max_hours must be between 1 and %d", MaxHoursLimit)
		}
		cn.cost = costContext
		c.temporary++
	default:
		return bad("unknown rule type %q", n.Rule)
	}
	return nil
}

var weekdays = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

func parseHHMM(s string, allow24 bool) (int, bool) {
	if len(s) != 5 || s[2] != ':' {
		return 0, false
	}
	h, err1 := strconv.Atoi(s[:2])
	m, err2 := strconv.Atoi(s[3:])
	if err1 != nil || err2 != nil || m < 0 || m > 59 || h < 0 {
		return 0, false
	}
	if h == 24 && m == 0 && allow24 {
		return 24 * 60, true
	}
	if h > 23 {
		return 0, false
	}
	return h*60 + m, true
}

func epochDay(t time.Time) int {
	y, m, d := t.Date()
	return int(time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Unix() / 86400)
}
