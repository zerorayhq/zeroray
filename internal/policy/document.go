package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// SchemaID is the only supported document format (IF-9).
const SchemaID = "zeroray.policy/v1"

// Rule type names (section 7.3, api/schema/policy.json).
const (
	RuleUser              = "user"
	RuleGroup             = "group"
	RuleBrowser           = "browser"
	RuleBrowserMinVersion = "browser_min_version"
	RuleOS                = "os"
	RuleDateRange         = "date_range"
	RuleTimePeriod        = "time_period"
	RuleCountry           = "country"
	RuleIPRange           = "ip_range"
	RuleMFA               = "mfa"
	RuleWebhook           = "webhook"
	// RuleTemporaryAccess is true while the user holds an active temporary
	// grant for the application (priority L, FR-POL-08, ADR-0069).
	RuleTemporaryAccess = "temporary_access"
)

// RuleTypes lists all twelve rule types in schema order: the eleven of
// version 1 and temporary_access (priority L, ADR-0069).
var RuleTypes = []string{
	RuleUser, RuleGroup, RuleBrowser, RuleBrowserMinVersion, RuleOS, RuleDateRange,
	RuleTimePeriod, RuleCountry, RuleIPRange, RuleMFA, RuleWebhook, RuleTemporaryAccess,
}

// Limits of the temporary_access rule's max_hours parameter
// (api/schema/policy.json, api/spec/policy-evaluation.md section 4.3).
const (
	DefaultMaxHours = 8
	MaxHoursLimit   = 720
)

// Kind is the shape of a node.
type Kind int

// Node kinds.
const (
	KindAll Kind = iota + 1
	KindAny
	KindNot
	KindRef
	KindRule
)

// String returns the name used in traces: all, any, not or ref. Rules are
// named by their rule type instead (Node.Name).
func (k Kind) String() string {
	switch k {
	case KindAll:
		return "all"
	case KindAny:
		return "any"
	case KindNot:
		return "not"
	case KindRef:
		return "ref"
	case KindRule:
		return "rule"
	}
	return "invalid"
}

// Document is a parsed policy or sub-policy document (section 7.2).
type Document struct {
	Schema   string
	Timezone string // empty means UTC
	Root     *Node
}

// Node is one node of the tree. Exactly one of the shapes is set, as told by
// Kind; the rule parameters are only meaningful for KindRule.
type Node struct {
	Kind     Kind
	Label    string
	Children []*Node // all, any: 1 to 64 children; not: exactly one
	Ref      string  // ref: sub-policy ID

	Rule      string         // rule type
	IDP       string         // user, group
	In        []string       // user, group, browser, os, country, ip_range
	Min       map[string]int // browser_min_version
	From, To  string         // date_range, time_period
	Days      []string       // time_period
	Methods   []string       // mfa
	ACR       []string       // mfa
	Endpoint  string         // webhook
	OnPending string         // webhook: pending (default), allow, deny
	OnError   string         // webhook: allow, deny (default)
	MaxHours  *int           // temporary_access: nil means DefaultMaxHours
}

// MaxHoursOrDefault returns the max_hours of a temporary_access rule, or
// DefaultMaxHours when the parameter is absent.
func (n *Node) MaxHoursOrDefault() int {
	if n.MaxHours == nil {
		return DefaultMaxHours
	}
	return *n.MaxHours
}

// Name is the node name used in traces: all, any, not, ref or the rule type.
func (n *Node) Name() string {
	if n.Kind == KindRule {
		return n.Rule
	}
	return n.Kind.String()
}

// Walk calls fn for n and every node below it in document order. References
// are not followed.
func (n *Node) Walk(fn func(*Node)) {
	fn(n)
	for _, c := range n.Children {
		c.Walk(fn)
	}
}

// Refs returns the sub-policy IDs the document references directly, in
// document order and without duplicates.
func (d *Document) Refs() []string {
	var out []string
	seen := map[string]bool{}
	d.Root.Walk(func(n *Node) {
		if n.Kind == KindRef && !seen[n.Ref] {
			seen[n.Ref] = true
			out = append(out, n.Ref)
		}
	})
	return out
}

// Rules returns the distinct rule types used directly in the document.
func (d *Document) Rules() []string {
	var out []string
	seen := map[string]bool{}
	d.Root.Walk(func(n *Node) {
		if n.Kind == KindRule && !seen[n.Rule] {
			seen[n.Rule] = true
			out = append(out, n.Rule)
		}
	})
	return out
}

// ErrSyntax wraps every parse error.
var ErrSyntax = errors.New("policy: invalid document")

// Parse decodes a policy document. It checks the shape of every node (exactly
// one of all, any, not, ref or rule; no unknown members) but not parameter
// values or references; Compile does that. Full validation against
// api/schema/policy.json is the caller's job when a document is saved.
func Parse(data []byte) (*Document, error) {
	var raw struct {
		Schema   string          `json:"schema"`
		Timezone *string         `json:"timezone"`
		Root     json.RawMessage `json:"root"`
	}
	if err := strictUnmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSyntax, err)
	}
	if raw.Schema != SchemaID {
		return nil, fmt.Errorf("%w: schema must be %q", ErrSyntax, SchemaID)
	}
	if len(raw.Root) == 0 {
		return nil, fmt.Errorf("%w: root is required", ErrSyntax)
	}
	root, err := parseNode(raw.Root, "/root", 0)
	if err != nil {
		return nil, err
	}
	d := &Document{Schema: raw.Schema, Root: root}
	if raw.Timezone != nil {
		if *raw.Timezone == "" {
			return nil, fmt.Errorf("%w: timezone must not be empty", ErrSyntax)
		}
		d.Timezone = *raw.Timezone
	}
	return d, nil
}

// maxParseDepth bounds recursion on hostile input long before the depth rule
// of section 7.4 applies in Compile.
const maxParseDepth = 64

func parseNode(data json.RawMessage, path string, depth int) (*Node, error) {
	if depth > maxParseDepth {
		return nil, fmt.Errorf("%w: %s: nesting too deep", ErrSyntax, path)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil || m == nil {
		return nil, fmt.Errorf("%w: %s: node must be an object", ErrSyntax, path)
	}
	n := &Node{}
	if l, ok := m["label"]; ok {
		if err := json.Unmarshal(l, &n.Label); err != nil {
			return nil, fmt.Errorf("%w: %s: label must be a string", ErrSyntax, path)
		}
		delete(m, "label")
	}
	var kinds []string
	for _, k := range []string{"all", "any", "not", "ref", "rule"} {
		if _, ok := m[k]; ok {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) != 1 {
		return nil, fmt.Errorf("%w: %s: node needs exactly one of all, any, not, ref or rule", ErrSyntax, path)
	}
	switch k := kinds[0]; k {
	case "all", "any":
		if len(m) != 1 {
			return nil, fmt.Errorf("%w: %s: unexpected members next to %s", ErrSyntax, path, k)
		}
		var kids []json.RawMessage
		if err := json.Unmarshal(m[k], &kids); err != nil {
			return nil, fmt.Errorf("%w: %s/%s: must be an array", ErrSyntax, path, k)
		}
		if len(kids) < 1 || len(kids) > 64 {
			return nil, fmt.Errorf("%w: %s/%s: needs 1 to 64 children", ErrSyntax, path, k)
		}
		n.Kind = KindAll
		if k == "any" {
			n.Kind = KindAny
		}
		for i, kid := range kids {
			c, err := parseNode(kid, fmt.Sprintf("%s/%s/%d", path, k, i), depth+1)
			if err != nil {
				return nil, err
			}
			n.Children = append(n.Children, c)
		}
	case "not":
		if len(m) != 1 {
			return nil, fmt.Errorf("%w: %s: unexpected members next to not", ErrSyntax, path)
		}
		c, err := parseNode(m["not"], path+"/not", depth+1)
		if err != nil {
			return nil, err
		}
		n.Kind, n.Children = KindNot, []*Node{c}
	case "ref":
		if len(m) != 1 {
			return nil, fmt.Errorf("%w: %s: unexpected members next to ref", ErrSyntax, path)
		}
		if err := json.Unmarshal(m["ref"], &n.Ref); err != nil || n.Ref == "" {
			return nil, fmt.Errorf("%w: %s: ref must be a sub-policy ID", ErrSyntax, path)
		}
		n.Kind = KindRef
	case "rule":
		if err := parseRule(n, data, path); err != nil {
			return nil, err
		}
	}
	return n, nil
}

func parseRule(n *Node, data json.RawMessage, path string) error {
	var r struct {
		Rule      string         `json:"rule"`
		Label     *string        `json:"label"`
		IDP       *string        `json:"idp"`
		In        []string       `json:"in"`
		Min       map[string]int `json:"min"`
		From      *string        `json:"from"`
		To        *string        `json:"to"`
		Days      []string       `json:"days"`
		Methods   []string       `json:"methods"`
		ACR       []string       `json:"acr"`
		Endpoint  *string        `json:"endpoint"`
		OnPending *string        `json:"on_pending"`
		OnError   *string        `json:"on_error"`
		MaxHours  *int           `json:"max_hours"`
	}
	if err := strictUnmarshal(data, &r); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrSyntax, path, err)
	}
	n.Kind, n.Rule = KindRule, r.Rule
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	n.IDP, n.In, n.Min, n.From, n.To, n.Days = str(r.IDP), r.In, r.Min, str(r.From), str(r.To), r.Days
	n.Methods, n.ACR, n.Endpoint, n.OnPending, n.OnError = r.Methods, r.ACR, str(r.Endpoint), str(r.OnPending), str(r.OnError)
	n.MaxHours = r.MaxHours

	// Parameters each rule type allows and requires (api/schema/policy.json).
	present := map[string]bool{
		"idp": r.IDP != nil, "in": r.In != nil, "min": r.Min != nil, "from": r.From != nil, "to": r.To != nil,
		"days": r.Days != nil, "methods": r.Methods != nil, "acr": r.ACR != nil, "endpoint": r.Endpoint != nil,
		"on_pending": r.OnPending != nil, "on_error": r.OnError != nil, "max_hours": r.MaxHours != nil,
	}
	var required, optional []string
	switch r.Rule {
	case RuleUser, RuleGroup:
		required = []string{"idp", "in"}
	case RuleBrowser, RuleOS, RuleCountry, RuleIPRange:
		required = []string{"in"}
	case RuleBrowserMinVersion:
		required = []string{"min"}
	case RuleDateRange:
		required = []string{"from", "to"}
	case RuleTimePeriod:
		required = []string{"days", "from", "to"}
	case RuleMFA:
		optional = []string{"methods", "acr"}
		if r.Methods == nil && r.ACR == nil {
			return fmt.Errorf("%w: %s: mfa needs methods or acr", ErrSyntax, path)
		}
	case RuleWebhook:
		required, optional = []string{"endpoint"}, []string{"on_pending", "on_error"}
	case RuleTemporaryAccess:
		optional = []string{"max_hours"}
	default:
		return fmt.Errorf("%w: %s: unknown rule type %q", ErrSyntax, path, r.Rule)
	}
	allowed := map[string]bool{}
	for _, p := range required {
		allowed[p] = true
		if !present[p] {
			return fmt.Errorf("%w: %s: rule %s needs %s", ErrSyntax, path, r.Rule, p)
		}
	}
	for _, p := range optional {
		allowed[p] = true
	}
	for p, ok := range present {
		if ok && !allowed[p] {
			return fmt.Errorf("%w: %s: rule %s does not take %s", ErrSyntax, path, r.Rule, p)
		}
	}
	return nil
}

func strictUnmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}
