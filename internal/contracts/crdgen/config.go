package crdgen

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Config is api/crd/coverage.yaml: the kinds the generator writes and the
// mutable Admin API resources that have no kind (ADR-0085 decision 5).
type Config struct {
	Group   string `yaml:"group"`
	Version string `yaml:"version"`
	Kinds   []Kind `yaml:"kinds"`
	// AdapterKinds are kinds with no Admin API counterpart: they configure
	// a front door of the operator (ZeroRayIngressParameters of the Ingress
	// adapter, ADR-0085 decision 11). They have a built-in spec and no
	// status, and the coverage test does not account for them.
	AdapterKinds []AdapterKind `yaml:"adapter_kinds"`
	Exclusions   []Exclusion   `yaml:"exclusions"`
}

// AdapterKind is a kind that configures the operator itself, without an
// Admin API resource.
type AdapterKind struct {
	Kind        string `yaml:"kind"`
	Plural      string `yaml:"plural"`
	Scope       string `yaml:"scope"`
	Description string `yaml:"description"`
	// Spec names the built-in spec shape (builtin.go).
	Spec    string   `yaml:"spec"`
	Columns []Column `yaml:"columns"`
}

// Kind maps one custom resource kind to one Admin API resource.
type Kind struct {
	Kind            string           `yaml:"kind"`
	Plural          string           `yaml:"plural"`
	Scope           string           `yaml:"scope"`
	Description     string           `yaml:"description"`
	Resource        string           `yaml:"resource"`
	CreateSchema    string           `yaml:"create_schema"`
	UpdateSchema    string           `yaml:"update_schema"`
	ReadSchema      string           `yaml:"read_schema"`
	Operations      []string         `yaml:"operations"`
	References      []Reference      `yaml:"references"`
	OperatorMembers []OperatorMember `yaml:"operator_members"`
	// OperatorStatusMembers are status members that the operator writes
	// itself, not copied from the read schema.
	OperatorStatusMembers []OperatorMember  `yaml:"operator_status_members"`
	OperatorDefaulted     []DefaultedMember `yaml:"operator_defaulted"`
	ValuesFrom            []string          `yaml:"values_from"`
	PreserveUnknown       []string          `yaml:"preserve_unknown"`
	StatusMembers         []string          `yaml:"status_members"`
	MemberExclusions      []MemberExclusion `yaml:"member_exclusions"`
	Columns               []Column          `yaml:"columns"`
}

// Reference replaces an ID reference member of the create schema with an
// operator-resolved member.
type Reference struct {
	Member string `yaml:"member"`
	Field  string `yaml:"field"`
	Type   string `yaml:"type"`
}

// OperatorMember is a member that the operator resolves itself.
type OperatorMember struct {
	Field     string `yaml:"field"`
	Type      string `yaml:"type"`
	Operation string `yaml:"operation"`
}

// DefaultedMember is a required API member that the operator defaults.
type DefaultedMember struct {
	Member      string `yaml:"member"`
	Description string `yaml:"description"`
}

// MemberExclusion leaves a create schema member out of the spec.
type MemberExclusion struct {
	Member string `yaml:"member"`
	Reason string `yaml:"reason"`
}

// Column is an additional printer column.
type Column struct {
	Name     string `yaml:"name"`
	Type     string `yaml:"type"`
	JSONPath string `yaml:"json_path"`
	Priority int    `yaml:"priority"`
}

// Exclusion accounts for a mutable Admin API resource without a kind.
type Exclusion struct {
	Resource string `yaml:"resource"`
	Reason   string `yaml:"reason"`
}

var (
	kindPattern   = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*$`)
	pluralPattern = regexp.MustCompile(`^[a-z][a-z0-9]*$`)
	fieldPattern  = regexp.MustCompile(`^[a-z][A-Za-z0-9]*(Ref|Namespaces)$`)
	// blockFields are operator members that hold a whole block the operator
	// runs itself, not one API member (spec.rays of RayGroup, ADR-0085
	// decision 3.4).
	blockFields = map[string]bool{"rays": true}
)

// ParseConfig reads and checks coverage.yaml.
func ParseConfig(data []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("coverage.yaml: %w", err)
	}
	if c.Group == "" || c.Version == "" {
		return nil, errors.New("coverage.yaml: group and version are required")
	}
	seen := map[string]bool{}
	for i := range c.Kinds {
		k := &c.Kinds[i]
		switch {
		case !kindPattern.MatchString(k.Kind):
			return nil, fmt.Errorf("coverage.yaml: kind %q is not a Kubernetes kind name", k.Kind)
		case !pluralPattern.MatchString(k.Plural):
			return nil, fmt.Errorf("coverage.yaml: kind %s: plural %q is not lowercase", k.Kind, k.Plural)
		case k.Scope != "Namespaced" && k.Scope != "Cluster":
			return nil, fmt.Errorf("coverage.yaml: kind %s: scope must be Namespaced or Cluster", k.Kind)
		case k.Resource == "" || k.CreateSchema == "" || k.UpdateSchema == "" || k.ReadSchema == "":
			return nil, fmt.Errorf("coverage.yaml: kind %s: resource and the three schemas are required", k.Kind)
		case k.Description == "":
			return nil, fmt.Errorf("coverage.yaml: kind %s: description is required", k.Kind)
		case seen[k.Kind] || seen[k.Plural]:
			return nil, fmt.Errorf("coverage.yaml: kind %s or plural %s is listed twice", k.Kind, k.Plural)
		}
		seen[k.Kind], seen[k.Plural] = true, true
		for _, r := range k.References {
			if !fieldPattern.MatchString(r.Field) || !strings.HasSuffix(r.Field, "Ref") {
				return nil, fmt.Errorf("coverage.yaml: kind %s: reference field %q must be camelCase and end in Ref", k.Kind, r.Field)
			}
		}
		for _, m := range k.OperatorMembers {
			if !fieldPattern.MatchString(m.Field) && !blockFields[m.Field] {
				return nil, fmt.Errorf("coverage.yaml: kind %s: operator member %q must be camelCase", k.Kind, m.Field)
			}
		}
		for _, m := range k.OperatorStatusMembers {
			if !blockFields[m.Field] {
				return nil, fmt.Errorf("coverage.yaml: kind %s: operator status member %q is not a known block", k.Kind, m.Field)
			}
		}
		for _, e := range k.MemberExclusions {
			if e.Reason == "" {
				return nil, fmt.Errorf("coverage.yaml: kind %s: member exclusion %s has no reason", k.Kind, e.Member)
			}
		}
	}
	for _, a := range c.AdapterKinds {
		switch {
		case !kindPattern.MatchString(a.Kind):
			return nil, fmt.Errorf("coverage.yaml: adapter kind %q is not a Kubernetes kind name", a.Kind)
		case !pluralPattern.MatchString(a.Plural):
			return nil, fmt.Errorf("coverage.yaml: adapter kind %s: plural %q is not lowercase", a.Kind, a.Plural)
		case a.Scope != "Namespaced" && a.Scope != "Cluster":
			return nil, fmt.Errorf("coverage.yaml: adapter kind %s: scope must be Namespaced or Cluster", a.Kind)
		case a.Description == "" || a.Spec == "":
			return nil, fmt.Errorf("coverage.yaml: adapter kind %s: description and spec are required", a.Kind)
		case seen[a.Kind] || seen[a.Plural]:
			return nil, fmt.Errorf("coverage.yaml: kind %s or plural %s is listed twice", a.Kind, a.Plural)
		}
		seen[a.Kind], seen[a.Plural] = true, true
	}
	for _, e := range c.Exclusions {
		if e.Reason == "" {
			return nil, fmt.Errorf("coverage.yaml: exclusion %s has no reason", e.Resource)
		}
		if slices.ContainsFunc(c.Kinds, func(k Kind) bool { return k.Resource == e.Resource }) {
			return nil, fmt.Errorf("coverage.yaml: resource %s has a kind and an exclusion", e.Resource)
		}
	}
	return &c, nil
}

// resourceName returns the name of the Admin API resource schema a kind maps to
// (the create schema without the Create suffix), used to name shared types.
func (k *Kind) resourceName() string {
	return strings.TrimSuffix(k.CreateSchema, "Create")
}
