package crdgen

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"

	"go.yaml.in/yaml/v3"
)

// Schema is a structural OpenAPI v3.0 schema as a CRD carries it, plus the
// Go type hints of the generator.
type Schema struct {
	Description string
	Type        string
	Format      string
	Nullable    bool
	Enum        []*yaml.Node
	// Default is set only for operator members; API defaults are never copied.
	Default       *yaml.Node
	Pattern       string
	MinLength     *yaml.Node
	MaxLength     *yaml.Node
	Minimum       *yaml.Node
	Maximum       *yaml.Node
	MinItems      *yaml.Node
	MaxItems      *yaml.Node
	MaxProperties int
	Properties    []*Property
	Required      []string
	Items         *Schema
	// AdditionalProperties makes the object a map.
	AdditionalProperties *Schema
	PreserveUnknown      bool
	// IntOrString is x-kubernetes-int-or-string (a resource quantity); the
	// schema then has no type.
	IntOrString bool
	// OneOf holds required-only alternatives (structural value validation).
	OneOf       [][]string
	MapType     string
	ListType    string
	ListMapKeys []string
	Validations []Validation

	// GoName names the Go struct generated for an object with properties.
	GoName string
	// GoExternal is an external Go type (for example metav1.Time) that is used
	// instead of a generated one. It has DeepCopyInto.
	GoExternal string
	// IDRef marks a schema that came from the ResourceId $ref.
	IDRef bool
	// GoValue makes an optional scalar a Go value with omitempty instead of a
	// pointer. Used for operator members, where the zero value means absent.
	GoValue bool
}

// Property is one named member of an object schema.
type Property struct {
	Name   string
	Schema *Schema
}

// Validation is an x-kubernetes-validations CEL rule.
type Validation struct {
	Rule    string
	Message string
}

// Property returns the member named name, or nil.
func (s *Schema) Property(name string) *Schema {
	for _, p := range s.Properties {
		if p.Name == name {
			return p.Schema
		}
	}
	return nil
}

func (s *Schema) isRequired(name string) bool {
	for _, r := range s.Required {
		if r == name {
			return true
		}
	}
	return false
}

// node renders the schema as a YAML mapping in a stable key order.
func (s *Schema) node() *yaml.Node {
	m := newMap()
	if s.Description != "" {
		m.add("description", str(s.Description))
	}
	if s.Type != "" {
		m.add("type", str(s.Type))
	}
	if s.Format != "" {
		m.add("format", str(s.Format))
	}
	if s.Nullable {
		m.add("nullable", boolNode(true))
	}
	if len(s.Enum) > 0 {
		seq := &yaml.Node{Kind: yaml.SequenceNode}
		for _, e := range s.Enum {
			seq.Content = append(seq.Content, scalarCopy(e))
		}
		m.add("enum", seq)
	}
	if s.Default != nil {
		m.add("default", scalarCopy(s.Default))
	}
	if s.Pattern != "" {
		m.add("pattern", str(s.Pattern))
	}
	for _, c := range []struct {
		k string
		v *yaml.Node
	}{
		{"minLength", s.MinLength}, {"maxLength", s.MaxLength}, {"minimum", s.Minimum},
		{"maximum", s.Maximum}, {"minItems", s.MinItems}, {"maxItems", s.MaxItems},
	} {
		if c.v != nil {
			m.add(c.k, scalarCopy(c.v))
		}
	}
	if s.MaxProperties > 0 {
		m.add("maxProperties", intNode(s.MaxProperties))
	}
	if len(s.Properties) > 0 {
		props := newMap()
		for _, p := range s.Properties {
			props.add(p.Name, p.Schema.node())
		}
		m.add("properties", props.n)
	}
	if len(s.Required) > 0 {
		m.add("required", strSeq(s.Required))
	}
	if len(s.OneOf) > 0 {
		seq := &yaml.Node{Kind: yaml.SequenceNode}
		for _, req := range s.OneOf {
			alt := newMap()
			alt.add("required", strSeq(req))
			seq.Content = append(seq.Content, alt.n)
		}
		m.add("oneOf", seq)
	}
	if s.Items != nil {
		m.add("items", s.Items.node())
	}
	if s.AdditionalProperties != nil {
		m.add("additionalProperties", s.AdditionalProperties.node())
	}
	if s.PreserveUnknown {
		m.add("x-kubernetes-preserve-unknown-fields", boolNode(true))
	}
	if s.IntOrString {
		m.add("x-kubernetes-int-or-string", boolNode(true))
	}
	if s.MapType != "" {
		m.add("x-kubernetes-map-type", str(s.MapType))
	}
	if s.ListType != "" {
		m.add("x-kubernetes-list-type", str(s.ListType))
	}
	if len(s.ListMapKeys) > 0 {
		m.add("x-kubernetes-list-map-keys", strSeq(s.ListMapKeys))
	}
	if len(s.Validations) > 0 {
		seq := &yaml.Node{Kind: yaml.SequenceNode}
		for _, v := range s.Validations {
			vm := newMap()
			vm.add("rule", str(v.Rule))
			vm.add("message", str(v.Message))
			seq.Content = append(seq.Content, vm.n)
		}
		m.add("x-kubernetes-validations", seq)
	}
	return m.n
}

type mapBuilder struct{ n *yaml.Node }

func newMap() *mapBuilder { return &mapBuilder{n: &yaml.Node{Kind: yaml.MappingNode}} }

func (m *mapBuilder) add(key string, v *yaml.Node) {
	m.n.Content = append(m.n.Content, str(key), v)
}

func str(s string) *yaml.Node {
	n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
	if ambiguous.MatchString(s) {
		// Quote strings that a YAML 1.1 parser (as kubectl and sigs.k8s.io/yaml
		// use) would read as a boolean, null or number, for example the enum
		// values on and off.
		n.Style = yaml.DoubleQuotedStyle
	}
	return n
}

var ambiguous = regexp.MustCompile(`^(?i:y|yes|n|no|true|false|on|off|null|~|[-+]?[0-9_.]+(e[-+]?[0-9]+)?|[-+]?\.inf|\.nan|0x[0-9a-f]+|0o?[0-7]+)$|^$`)

func boolNode(b bool) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(b)}
}

func intNode(i int) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(i)}
}

func strSeq(items []string) *yaml.Node {
	seq := &yaml.Node{Kind: yaml.SequenceNode}
	for _, it := range items {
		seq.Content = append(seq.Content, str(it))
	}
	return seq
}

// scalarCopy copies a scalar without its source position and style, so the
// output does not depend on how admin.yaml quotes it.
func scalarCopy(n *yaml.Node) *yaml.Node {
	if n.ShortTag() == "!!str" {
		return str(n.Value)
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: n.ShortTag(), Value: n.Value}
}

// marshal renders a YAML document with two-space indentation.
func marshal(header string, n *yaml.Node) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(header)
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{n}}); err != nil {
		return nil, fmt.Errorf("encode yaml: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("encode yaml: %w", err)
	}
	return b.Bytes(), nil
}
