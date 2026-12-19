package crdgen

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

const resourceIDRef = "#/components/schemas/ResourceId"

// Document is a parsed OpenAPI 3.1 document kept as YAML nodes, so the
// generated schemas keep the member order of the contract.
type Document struct {
	root *yaml.Node
}

// ParseDocument parses an OpenAPI document.
func ParseDocument(data []byte) (*Document, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse openapi: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("parse openapi: not a mapping document")
	}
	return &Document{root: doc.Content[0]}, nil
}

// Version returns info.version.
func (d *Document) Version() string {
	if v := lookup(lookup(d.root, "info"), "version"); v != nil {
		return v.Value
	}
	return ""
}

// Schema returns the component schema named name.
func (d *Document) Schema(name string) (*yaml.Node, error) {
	return d.resolve("#/components/schemas/" + name)
}

func (d *Document) resolve(ref string) (*yaml.Node, error) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("unsupported $ref %q: only local references are allowed", ref)
	}
	n := d.root
	for _, part := range strings.Split(ref[2:], "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		next := lookup(n, part)
		if next == nil {
			return nil, fmt.Errorf("unresolved $ref %q", ref)
		}
		n = next
	}
	return n, nil
}

// lookup returns the value of key in a mapping node, or nil.
func lookup(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// pairs returns the key and value nodes of a mapping in order.
func pairs(m *yaml.Node) [][2]*yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	out := make([][2]*yaml.Node, 0, len(m.Content)/2)
	for i := 0; i+1 < len(m.Content); i += 2 {
		out = append(out, [2]*yaml.Node{m.Content[i], m.Content[i+1]})
	}
	return out
}

// Default is a default value of the create schema, by member path.
type Default struct {
	Path  string
	Type  string
	Value *yaml.Node
}

// converter turns OpenAPI 3.1 schemas into structural schemas with the rules
// of ADR-0085 decision 4.
type converter struct {
	doc *Document
	// skip holds member paths that the caller replaces or leaves out.
	skip map[string]bool
	// preserve holds member paths kept with x-kubernetes-preserve-unknown-fields.
	preserve map[string]bool
	// allowIDRefs is true for status members, which may carry IDs.
	allowIDRefs bool
	// spec is true for the create schema, where a nullable member with a
	// default is refused: a Go pointer cannot tell an explicit null (clear)
	// from an absent member (the default).
	spec bool

	writeOnly []string
	defaults  []Default
}

// mergedRef inlines a $ref: the referenced schema with the sibling keys of
// the referencing schema on top (OpenAPI 3.1 allows siblings).
func (c *converter) mergedRef(n *yaml.Node) (*yaml.Node, bool, error) {
	ref := lookup(n, "$ref")
	if ref == nil {
		return n, false, nil
	}
	target, err := c.doc.resolve(ref.Value)
	if err != nil {
		return nil, false, err
	}
	target, isID, err := c.mergedRef(target)
	if err != nil {
		return nil, false, err
	}
	isID = isID || ref.Value == resourceIDRef
	out := &yaml.Node{Kind: yaml.MappingNode}
	for _, kv := range pairs(target) {
		if lookup(n, kv[0].Value) == nil {
			out.Content = append(out.Content, kv[0], kv[1])
		}
	}
	for _, kv := range pairs(n) {
		if kv[0].Value != "$ref" {
			out.Content = append(out.Content, kv[0], kv[1])
		}
	}
	return out, isID, nil
}

// convert converts the schema n found at member path (dotted, "" for the root).
func (c *converter) convert(n *yaml.Node, path string) (*Schema, error) {
	n, isID, err := c.mergedRef(n)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", displayPath(path), err)
	}
	if n.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: schema is not a mapping", displayPath(path))
	}
	if oneOf := lookup(n, "oneOf"); oneOf != nil {
		return c.convertNullableOneOf(n, oneOf, path)
	}
	s := &Schema{IDRef: isID}
	deprecated := false
	for _, kv := range pairs(n) {
		key, v := kv[0].Value, kv[1]
		switch key {
		case "type":
			if err := setType(s, v); err != nil {
				return nil, fmt.Errorf("%s: %w", displayPath(path), err)
			}
		case "format":
			s.Format = v.Value
		case "description":
			s.Description = strings.TrimSpace(v.Value)
		case "enum":
			s.Enum = append([]*yaml.Node(nil), v.Content...)
		case "const":
			s.Enum = []*yaml.Node{v}
		case "default":
			// Not copied (ADR-0085 decision 4); recorded for the defaults table.
		case "pattern":
			s.Pattern = v.Value
		case "minLength":
			s.MinLength = v
		case "maxLength":
			s.MaxLength = v
		case "minimum":
			s.Minimum = v
		case "maximum":
			s.Maximum = v
		case "minItems":
			s.MinItems = v
		case "maxItems":
			s.MaxItems = v
		case "properties", "required", "items", "additionalProperties":
			// Handled below, after the type is known.
		case "writeOnly":
			// A write-only member is consumed by its parent object, which leaves
			// it out of the spec. Reaching it here means it sits where valuesFrom
			// cannot address it (array items, map values, the root).
			wo, err := yamlBool(v)
			if err != nil {
				return nil, fmt.Errorf("%s: writeOnly: %w", displayPath(path), err)
			}
			if wo {
				return nil, fmt.Errorf("%s: a write-only schema is supported only as a member of an object outside arrays and maps", displayPath(path))
			}
		case "deprecated":
			if deprecated, err = yamlBool(v); err != nil {
				return nil, fmt.Errorf("%s: deprecated: %w", displayPath(path), err)
			}
		case "readOnly", "example", "examples", "title":
			// No CRD meaning.
		default:
			if strings.HasPrefix(key, "x-") {
				continue
			}
			return nil, fmt.Errorf("%s: unsupported schema keyword %q", displayPath(path), key)
		}
	}
	if deprecated {
		s.Description = strings.TrimSpace(s.Description + " Deprecated.")
	}
	if d := lookup(n, "default"); d != nil {
		if c.spec && s.Nullable {
			return nil, fmt.Errorf("%s: a nullable member with a default is not supported (null and absent would differ)", displayPath(path))
		}
		c.defaults = append(c.defaults, Default{Path: path, Type: s.Type, Value: d})
	}
	if c.preserve[path] {
		s.PreserveUnknown = true
	}
	switch s.Type {
	case "object":
		if err := c.convertObject(s, n, path); err != nil {
			return nil, err
		}
	case "array":
		items := lookup(n, "items")
		if items == nil {
			return nil, fmt.Errorf("%s: array without items", displayPath(path))
		}
		if s.Items, err = c.convert(items, path+"[]"); err != nil {
			return nil, err
		}
		if s.Items.IDRef && !c.allowIDRefs {
			return nil, fmt.Errorf("%s: array of ID references needs a Ref member in coverage.yaml", displayPath(path))
		}
	case "string", "integer", "number", "boolean":
	case "":
		return nil, fmt.Errorf("%s: schema without type", displayPath(path))
	default:
		return nil, fmt.Errorf("%s: unsupported type %q", displayPath(path), s.Type)
	}
	return s, nil
}

func (c *converter) convertObject(s *Schema, n *yaml.Node, path string) error {
	consumed := false // a declared member was removed from the spec
	required := []string{}
	if r := lookup(n, "required"); r != nil {
		for _, it := range r.Content {
			required = append(required, it.Value)
		}
	}
	for _, kv := range pairs(lookup(n, "properties")) {
		name := kv[0].Value
		child := join(path, name)
		if c.skip[child] {
			consumed = true
			continue
		}
		wo, err := c.isWriteOnly(kv[1])
		if err != nil {
			return fmt.Errorf("%s: %w", displayPath(child), err)
		}
		if wo {
			switch {
			case slices.Contains(required, name):
				return fmt.Errorf("%s: a required write-only member is not supported", displayPath(child))
			case c.underPreserved(child):
				return fmt.Errorf("%s: a write-only member inside a preserve_unknown member would be stored", displayPath(child))
			case strings.ContainsAny(child, "[]{}"):
				return fmt.Errorf("%s: a write-only member inside an array or a map has no valuesFrom path", displayPath(child))
			}
			// The value comes from a Secret key, which is a string.
			target, err := c.derefMember(kv[1])
			if err != nil {
				return fmt.Errorf("%s: %w", displayPath(child), err)
			}
			if !hasType(target, "string") {
				return fmt.Errorf("%s: a write-only member that is not a string is not supported (its value comes from a Secret key)", displayPath(child))
			}
			c.writeOnly = append(c.writeOnly, child)
			consumed = true
			continue
		}
		cs, err := c.convert(kv[1], child)
		if err != nil {
			return err
		}
		if cs.IDRef && !c.allowIDRefs {
			return fmt.Errorf("%s: ID reference needs a Ref member in coverage.yaml (ADR-0085 decision 4)", displayPath(child))
		}
		s.Properties = append(s.Properties, &Property{Name: name, Schema: cs})
	}
	for _, r := range required {
		if s.Property(r) != nil {
			s.Required = append(s.Required, r)
		}
	}
	if ap := lookup(n, "additionalProperties"); ap != nil {
		switch ap.Kind {
		case yaml.ScalarNode:
			open, err := yamlBool(ap)
			if err != nil {
				return fmt.Errorf("%s: additionalProperties: %w", displayPath(path), err)
			}
			if !open {
				// Dropped: structural schemas prune unknown members (ADR-0085 decision 4).
				break
			}
			if consumed {
				// The removed write-only or excluded members would be kept as
				// unknown fields and stored.
				return fmt.Errorf("%s: an object with additionalProperties true cannot have write-only or excluded members", displayPath(path))
			}
			s.PreserveUnknown = true
		case yaml.MappingNode:
			if len(s.Properties) > 0 {
				return fmt.Errorf("%s: properties together with an additionalProperties schema", displayPath(path))
			}
			v, err := c.convert(ap, path+"{}")
			if err != nil {
				return err
			}
			s.AdditionalProperties = v
		}
	}
	if lookup(n, "properties") == nil && s.AdditionalProperties == nil {
		// An object that declares no members keeps whatever it holds; a
		// structural schema would prune it to {} otherwise. An object whose
		// declared members were all removed (write-only or excluded) stays
		// an object without properties, so the API server prunes anything
		// set in it and no inline secret is stored.
		s.PreserveUnknown = true
	}
	return nil
}

// isWriteOnly reports whether a member schema is write-only: on the member
// itself, on its $ref target or on the non-null alternative of a nullable
// oneOf (after its $ref).
func (c *converter) isWriteOnly(n *yaml.Node) (bool, error) {
	resolved, _, err := c.mergedRef(n)
	if err != nil {
		return false, err
	}
	if wo, err := writeOnlyFlag(lookup(resolved, "writeOnly")); err != nil || wo {
		return wo, err
	}
	for _, alt := range lookupSeq(resolved, "oneOf") {
		a, _, err := c.mergedRef(alt)
		if err != nil {
			return false, err
		}
		if wo, err := writeOnlyFlag(lookup(a, "writeOnly")); err != nil || wo {
			return wo, err
		}
	}
	return false, nil
}

// yamlBool decodes a scalar as a YAML boolean, so that every spelling YAML
// accepts (true, True, TRUE) counts and anything else is an error.
func yamlBool(n *yaml.Node) (bool, error) {
	var b bool
	if n.Kind != yaml.ScalarNode || n.Decode(&b) != nil {
		return false, fmt.Errorf("not a boolean: %q", n.Value)
	}
	return b, nil
}

// writeOnlyFlag decodes an optional writeOnly keyword: absent is false.
func writeOnlyFlag(n *yaml.Node) (bool, error) {
	if n == nil {
		return false, nil
	}
	b, err := yamlBool(n)
	if err != nil {
		return false, fmt.Errorf("writeOnly: %w", err)
	}
	return b, nil
}

// derefMember resolves $refs and, for a nullable oneOf, returns the non-null
// alternative with its $refs resolved too.
func (c *converter) derefMember(n *yaml.Node) (*yaml.Node, error) {
	resolved, _, err := c.mergedRef(n)
	if err != nil {
		return nil, err
	}
	for _, alt := range lookupSeq(resolved, "oneOf") {
		if t := lookup(alt, "type"); t != nil && t.Value == "null" {
			continue
		}
		a, _, err := c.mergedRef(alt)
		return a, err
	}
	return resolved, nil
}

// hasType reports whether the type of n is t or a list that contains t.
func hasType(n *yaml.Node, t string) bool {
	tn := lookup(n, "type")
	if tn == nil {
		return false
	}
	if tn.Kind == yaml.SequenceNode {
		for _, it := range tn.Content {
			if it.Value == t {
				return true
			}
		}
		return false
	}
	return tn.Value == t
}

func (c *converter) underPreserved(path string) bool {
	for p := range c.preserve {
		if strings.HasPrefix(path, p+".") {
			return true
		}
	}
	return false
}

func (c *converter) convertNullableOneOf(n, oneOf *yaml.Node, path string) (*Schema, error) {
	if len(oneOf.Content) != 2 {
		return nil, fmt.Errorf("%s: oneOf is supported only as <schema> or null", displayPath(path))
	}
	var other *yaml.Node
	nulls := 0
	for _, alt := range oneOf.Content {
		if t := lookup(alt, "type"); t != nil && t.Value == "null" && len(alt.Content) == 2 {
			nulls++
			continue
		}
		other = alt
	}
	if nulls != 1 || other == nil {
		return nil, fmt.Errorf("%s: oneOf is supported only as <schema> or null", displayPath(path))
	}
	if other.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: oneOf alternative is not a mapping", displayPath(path))
	}
	// The keys next to the oneOf (description, readOnly) win over the
	// alternative's, as siblings of a $ref do.
	merged := &yaml.Node{Kind: yaml.MappingNode}
	for _, kv := range pairs(other) {
		if lookup(n, kv[0].Value) == nil {
			merged.Content = append(merged.Content, kv[0], kv[1])
		}
	}
	for _, kv := range pairs(n) {
		if kv[0].Value != "oneOf" {
			merged.Content = append(merged.Content, kv[0], kv[1])
		}
	}
	if c.spec && lookup(merged, "default") != nil {
		return nil, fmt.Errorf("%s: a nullable member with a default is not supported (null and absent would differ)", displayPath(path))
	}
	s, err := c.convert(merged, path)
	if err != nil {
		return nil, err
	}
	s.Nullable = true
	return s, nil
}

func setType(s *Schema, v *yaml.Node) error {
	switch v.Kind {
	case yaml.ScalarNode:
		s.Type = v.Value
		return nil
	case yaml.SequenceNode:
		var types []string
		for _, it := range v.Content {
			if it.Value == "null" {
				s.Nullable = true
				continue
			}
			types = append(types, it.Value)
		}
		if len(types) != 1 {
			return fmt.Errorf("type %v: only [T, null] is supported", types)
		}
		s.Type = types[0]
		return nil
	default:
		return errors.New("type is neither a string nor a list")
	}
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

func displayPath(path string) string {
	if path == "" {
		return "(root)"
	}
	return path
}
