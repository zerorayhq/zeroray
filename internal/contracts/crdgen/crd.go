package crdgen

import (
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Model is the converted form of one kind.
type Model struct {
	Kind *Kind
	Spec *Schema
	// Status is the full status schema.
	Status *Schema
	// SecretPaths are the write-only members of the create schema, which come
	// only from Secrets through spec.valuesFrom.
	SecretPaths []string
	// ValuesFromPaths are all keys allowed in spec.valuesFrom.
	ValuesFromPaths []string
	// Defaults are the API defaults of the spec members.
	Defaults []Default
	// Clearable are the spec members that are nullable in the update schema.
	Clearable []string
	// Adapter marks a kind of AdapterKinds: a built-in spec, no status and
	// no Admin API tables.
	Adapter bool
}

// Result is everything the generator writes.
type Result struct {
	Models []*Model
	// Files maps a path relative to the repository root to its content.
	Files map[string][]byte
}

const (
	// CRDDir is where the CRD manifests are written.
	CRDDir = "api/crd"
	// GoDir is where the Go types are written.
	GoDir = "api/gen/go/crd/v1alpha1"
)

// CRDFile returns the manifest path of a kind relative to the repository root.
func CRDFile(group, plural string) string {
	return CRDDir + "/" + group + "_" + plural + ".yaml"
}

// Generate converts the kinds of cfg from the Admin API document.
func Generate(cfg *Config, doc *Document) (*Result, error) {
	res := &Result{Files: map[string][]byte{}}
	for i := range cfg.Kinds {
		m, err := buildModel(&cfg.Kinds[i], doc)
		if err != nil {
			return nil, fmt.Errorf("kind %s: %w", cfg.Kinds[i].Kind, err)
		}
		res.Models = append(res.Models, m)
		data, err := manifest(cfg, m, doc.Version())
		if err != nil {
			return nil, fmt.Errorf("kind %s: %w", m.Kind.Kind, err)
		}
		res.Files[CRDFile(cfg.Group, m.Kind.Plural)] = data
	}
	for i := range cfg.AdapterKinds {
		m, err := buildAdapterModel(&cfg.AdapterKinds[i], doc)
		if err != nil {
			return nil, fmt.Errorf("adapter kind %s: %w", cfg.AdapterKinds[i].Kind, err)
		}
		res.Models = append(res.Models, m)
		data, err := manifest(cfg, m, doc.Version())
		if err != nil {
			return nil, fmt.Errorf("adapter kind %s: %w", m.Kind.Kind, err)
		}
		res.Files[CRDFile(cfg.Group, m.Kind.Plural)] = data
	}
	goFiles, err := goSources(cfg, res.Models)
	if err != nil {
		return nil, err
	}
	for name, data := range goFiles {
		res.Files[GoDir+"/"+name] = data
	}
	return res, nil
}

func buildModel(k *Kind, doc *Document) (*Model, error) {
	create, err := doc.Schema(k.CreateSchema)
	if err != nil {
		return nil, err
	}
	createRequired := map[string]bool{}
	if r := lookup(create, "required"); r != nil {
		for _, it := range r.Content {
			createRequired[it.Value] = true
		}
	}
	c := &converter{doc: doc, spec: true, skip: map[string]bool{"managed_by": true}, preserve: map[string]bool{}}
	for _, r := range k.References {
		c.skip[r.Member] = true
	}
	for _, e := range k.MemberExclusions {
		c.skip[e.Member] = true
	}
	for _, p := range k.PreserveUnknown {
		c.preserve[p] = true
	}
	for _, r := range k.References {
		mem := lookup(lookup(create, "properties"), r.Member)
		if mem == nil {
			return nil, fmt.Errorf("reference member %s is not in %s", r.Member, k.CreateSchema)
		}
		if _, isID, err := c.mergedRef(mem); err != nil || !isID {
			return nil, fmt.Errorf("reference member %s is not a ResourceId", r.Member)
		}
	}
	spec, err := c.convert(create, "")
	if err != nil {
		return nil, err
	}
	upd, err := doc.Schema(k.UpdateSchema)
	if err != nil {
		return nil, err
	}
	if err := c.markImmutable(spec, upd, "", k.UpdateSchema); err != nil {
		return nil, err
	}
	for _, p := range k.PreserveUnknown {
		if schemaAt(spec, p) == nil {
			return nil, fmt.Errorf("preserve_unknown member %s is not in %s", p, k.CreateSchema)
		}
	}
	for _, d := range k.OperatorDefaulted {
		ps := spec.Property(d.Member)
		if ps == nil {
			return nil, fmt.Errorf("operator_defaulted member %s is not in %s", d.Member, k.CreateSchema)
		}
		spec.Required = slices.DeleteFunc(spec.Required, func(r string) bool { return r == d.Member })
		ps.Description = strings.TrimSpace(ps.Description + " " + d.Description)
	}
	for _, r := range k.References {
		s, err := operatorMember(doc, r.Type)
		if err != nil {
			return nil, err
		}
		spec.Properties = append(spec.Properties, &Property{Name: r.Field, Schema: s})
		if createRequired[r.Member] {
			spec.Required = append(spec.Required, r.Field)
		}
	}
	for _, om := range k.OperatorMembers {
		s, err := operatorMember(doc, om.Type)
		if err != nil {
			return nil, err
		}
		spec.Properties = append(spec.Properties, &Property{Name: om.Field, Schema: s})
	}
	m := &Model{Kind: k, Spec: spec, SecretPaths: c.writeOnly}
	m.ValuesFromPaths = append(m.ValuesFromPaths, k.ValuesFrom...)
	m.ValuesFromPaths = append(m.ValuesFromPaths, c.writeOnly...)
	if k.Scope == "Cluster" && len(m.ValuesFromPaths) > 0 {
		// A cluster-scoped custom resource has no namespace to read a Secret
		// or ConfigMap from.
		return nil, fmt.Errorf("a Cluster-scoped kind cannot have values_from or write-only members (%s)",
			strings.Join(m.ValuesFromPaths, ", "))
	}
	for _, p := range k.ValuesFrom {
		s := schemaAt(spec, p)
		if s == nil || s.Type != "string" {
			return nil, fmt.Errorf("values_from member %s is not a string member of the spec", p)
		}
		spec.Validations = append(spec.Validations, exclusiveValueRule(p))
	}
	if len(m.ValuesFromPaths) > 0 {
		spec.Properties = append(spec.Properties, &Property{
			Name: "valuesFrom", Schema: valuesFrom(m.ValuesFromPaths, m.SecretPaths),
		})
		spec.Validations = append(spec.Validations, secretParentRules(spec, m.SecretPaths)...)
	}
	spec.Description = fmt.Sprintf("Desired state: the Admin API `%s` body (ADR-0085 decision 4). API members keep "+
		"their snake_case names; members the operator resolves itself are camelCase. An absent member means the "+
		"API's default.", k.CreateSchema)
	for _, d := range c.defaults {
		if d.Path != "" {
			m.Defaults = append(m.Defaults, d)
		}
	}

	if m.Status, err = buildStatus(k, doc, len(m.ValuesFromPaths) > 0); err != nil {
		return nil, err
	}
	for _, om := range k.OperatorStatusMembers {
		s, err := operatorMember(doc, om.Type)
		if err != nil {
			return nil, err
		}
		m.Status.Properties = append(m.Status.Properties, &Property{Name: om.Field, Schema: s})
	}
	if m.Clearable, err = clearable(doc, k, m); err != nil {
		return nil, err
	}
	nameTypes(spec, k.Kind+"Spec", k.resourceName())
	nameTypes(m.Status, k.resourceName()+"Status", k.resourceName())
	return m, nil
}

// buildAdapterModel builds a kind without an Admin API resource: its spec is
// a built-in shape and it has no status (ADR-0085 decision 11).
func buildAdapterModel(a *AdapterKind, doc *Document) (*Model, error) {
	spec, err := adapterSpec(doc, a.Spec)
	if err != nil {
		return nil, err
	}
	k := &Kind{Kind: a.Kind, Plural: a.Plural, Scope: a.Scope, Description: a.Description, Columns: a.Columns}
	nameTypes(spec, a.Kind+"Spec", a.Kind)
	return &Model{Kind: k, Spec: spec, Adapter: true}, nil
}

func buildStatus(k *Kind, doc *Document, withValuesFrom bool) (*Schema, error) {
	status, err := statusBase(doc, withValuesFrom)
	if err != nil {
		return nil, err
	}
	read, err := doc.Schema(k.ReadSchema)
	if err != nil {
		return nil, err
	}
	sc := &converter{doc: doc, allowIDRefs: true}
	for _, name := range k.StatusMembers {
		n := lookup(lookup(read, "properties"), name)
		if n == nil {
			return nil, fmt.Errorf("status member %s is not in %s", name, k.ReadSchema)
		}
		s, err := sc.convert(n, name)
		if err != nil {
			return nil, err
		}
		s.IDRef = false
		if s.Description == "" {
			s.Description = fmt.Sprintf("Read-only Admin API member `%s` of the resource at the last read.", name)
		}
		status.Properties = append(status.Properties, &Property{Name: name, Schema: s})
	}
	return status, nil
}

// clearable lists the members that the update schema lets a client clear
// with null and that the spec or valuesFrom carries.
func clearable(doc *Document, k *Kind, m *Model) ([]string, error) {
	upd, err := doc.Schema(k.UpdateSchema)
	if err != nil {
		return nil, err
	}
	var out []string
	var walk func(n *yaml.Node, path string) error
	walk = func(n *yaml.Node, path string) error {
		c := &converter{doc: doc}
		for _, kv := range pairs(lookup(n, "properties")) {
			child := join(path, kv[0].Value)
			mem, _, err := c.mergedRef(kv[1])
			if err != nil {
				return err
			}
			if isNullable(mem) && (schemaAt(m.Spec, child) != nil || slices.Contains(m.ValuesFromPaths, child)) {
				out = append(out, child)
			}
			// Descend into objects, also nullable ones (type [object, null] or
			// a oneOf with null).
			d, err := c.derefMember(kv[1])
			if err != nil {
				return err
			}
			if hasType(d, "object") {
				if err := walk(d, child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(upd, ""); err != nil {
		return nil, err
	}
	return out, nil
}

// markImmutable adds a transition rule to every spec member that the update
// schema lacks: the API cannot change it after the create, so the custom
// resource must not either. An optional member also may not be added or
// removed later (the parent object carries that rule). Operator members are
// added to the spec after this runs.
func (c *converter) markImmutable(s *Schema, upd *yaml.Node, path, updateName string) error {
	u, err := c.derefMember(upd)
	if err != nil {
		return err
	}
	for _, p := range s.Properties {
		child := join(path, p.Name)
		um := lookup(lookup(u, "properties"), p.Name)
		if um == nil {
			msg := "immutable (not in " + updateName + ")"
			p.Schema.Validations = append(p.Schema.Validations, Validation{Rule: "self == oldSelf", Message: msg})
			if !s.isRequired(p.Name) {
				s.Validations = append(s.Validations, Validation{
					Rule:    "has(self." + p.Name + ") == has(oldSelf." + p.Name + ")",
					Message: child + " is immutable (not in " + updateName + "): it cannot be added or removed after the create",
				})
			}
			continue
		}
		if err := c.markImmutableNested(p.Schema, um, child, updateName); err != nil {
			return err
		}
	}
	return nil
}

func (c *converter) markImmutableNested(s *Schema, upd *yaml.Node, path, updateName string) error {
	if s.PreserveUnknown || s.GoExternal != "" {
		return nil
	}
	u, err := c.derefMember(upd)
	if err != nil {
		return err
	}
	switch {
	case s.Type == "array":
		// A merge patch replaces an array as a whole, and transition rules
		// cannot reach into the items of an atomic list.
		return nil
	case s.AdditionalProperties != nil:
		if ap := lookup(u, "additionalProperties"); ap != nil && ap.Kind == yaml.MappingNode {
			return c.markImmutableNested(s.AdditionalProperties, ap, path+"{}", updateName)
		}
	case s.Type == "object" && len(s.Properties) > 0:
		if lookup(u, "properties") != nil {
			return c.markImmutable(s, u, path, updateName)
		}
	}
	return nil
}

// secretParentRules requires the parent object of a write-only valuesFrom
// path in the spec: the operator places the value into that object, so it must
// exist (for example remote.credentials with its mode).
func secretParentRules(spec *Schema, secret []string) []Validation {
	var parents []string
	byParent := map[string][]string{}
	for _, p := range secret {
		i := strings.LastIndex(p, ".")
		if i < 0 || schemaAt(spec, p[:i]) == nil {
			continue
		}
		parent := p[:i]
		if _, ok := byParent[parent]; !ok {
			parents = append(parents, parent)
		}
		byParent[parent] = append(byParent[parent], p)
	}
	out := make([]Validation, 0, len(parents))
	for _, parent := range parents {
		parts := strings.Split(parent, ".")
		var has []string
		for i := range parts {
			has = append(has, "has(self."+strings.Join(parts[:i+1], ".")+")")
		}
		out = append(out, Validation{
			Rule: "!has(self.valuesFrom) || !self.valuesFrom.exists(k, k in " + celList(byParent[parent]) + ") || (" +
				strings.Join(has, " && ") + ")",
			Message: "valuesFrom keys " + strings.Join(byParent[parent], ", ") + " need spec." + parent,
		})
	}
	return out
}

func isNullable(n *yaml.Node) bool {
	if t := lookup(n, "type"); t != nil && t.Kind == yaml.SequenceNode {
		for _, it := range t.Content {
			if it.Value == "null" {
				return true
			}
		}
	}
	for _, alt := range lookupSeq(n, "oneOf") {
		if t := lookup(alt, "type"); t != nil && t.Value == "null" {
			return true
		}
	}
	return false
}

func lookupSeq(n *yaml.Node, key string) []*yaml.Node {
	if s := lookup(n, key); s != nil && s.Kind == yaml.SequenceNode {
		return s.Content
	}
	return nil
}

// schemaAt returns the schema of a dotted member path, or nil.
func schemaAt(s *Schema, path string) *Schema {
	for _, part := range strings.Split(path, ".") {
		if s == nil {
			return nil
		}
		s = s.Property(part)
	}
	return s
}

// nameTypes assigns Go struct names: the root gets rootName, nested objects
// prefix followed by the Go names of their member path.
func nameTypes(s *Schema, rootName, prefix string) {
	if s.GoName == "" && s.GoExternal == "" {
		s.GoName = rootName
	}
	for _, p := range s.Properties {
		nameNested(p.Schema, prefix+goName(p.Name))
	}
}

func nameNested(s *Schema, name string) {
	switch {
	case s.GoExternal != "" || s.PreserveUnknown:
		return
	case s.Type == "array":
		nameNested(s.Items, name)
	case s.AdditionalProperties != nil:
		nameNested(s.AdditionalProperties, name+"Value")
	case s.Type == "object":
		if s.GoName == "" {
			s.GoName = name
		}
		for _, p := range s.Properties {
			nameNested(p.Schema, name+goName(p.Name))
		}
	}
}

const generatedHeader = "# Code generated by internal/contracts/crdgen from api/openapi/admin.yaml and api/crd/coverage.yaml. DO NOT EDIT.\n"

func manifest(cfg *Config, m *Model, apiVersion string) ([]byte, error) {
	k := m.Kind
	root := &Schema{
		Description: k.Description,
		Type:        "object",
		Properties: []*Property{
			{Name: "apiVersion", Schema: &Schema{
				Description: "Versioned schema of this representation of an object.", Type: "string",
			}},
			{Name: "kind", Schema: &Schema{
				Description: "REST resource this object represents.", Type: "string",
			}},
			{Name: "metadata", Schema: &Schema{Type: "object"}},
			{Name: "spec", Schema: m.Spec},
		},
		Required: []string{"spec"},
	}
	if m.Status != nil {
		root.Properties = append(root.Properties, &Property{Name: "status", Schema: m.Status})
	}

	names := newMap()
	names.add("kind", str(k.Kind))
	names.add("listKind", str(k.Kind+"List"))
	names.add("plural", str(k.Plural))
	names.add("singular", str(strings.ToLower(k.Kind)))
	names.add("categories", strSeq([]string{"zeroray"}))

	cols := &yaml.Node{Kind: yaml.SequenceNode}
	addCol := func(c Column) {
		cm := newMap()
		cm.add("name", str(c.Name))
		cm.add("type", str(c.Type))
		cm.add("jsonPath", str(c.JSONPath))
		if c.Priority > 0 {
			cm.add("priority", intNode(c.Priority))
		}
		cols.Content = append(cols.Content, cm.n)
	}
	for _, c := range k.Columns {
		addCol(c)
	}
	if m.Status != nil {
		addCol(Column{Name: "Synced", Type: "string", JSONPath: `.status.conditions[?(@.type=="Synced")].status`})
		addCol(Column{Name: "Ready", Type: "string", JSONPath: `.status.conditions[?(@.type=="Ready")].status`})
		addCol(Column{Name: "ID", Type: "string", JSONPath: ".status.id", Priority: 1})
	}
	addCol(Column{Name: "Age", Type: "date", JSONPath: ".metadata.creationTimestamp"})

	schemaMap := newMap()
	schemaMap.add("openAPIV3Schema", root.node())
	sub := newMap()
	sub.add("status", &yaml.Node{Kind: yaml.MappingNode, Style: yaml.FlowStyle})
	version := newMap()
	version.add("name", str(cfg.Version))
	version.add("served", boolNode(true))
	version.add("storage", boolNode(true))
	if m.Status != nil {
		version.add("subresources", sub.n)
	}
	version.add("additionalPrinterColumns", cols)
	version.add("schema", schemaMap.n)

	spec := newMap()
	spec.add("group", str(cfg.Group))
	spec.add("names", names.n)
	spec.add("scope", str(k.Scope))
	spec.add("versions", &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{version.n}})

	meta := newMap()
	meta.add("name", str(k.Plural+"."+cfg.Group))
	if !m.Adapter {
		ann := newMap()
		ann.add(cfg.Group+"/admin-api-version", str(apiVersion))
		meta.add("annotations", ann.n)
	}

	doc := newMap()
	doc.add("apiVersion", str("apiextensions.k8s.io/v1"))
	doc.add("kind", str("CustomResourceDefinition"))
	doc.add("metadata", meta.n)
	doc.add("spec", spec.n)
	return marshal(generatedHeader, doc.n)
}
