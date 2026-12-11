package apicompat

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// swapWebhooks rewrites the webhooks section of an OpenAPI 3.1 document into
// synthetic path operations with request and response swapped, and removes
// the section. oasdiff applies its request rules to what a client sends and
// its response rules to what a server returns; for a webhook ZeroRay is the
// client and the external system the server, so without the swap a field
// that ZeroRay stops sending, or a response field that ZeroRay starts to
// require, would pass as compatible.
//
// For every webhook <name>, operation <method> and response <status>, the
// document gains <method> /webhooks/<name>/<status> where:
//   - the request body is the webhook response's content (what the external
//     system sends ZeroRay), required when the response has content;
//   - the webhook response's headers become request header parameters;
//   - the single 200 response carries the webhook request body's content
//     (what ZeroRay sends) and the webhook's header parameters as response
//     headers, with their required flags.
//
// The operation ID is <operationId>.<status>, and the security requirements
// are carried over unchanged. One change to the webhook request therefore
// shows up once per response status. Local $refs to components are
// kept in schemas and resolved where the swap moves an object between
// component kinds (responses, request bodies, parameters, headers).
func swapWebhooks(data []byte) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return data, nil
	}
	root := doc.Content[0]
	hooks := get(root, "webhooks")
	if hooks == nil {
		return data, nil
	}
	paths := get(root, "paths")
	if paths == nil {
		paths = &yaml.Node{Kind: yaml.MappingNode}
		set(root, "paths", paths)
	}
	for _, name := range keys(hooks) {
		item, err := resolve(root, get(hooks, name))
		if err != nil {
			return nil, fmt.Errorf("webhook %s: %w", name, err)
		}
		for _, method := range keys(item) {
			if !isMethod(method) {
				continue
			}
			op := get(item, method)
			if err := swapOperation(root, paths, name, method, op); err != nil {
				return nil, fmt.Errorf("webhook %s %s: %w", name, method, err)
			}
		}
	}
	del(root, "webhooks")
	return yaml.Marshal(&doc)
}

func swapOperation(root, paths *yaml.Node, name, method string, op *yaml.Node) error {
	sent, err := resolve(root, get(op, "requestBody"))
	if err != nil {
		return err
	}
	sentHeaders := &yaml.Node{Kind: yaml.MappingNode}
	if params := get(op, "parameters"); params != nil {
		for _, p := range params.Content {
			p, err := resolve(root, p)
			if err != nil {
				return err
			}
			if v := get(p, "in"); v == nil || v.Value != "header" {
				continue
			}
			h := &yaml.Node{Kind: yaml.MappingNode}
			copyKeys(h, p, "required", "schema", "deprecated")
			set(sentHeaders, get(p, "name").Value, h)
		}
	}
	responses := get(op, "responses")
	if responses == nil {
		return nil
	}
	opID := ""
	if v := get(op, "operationId"); v != nil {
		opID = v.Value
	}
	for _, status := range keys(responses) {
		resp, err := resolve(root, get(responses, status))
		if err != nil {
			return err
		}
		synth := &yaml.Node{Kind: yaml.MappingNode}
		if opID != "" {
			set(synth, "operationId", str(opID+"."+status))
		}
		// How ZeroRay authenticates its call (the signature) stays with the
		// operation: a receiver that verifies it breaks when it is removed.
		copyKeys(synth, op, "security")
		if hs := get(resp, "headers"); hs != nil {
			params := &yaml.Node{Kind: yaml.SequenceNode}
			for _, hn := range keys(hs) {
				h, err := resolve(root, get(hs, hn))
				if err != nil {
					return err
				}
				p := &yaml.Node{Kind: yaml.MappingNode}
				set(p, "name", str(hn))
				set(p, "in", str("header"))
				copyKeys(p, h, "required", "schema", "deprecated")
				params.Content = append(params.Content, p)
			}
			set(synth, "parameters", params)
		}
		if c := get(resp, "content"); c != nil {
			body := &yaml.Node{Kind: yaml.MappingNode}
			set(body, "required", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
			set(body, "content", c)
			set(synth, "requestBody", body)
		}
		out := &yaml.Node{Kind: yaml.MappingNode}
		set(out, "description", str("Request that ZeroRay sends to the webhook."))
		if sent != nil {
			if c := get(sent, "content"); c != nil {
				set(out, "content", c)
			}
		}
		if len(sentHeaders.Content) > 0 {
			set(out, "headers", sentHeaders)
		}
		outs := &yaml.Node{Kind: yaml.MappingNode}
		set(outs, "200", out)
		set(synth, "responses", outs)

		p := WebhookPathPrefix + name + "/" + status
		item := get(paths, p)
		if item == nil {
			item = &yaml.Node{Kind: yaml.MappingNode}
			set(paths, p, item)
		}
		set(item, method, synth)
	}
	return nil
}

func isMethod(k string) bool {
	switch strings.ToUpper(k) {
	case http.MethodGet, http.MethodPut, http.MethodPost, http.MethodDelete,
		http.MethodOptions, http.MethodHead, http.MethodPatch, http.MethodTrace:
		return true
	}
	return false
}

// resolve follows local $refs ("#/a/b") until it reaches an object.
func resolve(root, n *yaml.Node) (*yaml.Node, error) {
	for i := 0; n != nil && i < 16; i++ {
		ref := get(n, "$ref")
		if ref == nil {
			return n, nil
		}
		if !strings.HasPrefix(ref.Value, "#/") {
			return nil, fmt.Errorf("external reference %q", ref.Value)
		}
		cur := root
		for _, seg := range strings.Split(ref.Value[2:], "/") {
			seg = strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")
			if cur = get(cur, seg); cur == nil {
				return nil, fmt.Errorf("unresolved reference %q", ref.Value)
			}
		}
		n = cur
	}
	if n == nil {
		return nil, nil
	}
	return nil, fmt.Errorf("reference loop")
}

func get(m *yaml.Node, key string) *yaml.Node {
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

func set(m *yaml.Node, key string, v *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = v
			return
		}
	}
	m.Content = append(m.Content, str(key), v)
}

func del(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return
		}
	}
}

func keys(m *yaml.Node) []string {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	var out []string
	for i := 0; i+1 < len(m.Content); i += 2 {
		out = append(out, m.Content[i].Value)
	}
	sort.Strings(out)
	return out
}

func copyKeys(dst, src *yaml.Node, names ...string) {
	for _, k := range names {
		if v := get(src, k); v != nil {
			set(dst, k, v)
		}
	}
}

func str(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
}
