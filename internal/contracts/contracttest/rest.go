// Package contracttest holds the conformance suites of the ZeroRay
// contracts (issue #9, specification section 12 "Tests first at the
// boundary"). Every fake in package fakes passes its suite in make test, and
// every real implementation must pass the same suite: WS1 runs RunREST
// against the Admin API, WS4 against the Portal API, WS11 against the
// Enrollment API, WS3 against the verdict API, WS1 runs RunEdge against
// the Edge API server, and WS5 runs the tunnel suites against both tunnel
// ends.
//
// The suites check what the contract fixes for every implementation:
// documented status codes, response bodies that validate against the
// schema, rejection of malformed input, the convention checks of package
// protocheck and the IF-3 handshake. Behavior that depends on stored data
// is tested by each workstream on top.
package contracttest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	highbase "github.com/pb33f/libopenapi/datamodel/high/base"
	v3 "github.com/pb33f/libopenapi/datamodel/high/v3"

	"github.com/zerorayhq/zeroray/internal/contracts/oas"
)

// RESTTarget is an implementation of an OpenAPI contract under test.
type RESTTarget struct {
	// Contract is the contract name, for example oas.Portal.
	Contract string
	// BaseURL is scheme and host of the implementation; requests use the
	// contract's server base path, for example BaseURL+"/api/portal/v1/me".
	BaseURL string
	// Client sends the requests; nil uses http.DefaultClient.
	Client *http.Client
	// Authenticate adds valid credentials (session cookie, CSRF header, API
	// token, HMAC signature) to a request. DummyCredentials fits fakes.
	Authenticate func(*http.Request)
	// Skip lists operationIds the suite does not exercise, with the reason
	// in a comment at the call site.
	Skip []string
	// Webhooks also exercises the contract's webhooks as POST "/". Only a
	// fake external endpoint serves them; ZeroRay calls them.
	Webhooks bool
	// RequireSuccess lists operationIds that must answer the example
	// request with a documented status below 400. Use it for the
	// operations the test setup has seeded data for (at least the list and
	// create operations), so that an implementation that refuses everything
	// does not pass. RequireAllSuccess applies it to every operation that
	// documents a status below 400.
	RequireSuccess    []string
	RequireAllSuccess bool
}

// RunREST runs the conformance suite of an OpenAPI contract against the
// target. For every operation it sends a request built from the documented
// examples and checks that the status is documented (and a success for
// operations in RequireSuccess) and the response validates against the
// contract; for operations with a JSON body it
// sends malformed JSON and expects 400 with problem details; for operations
// with security requirements it sends no credentials and expects 401; and
// it expects 404 for a path outside the contract.
func RunREST(t *testing.T, target RESTTarget) {
	t.Helper()
	doc, err := oas.Load(target.Contract)
	if err != nil {
		t.Fatal(err)
	}
	base := target.Client
	if base == nil {
		base = http.DefaultClient
	}
	// Redirects are responses of the contract, so the suite sees them.
	noRedirect := *base
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client := &noRedirect
	authenticate := target.Authenticate
	if authenticate == nil {
		authenticate = func(*http.Request) {}
	}
	for _, op := range doc.Operations {
		name := op.ID
		if op.IsWebhook() {
			if !target.Webhooks {
				continue
			}
			name = "webhook " + op.Webhook
		}
		if slices.Contains(target.Skip, op.ID) {
			continue
		}
		t.Run(name, func(t *testing.T) {
			t.Run("documented response", func(t *testing.T) {
				req := buildRequest(t, target.BaseURL, op, exampleBody(op))
				authenticate(req)
				required := slices.Contains(target.RequireSuccess, op.ID) || (target.RequireAllSuccess && documentsSuccess(op))
				checkResponse(t, doc, op, client, req, func(status int) error {
					if !op.HasStatus(status) {
						return fmt.Errorf("status %d is not documented", status)
					}
					if required && status >= 400 {
						return fmt.Errorf("status %d; want a success status (RequireSuccess)", status)
					}
					return nil
				})
			})
			if op.HasJSONBody() {
				t.Run("malformed body", func(t *testing.T) {
					req := buildRequest(t, target.BaseURL, op, &oas.Example{Media: "application/json", Body: []byte(`{"unterminated": [`)})
					authenticate(req)
					resp := do(t, client, req)
					if resp.status != http.StatusBadRequest {
						t.Errorf("status %d, want 400", resp.status)
					}
					expectProblem(t, resp)
				})
			}
			if requiresCredentials(doc.Model, op.Op) {
				t.Run("no credentials", func(t *testing.T) {
					req := buildRequest(t, target.BaseURL, op, exampleBody(op))
					stripCredentials(doc.Model, req)
					resp := do(t, client, req)
					if resp.status != http.StatusUnauthorized {
						t.Errorf("status %d, want 401", resp.status)
					}
					expectProblem(t, resp)
				})
			}
		})
	}
	t.Run("unknown path", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, target.BaseURL+"/zeroray-contracttest-unknown-path", nil)
		if err != nil {
			t.Fatal(err)
		}
		authenticate(req)
		if resp := do(t, client, req); resp.status != http.StatusNotFound {
			t.Errorf("status %d, want 404", resp.status)
		}
	})
}

func documentsSuccess(op *oas.Operation) bool {
	for _, r := range op.Responses() {
		if r.Status < 400 {
			return true
		}
	}
	return false
}

type response struct {
	status int
	header http.Header
	body   []byte
	raw    *http.Response
}

func do(t *testing.T, client *http.Client, req *http.Request) response {
	t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response{status: resp.StatusCode, header: resp.Header, body: body, raw: resp}
}

func checkResponse(t *testing.T, doc *oas.Document, op *oas.Operation, client *http.Client, req *http.Request, statusOK func(int) error) {
	t.Helper()
	// Keep a copy of the request for the response validator, which needs
	// the method and path.
	vreq := req.Clone(req.Context())
	resp := do(t, client, req)
	if err := statusOK(resp.status); err != nil {
		t.Errorf("%s %s: %v (body %s)", req.Method, req.URL.Path, err, truncate(resp.body))
		return
	}
	raw := *resp.raw
	raw.Body = io.NopCloser(bytes.NewReader(resp.body))
	if errs := doc.ValidateResponse(op, vreq, &raw); len(errs) > 0 {
		t.Errorf("%s %s: response %d violates the contract: %s", req.Method, req.URL.Path, resp.status, strings.Join(errs, "; "))
	}
}

func expectProblem(t *testing.T, resp response) {
	t.Helper()
	ct := resp.header.Get("Content-Type")
	if !strings.HasPrefix(ct, "application/problem+json") {
		t.Errorf("Content-Type %q, want application/problem+json", ct)
		return
	}
	var p struct {
		Type   string `json:"type"`
		Status int    `json:"status"`
	}
	if err := json.Unmarshal(resp.body, &p); err != nil {
		t.Errorf("problem body: %v", err)
		return
	}
	if !strings.HasPrefix(p.Type, "urn:zeroray:problem:") || p.Status != resp.status {
		t.Errorf("problem type %q status %d; want urn:zeroray:problem:* and %d", p.Type, p.Status, resp.status)
	}
}

func truncate(b []byte) string {
	if len(b) > 300 {
		return string(b[:300]) + "..."
	}
	return string(b)
}

func exampleBody(op *oas.Operation) *oas.Example {
	ex := op.RequestExamples()
	if len(ex) == 0 {
		return nil
	}
	return &ex[0]
}

// buildRequest fills path, query and header parameters from their examples
// (or a value derived from the schema) and attaches the body.
func buildRequest(t *testing.T, baseURL string, op *oas.Operation, body *oas.Example) *http.Request {
	t.Helper()
	path := op.BasePath + op.Path
	if op.IsWebhook() {
		path = "/"
	}
	query := []string{}
	header := http.Header{}
	params := append(append([]*v3.Parameter(nil), op.PathItem.Parameters...), op.Op.Parameters...)
	for _, p := range params {
		value := parameterValue(p)
		switch p.In {
		case "path":
			path = strings.ReplaceAll(path, "{"+p.Name+"}", value)
		case "query":
			if p.Required != nil && *p.Required {
				query = append(query, p.Name+"="+value)
			}
		case "header":
			if p.Required != nil && *p.Required {
				header.Set(p.Name, value)
			}
		}
	}
	u := baseURL + path
	if len(query) > 0 {
		u += "?" + strings.Join(query, "&")
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body.Body)
	}
	req, err := http.NewRequest(op.Method, u, reader)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if body != nil {
		req.Header.Set("Content-Type", body.Media)
	}
	req.Header.Set("Accept", "application/json, application/problem+json, */*")
	return req
}

type decoder interface{ Decode(v any) error }

func nodeString(n any) (string, bool) {
	d, ok := n.(decoder)
	if !ok || isNil(d) {
		return "", false
	}
	var v any
	if err := d.Decode(&v); err != nil || v == nil {
		return "", false
	}
	return fmt.Sprint(v), true
}

func isNil(v any) bool {
	r := reflect.ValueOf(v)
	return !r.IsValid() || (r.Kind() == reflect.Pointer && r.IsNil())
}

// exampleResourceID is a canonical UUIDv7 used for path parameters without
// an example.
const exampleResourceID = "0190a5c4-1234-7abc-8def-0123456789ab"

func parameterValue(p *v3.Parameter) string {
	if s, ok := nodeString(p.Example); ok {
		return s
	}
	if p.Examples != nil {
		for _, ex := range p.Examples.FromOldest() {
			if ex != nil {
				if s, ok := nodeString(ex.Value); ok {
					return s
				}
			}
		}
	}
	if p.Schema == nil {
		return "example"
	}
	return schemaValue(p.Schema.Schema(), p.Name)
}

func schemaValue(s *highbase.Schema, name string) string {
	if s == nil {
		return "example"
	}
	for _, ex := range s.Examples {
		if v, ok := nodeString(ex); ok {
			return v
		}
	}
	if v, ok := nodeString(s.Example); ok {
		return v
	}
	if v, ok := nodeString(s.Const); ok {
		return v
	}
	if v, ok := nodeString(s.Default); ok {
		return v
	}
	for _, e := range s.Enum {
		if v, ok := nodeString(e); ok {
			return v
		}
	}
	for _, sub := range append(append([]*highbase.SchemaProxy(nil), s.AllOf...), s.OneOf...) {
		if sub != nil {
			return schemaValue(sub.Schema(), name)
		}
	}
	switch {
	case s.Format == "uuid" || strings.Contains(s.Pattern, "7[0-9a-f]{3}") || name == "id" || strings.HasSuffix(name, "_id"):
		return exampleResourceID
	case slices.Contains(s.Type, "integer") || slices.Contains(s.Type, "number"):
		if s.Minimum != nil {
			return fmt.Sprint(*s.Minimum)
		}
		return "1"
	case slices.Contains(s.Type, "boolean"):
		return "true"
	}
	return "example"
}

// requiresCredentials reports whether the operation needs credentials other
// than a client certificate, which the suite cannot leave out over plain
// HTTP.
func requiresCredentials(doc *v3.Document, op *v3.Operation) bool {
	reqs := doc.Security
	if op.Security != nil {
		reqs = op.Security
	}
	if len(reqs) == 0 {
		return false
	}
	for _, r := range reqs {
		if r == nil || r.Requirements == nil || r.Requirements.Len() == 0 {
			return false // an empty requirement makes credentials optional
		}
		onlyMTLS := true
		for name := range r.Requirements.KeysFromOldest() {
			if scheme := securityScheme(doc, name); scheme == nil || scheme.Type != "mutualTLS" {
				onlyMTLS = false
			}
		}
		if onlyMTLS {
			return false
		}
	}
	return true
}

func securityScheme(doc *v3.Document, name string) *v3.SecurityScheme {
	if doc.Components == nil || doc.Components.SecuritySchemes == nil {
		return nil
	}
	s, _ := doc.Components.SecuritySchemes.Get(name)
	return s
}

// stripCredentials removes headers that carry credentials of a declared
// security scheme, including ones filled from parameter examples.
func stripCredentials(doc *v3.Document, r *http.Request) {
	r.Header.Del("Authorization")
	r.Header.Del("Cookie")
	if doc.Components == nil || doc.Components.SecuritySchemes == nil {
		return
	}
	for _, s := range doc.Components.SecuritySchemes.FromOldest() {
		if s.Type == "apiKey" && s.In == "header" {
			r.Header.Del(s.Name)
		}
	}
}

// DummyCredentials returns an Authenticate function that adds a
// placeholder value for every API key, cookie and HTTP scheme the contract
// declares. The fakes check only that documented credentials are present,
// so this satisfies them; real implementations need real credentials.
func DummyCredentials(contract string) func(*http.Request) {
	doc, err := oas.Load(contract)
	if err != nil {
		panic(err)
	}
	type cred struct{ in, name, scheme string }
	var creds []cred
	// A credential header that is also a documented parameter (the IF-9
	// webhook signature) gets the parameter's example, so it matches the
	// parameter schema.
	placeholder := map[string]string{}
	for _, op := range doc.Operations {
		for _, p := range append(append([]*v3.Parameter(nil), op.PathItem.Parameters...), op.Op.Parameters...) {
			if p.In == "header" {
				placeholder[http.CanonicalHeaderKey(p.Name)] = parameterValue(p)
			}
		}
	}
	if doc.Model.Components != nil && doc.Model.Components.SecuritySchemes != nil {
		for _, s := range doc.Model.Components.SecuritySchemes.FromOldest() {
			switch s.Type {
			case "apiKey":
				creds = append(creds, cred{in: s.In, name: s.Name})
			case "http":
				creds = append(creds, cred{in: "authorization", scheme: s.Scheme})
			}
		}
	}
	return func(r *http.Request) {
		for _, c := range creds {
			switch c.in {
			case "header":
				if r.Header.Get(c.name) == "" {
					v, ok := placeholder[http.CanonicalHeaderKey(c.name)]
					if !ok {
						v = "contracttest-placeholder"
					}
					r.Header.Set(c.name, v)
				}
			case "query":
				q := r.URL.Query()
				q.Set(c.name, "contracttest-placeholder")
				r.URL.RawQuery = q.Encode()
			case "cookie":
				// A request cookie carries only name and value; the
				// attributes gosec asks for apply to Set-Cookie.
				r.AddCookie(&http.Cookie{Name: c.name, Value: "contracttest-placeholder"}) //nolint:gosec // request cookie
			case "authorization":
				if strings.EqualFold(c.scheme, "basic") {
					r.SetBasicAuth("contracttest", "placeholder")
				} else {
					r.Header.Set("Authorization", "Bearer contracttest-placeholder")
				}
			}
		}
	}
}
