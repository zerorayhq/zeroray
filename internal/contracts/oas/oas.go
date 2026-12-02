// Package oas loads the OpenAPI contracts embedded in package api and gives
// the REST fakes and contract test suites one view of their operations,
// examples and validators (issue #9).
package oas

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/pb33f/libopenapi"
	validator "github.com/pb33f/libopenapi-validator"
	vErrors "github.com/pb33f/libopenapi-validator/errors"
	"github.com/pb33f/libopenapi-validator/helpers"
	v3 "github.com/pb33f/libopenapi/datamodel/high/v3"

	"github.com/zerorayhq/zeroray/api"
)

// Names of the OpenAPI contracts in api/openapi.
const (
	Admin   = "admin"   // IF-1 Admin API
	Enroll  = "enroll"  // IF-4 Enrollment API, including data plane join
	Portal  = "portal"  // IF-6 Portal API
	Webhook = "webhook" // IF-9 webhook: verdict API and outbound verdict request
)

// Contracts lists every OpenAPI contract name.
var Contracts = []string{Admin, Enroll, Portal, Webhook}

// Document is one parsed OpenAPI contract.
type Document struct {
	Name      string
	Model     *v3.Document
	Validator validator.Validator
	// Operations in document order: paths first, then webhooks.
	Operations []*Operation

	byID map[string]*Operation
}

// Operation is one operation of a contract.
type Operation struct {
	ID     string
	Method string // upper case
	// Path is the path template relative to the server URL, for example
	// "/applications/{id}:launch". For a webhook it is "/" and Webhook is
	// the webhook name.
	Path     string
	Webhook  string
	PathItem *v3.PathItem
	Op       *v3.Operation
	// BasePath is the path of the server URL that applies to the operation
	// (operation, path or document level), for example "/api/portal/v1".
	BasePath string
}

// IsWebhook reports whether the operation is an outbound call that
// ZeroRay makes to an external endpoint.
func (o *Operation) IsWebhook() bool { return o.Webhook != "" }

var (
	loadOnce sync.Once
	loaded   map[string]*Document
	loadErr  error
)

// Load returns the named contract. Documents are parsed once per process
// and must be treated as read-only.
func Load(name string) (*Document, error) {
	loadOnce.Do(func() {
		loaded = map[string]*Document{}
		for _, n := range Contracts {
			d, err := parse(n)
			if err != nil {
				loadErr = err
				return
			}
			loaded[n] = d
		}
	})
	if loadErr != nil {
		return nil, loadErr
	}
	d, ok := loaded[name]
	if !ok {
		return nil, fmt.Errorf("oas: unknown contract %q", name)
	}
	return d, nil
}

func parse(name string) (*Document, error) {
	data, err := api.OpenAPI.ReadFile("openapi/" + name + ".yaml")
	if err != nil {
		return nil, err
	}
	doc, err := libopenapi.NewDocument(data)
	if err != nil {
		return nil, fmt.Errorf("oas: %s: %w", name, err)
	}
	m, err := doc.BuildV3Model()
	if err != nil {
		return nil, fmt.Errorf("oas: %s: build model: %w", name, err)
	}
	v, errs := validator.NewValidator(doc)
	if len(errs) > 0 {
		return nil, fmt.Errorf("oas: %s: validator: %v", name, errs)
	}
	d := &Document{Name: name, Model: &m.Model, Validator: v, byID: map[string]*Operation{}}
	docBase := serverPath(d.Model.Servers)
	add := func(path, webhook string, item *v3.PathItem) {
		base := docBase
		if len(item.Servers) > 0 {
			base = serverPath(item.Servers)
		}
		for method, op := range item.GetOperations().FromOldest() {
			b := base
			if len(op.Servers) > 0 {
				b = serverPath(op.Servers)
			}
			o := &Operation{
				ID: op.OperationId, Method: strings.ToUpper(method), Path: path,
				Webhook: webhook, PathItem: item, Op: op, BasePath: b,
			}
			if webhook != "" {
				o.BasePath = ""
			}
			d.Operations = append(d.Operations, o)
			d.byID[o.ID] = o
		}
	}
	if d.Model.Paths != nil && d.Model.Paths.PathItems != nil {
		for p, item := range d.Model.Paths.PathItems.FromOldest() {
			add(p, "", item)
		}
	}
	if d.Model.Webhooks != nil {
		for n, item := range d.Model.Webhooks.FromOldest() {
			add("/", n, item)
		}
	}
	return d, nil
}

// serverPath returns the path part of the first server URL, without
// variables in the host and without a trailing slash.
func serverPath(servers []*v3.Server) string {
	if len(servers) == 0 {
		return ""
	}
	u := servers[0].URL
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	i := strings.Index(u, "/")
	if i < 0 {
		return ""
	}
	return strings.TrimSuffix(u[i:], "/")
}

// Operation returns the operation with the given operationId.
func (d *Document) Operation(id string) (*Operation, bool) {
	o, ok := d.byID[id]
	return o, ok
}

// Webhook returns the operation of the named webhook.
func (d *Document) Webhook(name string) (*Operation, bool) {
	for _, o := range d.Operations {
		if o.Webhook == name {
			return o, true
		}
	}
	return nil, false
}

// Find returns the path operation that serves the request, or nil. It
// accepts paths with or without the server base path.
func (d *Document) Find(r *http.Request) *Operation {
	path := r.URL.Path
	for _, o := range d.Operations {
		if o.IsWebhook() || o.Method != r.Method {
			continue
		}
		for _, candidate := range []string{o.BasePath + o.Path, o.Path} {
			if MatchPath(candidate, path) {
				return o
			}
		}
	}
	return nil
}

// MatchPath reports whether path matches the template. A parameter matches
// one or more characters other than "/" and ":" so that templates like
// "/applications/{id}:launch" work.
func MatchPath(template, path string) bool {
	_, ok := PathParams(template, path)
	return ok
}

// PathParams matches path against the template and returns the path
// parameter values.
func PathParams(template, path string) (map[string]string, bool) {
	params := map[string]string{}
	for template != "" {
		open := strings.IndexByte(template, '{')
		if open < 0 {
			return params, template == path
		}
		if !strings.HasPrefix(path, template[:open]) {
			return nil, false
		}
		path = path[open:]
		end := strings.IndexByte(template, '}')
		if end < open {
			return nil, false
		}
		name := template[open+1 : end]
		template = template[end+1:]
		n := strings.IndexAny(path, "/:")
		if n < 0 {
			n = len(path)
		}
		if n == 0 {
			return nil, false
		}
		params[name] = path[:n]
		path = path[n:]
	}
	return params, path == ""
}

// Params returns the path parameters of a request served by the operation.
func (o *Operation) Params(r *http.Request) map[string]string {
	for _, candidate := range []string{o.BasePath + o.Path, o.Path} {
		if p, ok := PathParams(candidate, r.URL.Path); ok {
			return p
		}
	}
	return map[string]string{}
}

// ValidateRequest validates a request against the operation: path, query
// and header parameters, security presence and body. Security failures are
// reported separately so callers can answer 401 instead of 400.
func (d *Document) ValidateRequest(o *Operation, r *http.Request) (security, other []string) {
	var ok bool
	var errs []*validationErr
	// The validator's own router cannot tell "/policies/{id}" from
	// "/policies/{id}:evaluate" and does not route webhooks, so the
	// operation found by Find is passed in.
	ok, errs = wrap(d.Validator.ValidateHttpRequestWithPathItem(r, o.PathItem, o.Path))
	if ok {
		return nil, nil
	}
	for _, e := range errs {
		if e.kind == helpers.SecurityValidation {
			security = append(security, e.text)
		} else {
			other = append(other, e.text)
		}
	}
	return security, other
}

// ValidateResponse validates a response against the operation.
func (d *Document) ValidateResponse(o *Operation, r *http.Request, resp *http.Response) []string {
	var ok bool
	var errs []*validationErr
	ok, errs = wrap(d.Validator.GetResponseBodyValidator().ValidateResponseBodyWithPathItem(r, resp, o.PathItem, o.Path))
	if ok {
		return nil
	}
	out := make([]string, 0, len(errs))
	for _, e := range errs {
		out = append(out, e.text)
	}
	return out
}

// Example is a documented example body.
type Example struct {
	Name  string
	Media string
	Body  json.RawMessage
}

// Response is a documented response with its first example, if any.
type Response struct {
	Status  int
	Media   string // empty for a response without a body
	Example *Example
	Headers []string // names of documented response headers
}

// SuccessResponse returns the first documented 2xx response of the
// operation, preferring one with a JSON example; for an operation without
// a 2xx response the first 3xx response (redirects), and otherwise the
// first documented response (for example the 403 access-denied page).
func (o *Operation) SuccessResponse() (Response, bool) {
	var fallback *Response
	for _, r := range o.Responses() {
		if r.Status < 200 || r.Status > 299 {
			continue
		}
		if r.Example != nil {
			return r, true
		}
		if fallback == nil {
			c := r
			fallback = &c
		}
	}
	if fallback != nil {
		return *fallback, true
	}
	all := o.Responses()
	for _, r := range all {
		if r.Status >= 300 && r.Status <= 399 {
			return r, true
		}
	}
	if len(all) > 0 {
		return all[0], true
	}
	return Response{}, false
}

// Responses returns the documented responses with explicit status codes,
// ordered by status code.
func (o *Operation) Responses() []Response {
	if o.Op.Responses == nil || o.Op.Responses.Codes == nil {
		return nil
	}
	var out []Response
	for code, r := range o.Op.Responses.Codes.FromOldest() {
		status, err := strconv.Atoi(code)
		if err != nil || r == nil {
			continue
		}
		resp := Response{Status: status}
		if r.Headers != nil {
			for h := range r.Headers.KeysFromOldest() {
				resp.Headers = append(resp.Headers, h)
			}
		}
		if r.Content != nil {
			for media, mt := range r.Content.FromOldest() {
				resp.Media = media
				if ex := firstExample(media, mt); ex != nil {
					resp.Example = ex
					break
				}
			}
		}
		out = append(out, resp)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Status < out[j].Status })
	return out
}

// HasStatus reports whether the status is documented for the operation,
// explicitly or through a default response.
func (o *Operation) HasStatus(status int) bool {
	if o.Op.Responses == nil {
		return false
	}
	if o.Op.Responses.Default != nil {
		return true
	}
	if o.Op.Responses.Codes == nil {
		return false
	}
	_, ok := o.Op.Responses.Codes.Get(strconv.Itoa(status))
	return ok
}

// RequestExamples returns the documented JSON request body examples.
func (o *Operation) RequestExamples() []Example {
	if o.Op.RequestBody == nil || o.Op.RequestBody.Content == nil {
		return nil
	}
	var out []Example
	for media, mt := range o.Op.RequestBody.Content.FromOldest() {
		if !IsJSON(media) {
			continue
		}
		out = append(out, allExamples(media, mt)...)
	}
	return out
}

// HasJSONBody reports whether the operation takes a JSON request body.
func (o *Operation) HasJSONBody() bool {
	if o.Op.RequestBody == nil || o.Op.RequestBody.Content == nil {
		return false
	}
	for media := range o.Op.RequestBody.Content.KeysFromOldest() {
		if IsJSON(media) {
			return true
		}
	}
	return false
}

// IsJSON reports whether the media type is JSON.
func IsJSON(media string) bool {
	media = strings.TrimSpace(strings.SplitN(media, ";", 2)[0])
	return media == "application/json" || strings.HasSuffix(media, "+json")
}

func firstExample(media string, mt *v3.MediaType) *Example {
	if !IsJSON(media) {
		return nil
	}
	ex := allExamples(media, mt)
	if len(ex) == 0 {
		return nil
	}
	return &ex[0]
}

type decoder interface{ Decode(v any) error }

func allExamples(media string, mt *v3.MediaType) []Example {
	var out []Example
	add := func(name string, node any) {
		d, ok := node.(decoder)
		if !ok || reflect.ValueOf(d).IsNil() {
			return
		}
		var v any
		if err := d.Decode(&v); err != nil {
			return
		}
		b, err := json.Marshal(normalize(v))
		if err != nil {
			return
		}
		out = append(out, Example{Name: name, Media: media, Body: b})
	}
	if mt.Example != nil {
		add("example", mt.Example)
	}
	if mt.Examples != nil {
		for name, ex := range mt.Examples.FromOldest() {
			if ex != nil && ex.Value != nil {
				add(name, ex.Value)
			}
		}
	}
	return out
}

func normalize(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = normalize(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[fmt.Sprint(k)] = normalize(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = normalize(val)
		}
		return out
	default:
		return v
	}
}

type validationErr struct {
	kind string
	text string
}

func wrap(ok bool, errs []*vErrors.ValidationError) (bool, []*validationErr) {
	out := make([]*validationErr, 0, len(errs))
	for _, e := range errs {
		if e == nil {
			continue
		}
		text := e.Message
		if e.Reason != "" && e.Reason != e.Message {
			text += ": " + e.Reason
		}
		for _, se := range e.SchemaValidationErrors {
			if se != nil {
				text += "; " + se.FieldPath + " " + se.Reason
			}
		}
		out = append(out, &validationErr{kind: e.ValidationType, text: text})
	}
	return ok, out
}
