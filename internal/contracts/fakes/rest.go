package fakes

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/zerorayhq/zeroray/internal/contracts/oas"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// REST is an in-memory fake of one OpenAPI contract, served by an
// httptest server. Every request is validated against the contract
// (parameters, presence of the documented credentials, JSON body); an
// invalid request is answered with 400 (or 401 when credentials are
// missing) and recorded with its validation errors. Valid requests are
// answered by the handler registered for the operation or, without one,
// with the first documented 2xx response and its example. Every response a
// handler returns is validated against the contract too; an invalid one
// fails the test and is answered with 500.
type REST struct {
	// URL is the base URL of the fake. Requests may use paths with or
	// without the contract's server base path (for example both
	// URL+"/api/portal/v1/me" and URL+"/me" reach GetMe).
	URL string
	// Client talks to the fake.
	Client *http.Client

	t        testing.TB
	doc      *oas.Document
	srv      *httptest.Server
	mu       sync.Mutex
	handlers map[string]RESTHandler
	calls    []RESTCall
}

// RESTRequest is a validated request passed to a RESTHandler.
type RESTRequest struct {
	Operation  string // operationId, or the webhook name
	Method     string
	Path       string
	PathParams map[string]string
	Query      url.Values
	Header     http.Header
	Body       []byte
}

// Decode unmarshals the JSON body into v.
func (r *RESTRequest) Decode(v any) error { return json.Unmarshal(r.Body, v) }

// RESTResponse is what a RESTHandler answers. Body is marshaled as JSON
// unless it is a []byte or json.RawMessage, which are sent unchanged.
// ContentType defaults to the documented media type of the status.
type RESTResponse struct {
	Status      int
	Header      http.Header
	ContentType string
	Body        any
}

// RESTHandler answers one operation.
type RESTHandler func(*RESTRequest) RESTResponse

// RESTCall is one recorded request.
type RESTCall struct {
	Operation string // empty when no operation matched
	Request   RESTRequest
	Status    int
	// Invalid lists the contract violations of the request; empty for a
	// valid request.
	Invalid []string
}

// StartAdminAPI starts a fake of the IF-1 Admin API (api/openapi/admin.yaml).
func StartAdminAPI(t testing.TB) *REST { return StartREST(t, oas.Admin) }

// StartEnrollAPI starts a fake of the IF-4 Enrollment API, including the
// data plane join (api/openapi/enroll.yaml).
func StartEnrollAPI(t testing.TB) *REST { return StartREST(t, oas.Enroll) }

// StartPortalAPI starts a fake of the IF-6 Portal API, including the
// reserved /.zeroray/ paths of application hosts (api/openapi/portal.yaml).
func StartPortalAPI(t testing.TB) *REST { return StartREST(t, oas.Portal) }

// StartWebhookAPI starts a fake of the control plane's IF-9 verdict API
// (POST /api/webhook/v1/verdicts) and of an external webhook endpoint: a
// POST to "/" is validated as the outbound verdictRequest webhook.
func StartWebhookAPI(t testing.TB) *REST { return StartREST(t, oas.Webhook) }

// StartREST starts a fake of the named contract (see package oas) and
// stops it when the test ends.
func StartREST(t testing.TB, contract string) *REST {
	t.Helper()
	doc, err := oas.Load(contract)
	if err != nil {
		t.Fatalf("fakes: %v", err)
	}
	f := &REST{t: t, doc: doc, handlers: map[string]RESTHandler{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	f.URL = f.srv.URL
	f.Client = f.srv.Client()
	t.Cleanup(f.srv.Close)
	return f
}

// On registers the handler for an operationId (or webhook name),
// replacing any earlier one. It fails the test for an unknown operation.
func (f *REST) On(operation string, h RESTHandler) {
	f.t.Helper()
	if _, ok := f.operation(operation); !ok {
		f.t.Fatalf("fakes: %s has no operation %q", f.doc.Name, operation)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handlers[operation] = h
}

// Respond makes the operation answer every request with the status and
// body. Headers are given as name, value pairs.
func (f *REST) Respond(operation string, status int, body any, headers ...string) {
	f.t.Helper()
	if len(headers)%2 != 0 {
		f.t.Fatalf("fakes: Respond headers must be name, value pairs")
	}
	h := http.Header{}
	for i := 0; i < len(headers); i += 2 {
		h.Add(headers[i], headers[i+1])
	}
	f.On(operation, func(*RESTRequest) RESTResponse {
		return RESTResponse{Status: status, Header: h.Clone(), Body: body}
	})
}

// Calls returns the recorded requests in arrival order.
func (f *REST) Calls() []RESTCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]RESTCall(nil), f.calls...)
}

// CallsTo returns the recorded requests of one operation.
func (f *REST) CallsTo(operation string) []RESTCall {
	var out []RESTCall
	for _, c := range f.Calls() {
		if c.Operation == operation {
			out = append(out, c)
		}
	}
	return out
}

func (f *REST) operation(id string) (*oas.Operation, bool) {
	if o, ok := f.doc.Operation(id); ok {
		return o, true
	}
	return f.doc.Webhook(id)
}

func (f *REST) find(r *http.Request) *oas.Operation {
	if o := f.doc.Find(r); o != nil {
		return o
	}
	if r.Method == http.MethodPost && r.URL.Path == "/" {
		for _, o := range f.doc.Operations {
			if o.IsWebhook() && o.Method == http.MethodPost {
				return o
			}
		}
	}
	return nil
}

func (f *REST) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		problem.Write(w, r, problem.New(problem.KindInvalidArgument, "unreadable body"))
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	req := RESTRequest{
		Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(),
		Header: r.Header.Clone(), Body: body, PathParams: map[string]string{},
	}
	call := RESTCall{Request: req}
	record := func(status int) {
		call.Status = status
		f.mu.Lock()
		f.calls = append(f.calls, call)
		f.mu.Unlock()
	}

	op := f.find(r)
	if op == nil {
		call.Invalid = []string{fmt.Sprintf("%s %s is not an operation of %s", r.Method, r.URL.Path, f.doc.Name)}
		record(http.StatusNotFound)
		problem.Write(w, r, problem.New(problem.KindNotFound, "no such operation"))
		return
	}
	name := op.ID
	if op.IsWebhook() {
		name = op.Webhook
	}
	call.Operation = name
	req.Operation = name
	req.PathParams = op.Params(r)
	call.Request = req

	security, other := f.doc.ValidateRequest(op, r)
	r.Body = io.NopCloser(bytes.NewReader(body))
	if len(security) > 0 || len(other) > 0 {
		call.Invalid = append(security, other...)
		if len(security) > 0 {
			record(http.StatusUnauthorized)
			problem.Write(w, r, problem.New(problem.KindUnauthenticated, "%s", strings.Join(security, "; ")))
			return
		}
		record(http.StatusBadRequest)
		problem.Write(w, r, problem.New(problem.KindInvalidArgument, "%s", strings.Join(call.Invalid, "; ")))
		return
	}

	f.mu.Lock()
	h := f.handlers[name]
	f.mu.Unlock()
	var resp RESTResponse
	if h != nil {
		resp = h(&req)
	} else {
		resp = defaultResponse(op)
	}

	rec := httptest.NewRecorder()
	writeResponse(rec, op, resp)
	result := rec.Result()
	defer func() { _ = result.Body.Close() }()
	check := cloneResponse(result, rec.Body.Bytes())
	defer func() { _ = check.Body.Close() }()
	if errs := f.doc.ValidateResponse(op, r, check); len(errs) > 0 {
		f.t.Errorf("fakes: %s %s: response %d violates the contract: %s", f.doc.Name, name, result.StatusCode, strings.Join(errs, "; "))
		record(http.StatusInternalServerError)
		problem.Write(w, r, problem.New(problem.KindInternal, "fake response violates the contract"))
		return
	}
	record(result.StatusCode)
	for k, v := range result.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(result.StatusCode)
	_, _ = w.Write(rec.Body.Bytes())
}

func cloneResponse(r *http.Response, body []byte) *http.Response {
	c := *r
	c.Body = io.NopCloser(bytes.NewReader(body))
	return &c
}

// defaultResponse is the first documented 2xx response with its example.
func defaultResponse(op *oas.Operation) RESTResponse {
	r, ok := op.SuccessResponse()
	if !ok {
		return RESTResponse{Status: http.StatusNotImplemented}
	}
	out := RESTResponse{Status: r.Status, Header: http.Header{}}
	switch {
	case r.Example != nil:
		out.Body = r.Example.Body
		out.ContentType = r.Example.Media
	case r.Media != "" && !oas.IsJSON(r.Media):
		out.ContentType = r.Media
		out.Body = []byte("fake " + r.Media + " body")
		if strings.HasPrefix(r.Media, "text/html") {
			out.Body = []byte("<!doctype html><title>ZeroRay fake</title>")
		}
	}
	for _, h := range r.Headers {
		switch http.CanonicalHeaderKey(h) {
		case "Etag":
			out.Header.Set("ETag", `"1"`)
		case "Location":
			out.Header.Set("Location", "https://example.invalid/fake")
		}
	}
	return out
}

func writeResponse(w http.ResponseWriter, op *oas.Operation, resp RESTResponse) {
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	status := resp.Status
	if status == 0 {
		status = http.StatusOK
	}
	if resp.Body == nil {
		w.WriteHeader(status)
		return
	}
	var body []byte
	switch b := resp.Body.(type) {
	case []byte:
		body = b
	case json.RawMessage:
		body = b
	default:
		var err error
		if body, err = json.Marshal(b); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	}
	ct := resp.ContentType
	if ct == "" {
		ct = "application/json"
		for _, r := range op.Responses() {
			if r.Status == status && r.Media != "" {
				ct = r.Media
			}
		}
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
