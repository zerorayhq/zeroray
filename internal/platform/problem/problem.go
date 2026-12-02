// Package problem is the shared error model. An *Error carries a Kind that
// maps to both an HTTP status with an RFC 9457 problem details body and a gRPC
// status code, so REST (IF-1, IF-2 portal side, IF-4, IF-6) and gRPC (IF-2,
// IF-3) handlers report the same failure the same way.
//
// Internal details never reach clients: Write and GRPCStatus expose only the
// kind's title and the Detail the caller chose to make public; the wrapped
// cause is for logs.
package problem

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Kind classifies an error.
type Kind string

// Kinds and their mappings. The string value is the stable machine-readable
// code returned in the "code" member of the problem body.
const (
	KindInvalidArgument    Kind = "invalid_argument"
	KindUnauthenticated    Kind = "unauthenticated"
	KindPermissionDenied   Kind = "permission_denied"
	KindNotFound           Kind = "not_found"
	KindConflict           Kind = "conflict"
	KindPreconditionFailed Kind = "precondition_failed"
	KindTooManyRequests    Kind = "too_many_requests"
	KindUnavailable        Kind = "unavailable"
	KindDeadlineExceeded   Kind = "deadline_exceeded"
	KindNotImplemented     Kind = "not_implemented"
	KindInternal           Kind = "internal"
)

type mapping struct {
	http     int
	grpc     codes.Code
	title    string
	typeName string
}

// The type names are the generic problem types of the OpenAPI contracts
// (api/openapi/*.yaml); contracts define further, more specific types that a
// handler selects with Error.Type.
var mappings = map[Kind]mapping{
	KindInvalidArgument:    {http.StatusBadRequest, codes.InvalidArgument, "Invalid request", "bad-request"},
	KindUnauthenticated:    {http.StatusUnauthorized, codes.Unauthenticated, "Authentication required", "unauthenticated"},
	KindPermissionDenied:   {http.StatusForbidden, codes.PermissionDenied, "Permission denied", "forbidden"},
	KindNotFound:           {http.StatusNotFound, codes.NotFound, "Not found", "not-found"},
	KindConflict:           {http.StatusConflict, codes.AlreadyExists, "Conflict", "conflict"},
	KindPreconditionFailed: {http.StatusPreconditionFailed, codes.FailedPrecondition, "Precondition failed", "precondition-failed"},
	KindTooManyRequests:    {http.StatusTooManyRequests, codes.ResourceExhausted, "Too many requests", "rate-limited"},
	KindUnavailable:        {http.StatusServiceUnavailable, codes.Unavailable, "Service unavailable", "unavailable"},
	KindDeadlineExceeded:   {http.StatusGatewayTimeout, codes.DeadlineExceeded, "Deadline exceeded", "deadline-exceeded"},
	KindNotImplemented:     {http.StatusNotImplemented, codes.Unimplemented, "Not implemented", "not-implemented"},
	KindInternal:           {http.StatusInternalServerError, codes.Internal, "Internal error", "internal"},
}

// fromGRPC maps every gRPC code to a Kind, including codes no Kind produces.
var fromGRPC = func() map[codes.Code]Kind {
	m := map[codes.Code]Kind{
		codes.Canceled:   KindUnavailable,
		codes.Unknown:    KindInternal,
		codes.Aborted:    KindConflict,
		codes.OutOfRange: KindInvalidArgument,
		codes.DataLoss:   KindInternal,
	}
	for k, v := range mappings {
		m[v.grpc] = k
	}
	return m
}()

// Kinds returns all defined kinds.
func Kinds() []Kind {
	out := make([]Kind, 0, len(mappings))
	for k := range mappings {
		out = append(out, k)
	}
	return out
}

// HTTPStatus returns the HTTP status for k (500 for an unknown kind).
func (k Kind) HTTPStatus() int { return k.mapping().http }

// GRPCCode returns the gRPC code for k (Internal for an unknown kind).
func (k Kind) GRPCCode() codes.Code { return k.mapping().grpc }

// Title returns the fixed human-readable title of k.
func (k Kind) Title() string { return k.mapping().title }

func (k Kind) mapping() mapping {
	if m, ok := mappings[k]; ok {
		return m
	}
	return mappings[KindInternal]
}

// TypeBase is the prefix of the problem "type" URI: urn:zeroray:problem:
// followed by a lower-case kebab-case type name, in every contract and here.
// It is a URN, so it is not dereferenced, needs no domain and leaks no
// installation hostname.
const TypeBase = "urn:zeroray:problem:"

// TypeName returns the generic problem type name of k, for example
// "not-found".
func (k Kind) TypeName() string { return k.mapping().typeName }

// ContentType is the RFC 9457 media type.
const ContentType = "application/problem+json"

// Error is an error with a Kind and a client-safe detail.
type Error struct {
	Kind Kind
	// Detail is shown to clients; it must not contain secrets or internals.
	Detail string
	// Type optionally selects a more specific problem type name defined by
	// the contract, for example "validation-failed" or "csrf"; empty means
	// the kind's generic type name.
	Type string
	// Code optionally selects a more specific machine-readable code defined
	// by the contract, for example "etag_mismatch"; empty means the kind.
	Code string
	// Fields lists invalid request fields for KindInvalidArgument.
	Fields []FieldError
	// Err is the internal cause, logged but never returned to clients.
	Err error
}

// FieldError names one invalid request field, in the shape of the `errors`
// member of the OpenAPI Problem schema.
type FieldError struct {
	// Pointer is a JSON Pointer (RFC 6901) to the field in the request body,
	// or the name of the parameter.
	Pointer string `json:"pointer"`
	// Detail says what is wrong, without echoing secret values.
	Detail string `json:"detail"`
}

func (e *Error) Error() string {
	msg := string(e.Kind)
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *Error) Unwrap() error { return e.Err }

// New returns an *Error of kind k with a client-safe detail.
func New(k Kind, format string, args ...any) *Error {
	return &Error{Kind: k, Detail: fmt.Sprintf(format, args...)}
}

// Wrap returns an *Error of kind k with detail, keeping err as internal cause.
func Wrap(err error, k Kind, detail string) *Error {
	return &Error{Kind: k, Detail: detail, Err: err}
}

// KindOf returns the Kind of the first *Error in err's chain, or KindInternal.
func KindOf(err error) Kind {
	var pe *Error
	if errors.As(err, &pe) {
		return pe.Kind
	}
	return KindInternal
}

// Details is the RFC 9457 problem details body.
type Details struct {
	Type      string       `json:"type"`
	Title     string       `json:"title"`
	Status    int          `json:"status"`
	Detail    string       `json:"detail,omitempty"`
	Instance  string       `json:"instance,omitempty"`
	Code      string       `json:"code"`
	RequestID string       `json:"request_id,omitempty"`
	Errors    []FieldError `json:"errors,omitempty"`
}

// From builds the problem details for err. Errors that are not *Error become
// a generic internal error without detail.
func From(err error) Details {
	var pe *Error
	if !errors.As(err, &pe) {
		pe = &Error{Kind: KindInternal}
	}
	m := pe.Kind.mapping()
	kind := pe.Kind
	if _, ok := mappings[kind]; !ok {
		kind = KindInternal
	}
	typeName := m.typeName
	if pe.Type != "" && validName(pe.Type, '-') {
		typeName = pe.Type
	}
	code := string(kind)
	if pe.Code != "" && validName(pe.Code, '_') {
		code = pe.Code
	}
	return Details{
		Type:   TypeBase + typeName,
		Title:  m.title,
		Status: m.http,
		Detail: pe.Detail,
		Code:   code,
		Errors: pe.Fields,
	}
}

// validName reports whether s is a lower-case name with sep as separator,
// starting with a letter.
func validName(s string, sep rune) bool {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != sep {
			return false
		}
	}
	return true
}

// Write writes err as an application/problem+json response. The request ID
// from the request context and the request path are included.
func Write(w http.ResponseWriter, r *http.Request, err error) {
	d := From(err)
	if r != nil {
		d.RequestID = logging.RequestID(r.Context())
		d.Instance = r.URL.Path
	}
	w.Header().Set("Content-Type", ContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(d.Status)
	_ = json.NewEncoder(w).Encode(d)
}

// GRPCStatus converts err to a gRPC status error carrying the kind's code and
// the client-safe detail (or the title when there is none).
func GRPCStatus(err error) error {
	if err == nil {
		return nil
	}
	d := From(err)
	msg := d.Detail
	if msg == "" {
		msg = d.Title
	}
	return status.Error(KindOf(err).GRPCCode(), msg)
}

// FromGRPC converts a gRPC status error received from a peer back to *Error.
func FromGRPC(err error) *Error {
	if err == nil {
		return nil
	}
	s, _ := status.FromError(err)
	k, ok := fromGRPC[s.Code()]
	if !ok {
		k = KindInternal
	}
	return &Error{Kind: k, Detail: s.Message(), Err: err}
}
