// Package rbac holds the declarative role matrix of the Admin API (IF-1,
// section 5.9, FR-ADM-02) and the HTTP middleware that enforces it.
//
// The matrix is not written by hand: it is read from the
// x-zeroray-roles lists of api/openapi/admin.yaml (ADR-0005 decision 3),
// so the contract and the enforcement cannot drift. Every request is
// matched to its operation before any parameter or body is parsed;
// operations with an empty role list are the unauthenticated login
// endpoints, every other operation needs an authenticated principal holding
// at least one listed role.
package rbac

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/zerorayhq/zeroray/api"
	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// BasePath is the Admin API base path (section 6.1).
const BasePath = "/api/admin/v1"

// Role is an admin role of section 5.9, spelled as in the contract.
type Role = adminapi.PrincipalRoles

// The admin roles: the three of section 5.9 and Access Approver (priority
// L, FR-ADM-05, ADR-0069 decision 5), which may decide access requests and
// revoke temporary grants and nothing else.
const (
	SystemAdministrator = adminapi.PrincipalRolesSystemAdministrator
	PolicyAdministrator = adminapi.PrincipalRolesPolicyAdministrator
	Auditor             = adminapi.PrincipalRolesAuditor
	AccessApprover      = adminapi.PrincipalRolesAccessApprover
)

// Roles lists every role.
var Roles = []Role{SystemAdministrator, PolicyAdministrator, Auditor, AccessApprover}

// Operation is one Admin API operation with its allowed roles.
type Operation struct {
	ID     string // operationId
	Method string // upper case
	Path   string // template relative to BasePath
	Tag    string // resource area
	// Roles that may call the operation; empty for the unauthenticated
	// login endpoints.
	Roles    []Role
	segments []string
}

// Public reports whether the operation needs no authentication.
func (o *Operation) Public() bool { return len(o.Roles) == 0 }

// Allows reports whether a principal holding roles may call the operation.
func (o *Operation) Allows(roles []Role) bool {
	for _, r := range roles {
		if slices.Contains(o.Roles, r) {
			return true
		}
	}
	return false
}

// Matrix is the role matrix of every Admin API operation.
type Matrix struct {
	ops  []*Operation
	byID map[string]*Operation
}

// Load reads the matrix from the embedded Admin API contract.
func Load() (*Matrix, error) {
	data, err := fs.ReadFile(api.OpenAPI, "openapi/admin.yaml")
	if err != nil {
		return nil, err
	}
	return parse(data)
}

// MustLoad is Load that panics; the contract is embedded, so a failure is a
// build defect.
func MustLoad() *Matrix {
	m, err := Load()
	if err != nil {
		panic(err)
	}
	return m
}

var methods = []string{"get", "put", "post", "patch", "delete"}

func parse(data []byte) (*Matrix, error) {
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("rbac: parse admin.yaml: %w", err)
	}
	m := &Matrix{byID: map[string]*Operation{}}
	for path, item := range doc.Paths {
		for _, method := range methods {
			node, ok := item[method]
			if !ok {
				continue
			}
			var op struct {
				ID    string   `yaml:"operationId"`
				Tags  []string `yaml:"tags"`
				Roles *[]Role  `yaml:"x-zeroray-roles"`
			}
			if err := node.Decode(&op); err != nil {
				return nil, fmt.Errorf("rbac: %s %s: %w", method, path, err)
			}
			if op.ID == "" || op.Roles == nil {
				return nil, fmt.Errorf("rbac: %s %s: operationId and x-zeroray-roles are required", method, path)
			}
			for _, r := range *op.Roles {
				if !r.Valid() {
					return nil, fmt.Errorf("rbac: %s: unknown role %q", op.ID, r)
				}
			}
			o := &Operation{
				ID:       op.ID,
				Method:   strings.ToUpper(method),
				Path:     path,
				Roles:    *op.Roles,
				segments: strings.Split(strings.TrimPrefix(path, "/"), "/"),
			}
			if len(op.Tags) > 0 {
				o.Tag = op.Tags[0]
			}
			if _, dup := m.byID[o.ID]; dup {
				return nil, fmt.Errorf("rbac: duplicate operationId %q", o.ID)
			}
			m.ops = append(m.ops, o)
			m.byID[o.ID] = o
		}
	}
	// Literal templates before parameterized ones, so that
	// /audit-events:verify never matches /audit-events/{id}.
	sort.SliceStable(m.ops, func(i, j int) bool {
		pi, pj := strings.Count(m.ops[i].Path, "{"), strings.Count(m.ops[j].Path, "{")
		if pi != pj {
			return pi < pj
		}
		return m.ops[i].Path+m.ops[i].Method < m.ops[j].Path+m.ops[j].Method
	})
	return m, nil
}

// Operations returns every operation.
func (m *Matrix) Operations() []*Operation { return slices.Clone(m.ops) }

// Operation returns the operation with the given operationId.
func (m *Matrix) Operation(id string) (*Operation, bool) {
	o, ok := m.byID[id]
	return o, ok
}

// Match returns the operation that serves method and path (relative to
// BasePath). pathKnown reports whether any operation has this path, so a
// caller can tell 404 from 405.
func (m *Matrix) Match(method, path string) (op *Operation, pathKnown bool) {
	segs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for _, o := range m.ops {
		if !matchSegments(o.segments, segs) {
			continue
		}
		pathKnown = true
		if o.Method == method {
			return o, true
		}
	}
	return nil, pathKnown
}

// matchSegments matches path segments against template segments. A
// parameter matches one or more characters other than "/" and ":", so
// "{id}:revoke" matches "0193...:revoke" (ADR-0007 decision 3).
func matchSegments(tmpl, path []string) bool {
	if len(tmpl) != len(path) {
		return false
	}
	for i, t := range tmpl {
		if !matchSegment(t, path[i]) {
			return false
		}
	}
	return true
}

func matchSegment(tmpl, seg string) bool {
	for tmpl != "" {
		open := strings.IndexByte(tmpl, '{')
		if open < 0 {
			return tmpl == seg
		}
		if !strings.HasPrefix(seg, tmpl[:open]) {
			return false
		}
		seg = seg[open:]
		end := strings.IndexByte(tmpl, '}')
		if end < 0 {
			return false
		}
		tmpl = tmpl[end+1:]
		n := strings.IndexByte(seg, ':')
		if n < 0 {
			n = len(seg)
		}
		if n == 0 {
			return false
		}
		seg = seg[n:]
	}
	return seg == ""
}

// Principal is an authenticated caller of the Admin API (IF-1 Principal,
// internal/contracts.Principal).
type Principal = contracts.Principal

// ErrUnauthenticated is returned by an Authenticator when the request
// carries no valid credentials.
var ErrUnauthenticated = errors.New("rbac: unauthenticated")

// Authenticator turns an Admin API request into a principal: the admin
// session cookie together with the CSRF header for non-GET requests, or an
// API token (section 6.1, ADR-0005 decision 4). It is implemented by WS2.
// The signature is the one proposed on issue #30 for
// internal/contracts.AdminAuthenticator; until that contract exists WS1
// declares it here.
type Authenticator interface {
	AuthenticateAdmin(r *http.Request) (Principal, error)
}

// ContextAuthenticator is an Authenticator that also returns the request
// context it wants the handlers to see, for example with its own view of
// the caller and the request source for audit entries (WS2). The
// middleware prefers it over AuthenticateAdmin.
type ContextAuthenticator interface {
	Authenticator
	AuthenticateAdminContext(r *http.Request) (context.Context, Principal, error)
}

// AuthenticatorFunc adapts a function to Authenticator.
type AuthenticatorFunc func(r *http.Request) (Principal, error)

// AuthenticateAdmin implements Authenticator.
func (f AuthenticatorFunc) AuthenticateAdmin(r *http.Request) (Principal, error) { return f(r) }

// DenyAll is the fail-closed authenticator used until WS2's implementation
// is wired: every protected operation answers 401.
var DenyAll Authenticator = AuthenticatorFunc(func(*http.Request) (Principal, error) {
	return Principal{}, ErrUnauthenticated
})

type ctxKey struct{}

// WithPrincipal stores the principal and operation in ctx. For a protected
// operation it also stores the principal with contracts.WithPrincipal, so
// the handlers of every workstream read it with
// contracts.PrincipalFromContext. An empty Name falls back to the ID.
func WithPrincipal(ctx context.Context, p Principal, op *Operation) context.Context {
	if !op.Public() {
		if p.Name == "" {
			p.Name = p.ID
		}
		ctx = contracts.WithPrincipal(ctx, p)
	}
	return context.WithValue(ctx, ctxKey{}, &caller{principal: p, op: op})
}

// PrincipalName returns the name of a principal as section 5.9 defines it:
// the email address if known, else the display name, else the ID.
// Authenticators use it to fill Principal.Name.
func PrincipalName(email, displayName, id string) string {
	switch {
	case email != "":
		return email
	case displayName != "":
		return displayName
	}
	return id
}

type caller struct {
	principal Principal
	op        *Operation
}

// PrincipalFrom returns the authenticated principal of a request context.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	c, ok := ctx.Value(ctxKey{}).(*caller)
	if !ok || c.op.Public() {
		return Principal{}, false
	}
	return c.principal, true
}

// OperationFrom returns the matched operation of a request context.
func OperationFrom(ctx context.Context) (*Operation, bool) {
	c, ok := ctx.Value(ctxKey{}).(*caller)
	if !ok {
		return nil, false
	}
	return c.op, true
}

// Errors reported by the middleware to its error writer.
var (
	ErrForbidden = errors.New("rbac: the principal's roles do not allow this operation")
	// ErrTooManyRequests is reported when the authenticator refuses a
	// caller for too many failed attempts (problem.KindTooManyRequests).
	ErrTooManyRequests  = errors.New("rbac: too many failed authentication attempts")
	ErrNotFound         = errors.New("rbac: no such operation")
	ErrMethodNotAllowed = errors.New("rbac: method not allowed")
)

// Middleware enforces the matrix on every request below BasePath. It runs
// before routing and before parameters and bodies are parsed, so an
// unauthenticated or unauthorized caller learns nothing about input
// validation. writeErr renders ErrUnauthenticated, ErrTooManyRequests,
// ErrForbidden, ErrNotFound and ErrMethodNotAllowed as problem details.
func (m *Matrix) Middleware(auth Authenticator, writeErr func(http.ResponseWriter, *http.Request, error)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rel, ok := strings.CutPrefix(r.URL.Path, BasePath)
			if !ok || (rel != "" && rel[0] != '/') {
				writeErr(w, r, ErrNotFound)
				return
			}
			op, known := m.Match(r.Method, rel)
			if op == nil {
				if known {
					writeErr(w, r, ErrMethodNotAllowed)
				} else {
					writeErr(w, r, ErrNotFound)
				}
				return
			}
			var p Principal
			ctx := r.Context()
			if !op.Public() {
				var err error
				if ca, ok := auth.(ContextAuthenticator); ok {
					ctx, p, err = ca.AuthenticateAdminContext(r)
				} else {
					p, err = auth.AuthenticateAdmin(r)
				}
				if err != nil {
					if problem.KindOf(err) == problem.KindTooManyRequests {
						writeErr(w, r, ErrTooManyRequests)
					} else {
						writeErr(w, r, ErrUnauthenticated)
					}
					return
				}
				if !op.Allows(p.Roles) {
					writeErr(w, r, ErrForbidden)
					return
				}
			}
			next.ServeHTTP(w, r.WithContext(WithPrincipal(ctx, p, op)))
		})
	}
}
