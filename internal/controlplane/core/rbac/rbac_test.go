package rbac_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/rbac"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// access is the permission a role holds on an area in section 5.9.
type access int

const (
	none access = iota
	read
	write
)

type areaRule struct{ sa, pa, au access }

// section59 restates the role table of section 5.9, area by area, plus the
// decisions of ADR-0005 decision 3 where the specification is silent.
var section59 = map[string]areaRule{
	// Identity providers, certificates, system settings, SIEM export.
	"Identity providers": {write, read, read},
	"Certificates":       {write, read, read},
	"Settings":           {write, read, read},
	"SIEM destinations":  {write, read, read},
	// Ray groups, rays, enrollment tokens.
	"Ray groups":        {write, read, read},
	"Rays":              {write, read, read},
	"Enrollment tokens": {write, read, read},
	// Applications (address, protocol, ray group); the policy
	// assignment is an exception below.
	"Applications": {write, read, read},
	// Policies, sub-policies, policy assignment.
	"Policies": {read, write, read},
	// Active sessions: list and terminate.
	"Sessions": {write, write, read},
	// Audit log: read and search.
	"Audit events": {read, read, read},
	// Administrator role assignment.
	"Admin role mappings": {write, none, read},
	// ADR-0005: webhook endpoints are written by Policy Administrators.
	"Webhook endpoints": {read, write, read},
	// ADR-0005: API tokens are a role assignment.
	"API tokens": {write, none, read},
	// Dashboard and issues are read-only views for every role.
	"Dashboard": {read, read, read},
	"Issues":    {read, read, read},
	// Section 5.9: recordings are for Auditors and System Administrators;
	// ADR-0005: deletion by System Administrators only.
	"Recordings": {write, none, read},
	// Section 8.4, #128: data plane replicas are revoked by System
	// Administrators; every role may list them.
	"Data planes": {write, read, read},
	// The current principal and logout.
	"Admin authentication": {write, write, write},
	// ADR-0069 decision 5 (priority L): Policy Administrators decide access
	// requests and revoke temporary grants; the other roles read them.
	"Access requests":  {read, write, read},
	"Temporary grants": {read, write, read},
}

// accessApprover is the column of the fourth role, Access Approver (ADR-0069
// decision 5, FR-ADM-05, priority L): it may use these areas and nothing
// else. WS1 adds the role to rbac.Roles when it implements FR-ADM-05; until
// then the middleware test below covers the three version 1 roles only.
var accessApprover = map[string]access{
	"Access requests":      write,
	"Temporary grants":     write,
	"Admin authentication": write,
}

// exceptions are operations whose roles differ from their area's rule.
var exceptions = map[string][]rbac.Role{
	// Section 5.9: assignment belongs to Policy Administrators.
	"assignApplicationPolicy": {rbac.PolicyAdministrator},
	// ADR-0005: dry-run has no side effects and is open to all roles.
	"evaluatePolicy": {rbac.SystemAdministrator, rbac.PolicyAdministrator, rbac.Auditor},
	// ADR-0005 decision 12: Auditors export recordings.
	"exportRecording": {rbac.SystemAdministrator, rbac.Auditor},
	// FR-REC-04, #125: Auditors replay recordings.
	"startRecordingReplay": {rbac.SystemAdministrator, rbac.Auditor},
}

func expectedRoles(op *rbac.Operation) []rbac.Role {
	if r, ok := exceptions[op.ID]; ok {
		return r
	}
	rule := section59[op.Tag]
	need := read
	if op.Method != http.MethodGet {
		need = write
	}
	var out []rbac.Role
	for i, a := range []access{rule.sa, rule.pa, rule.au} {
		if a >= need {
			out = append(out, rbac.Roles[i])
		}
	}
	if a, ok := accessApprover[op.Tag]; ok && a >= need {
		out = append(out, adminapi.PrincipalRolesAccessApprover)
	}
	return out
}

// TestMatrixMatchesSection59 proves that the role lists in admin.yaml,
// from which the middleware is driven, state exactly the section 5.9 role
// table (FR-ADM-02).
func TestMatrixMatchesSection59(t *testing.T) {
	m := rbac.MustLoad()
	ops := m.Operations()
	if len(ops) < 80 {
		t.Fatalf("only %d operations loaded", len(ops))
	}
	for _, op := range ops {
		if op.Public() {
			if op.Tag != "Admin authentication" || !strings.HasPrefix(op.Path, "/auth/") {
				t.Errorf("%s is unauthenticated but not a login endpoint", op.ID)
			}
			continue
		}
		if _, ok := section59[op.Tag]; !ok {
			t.Errorf("%s: area %q has no section 5.9 rule", op.ID, op.Tag)
			continue
		}
		want := expectedRoles(op)
		got := slices.Clone(op.Roles)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s %s %s: roles %v, section 5.9 says %v", op.ID, op.Method, op.Path, got, want)
		}
	}
}

// examplePath fills path parameters with a valid UUIDv7.
func examplePath(path string) string {
	out := path
	for {
		i := strings.IndexByte(out, '{')
		if i < 0 {
			return out
		}
		j := strings.IndexByte(out, '}')
		val := "0190a5c4-1234-7abc-8def-0123456789ab"
		if out[i+1:j] == "version" {
			val = "1"
		}
		out = out[:i] + val + out[j+1:]
	}
}

// TestMiddlewareEnforcesMatrix proves, for every endpoint and each of the
// three roles, that the middleware allows or denies exactly as section 5.9
// states (WS1 acceptance criterion, FR-ADM-02), and that unauthenticated
// calls are refused before anything else.
func TestMiddlewareEnforcesMatrix(t *testing.T) {
	m := rbac.MustLoad()
	auth := rbac.AuthenticatorFunc(func(r *http.Request) (rbac.Principal, error) {
		role := rbac.Role(r.Header.Get("X-Test-Role"))
		if role == "" {
			return rbac.Principal{}, rbac.ErrUnauthenticated
		}
		return rbac.Principal{Roles: []rbac.Role{role}}, nil
	})
	reached := 0
	h := m.Middleware(auth, func(w http.ResponseWriter, _ *http.Request, err error) {
		switch {
		case errors.Is(err, rbac.ErrUnauthenticated):
			w.WriteHeader(http.StatusUnauthorized)
		case errors.Is(err, rbac.ErrForbidden):
			w.WriteHeader(http.StatusForbidden)
		case errors.Is(err, rbac.ErrMethodNotAllowed):
			w.WriteHeader(http.StatusMethodNotAllowed)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached++
		op, ok := rbac.OperationFrom(r.Context())
		if !ok || op.Path == "" {
			t.Error("operation missing from the context")
		}
		w.WriteHeader(http.StatusTeapot)
	}))
	call := func(method, path string, role rbac.Role) int {
		req := httptest.NewRequest(method, rbac.BasePath+path, strings.NewReader("{}"))
		if role != "" {
			req.Header.Set("X-Test-Role", string(role))
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, op := range m.Operations() {
		path := examplePath(op.Path)
		if op.Public() {
			if got := call(op.Method, path, ""); got != http.StatusTeapot {
				t.Errorf("%s: public endpoint answered %d", op.ID, got)
			}
			continue
		}
		if got := call(op.Method, path, ""); got != http.StatusUnauthorized {
			t.Errorf("%s without credentials: %d, want 401", op.ID, got)
		}
		allowed := expectedRoles(op)
		for _, role := range rbac.Roles {
			got := call(op.Method, path, role)
			if slices.Contains(allowed, role) {
				if got != http.StatusTeapot {
					t.Errorf("%s as %s: %d, section 5.9 allows it", op.ID, role, got)
				}
			} else if got != http.StatusForbidden {
				t.Errorf("%s as %s: %d, section 5.9 denies it (want 403)", op.ID, role, got)
			}
		}
	}
	if reached == 0 {
		t.Fatal("no request reached the handler")
	}
	if got := call(http.MethodGet, "/no-such-resource", rbac.SystemAdministrator); got != http.StatusNotFound {
		t.Errorf("unknown path: %d", got)
	}
	if got := call(http.MethodPut, "/applications", rbac.SystemAdministrator); got != http.StatusMethodNotAllowed {
		t.Errorf("wrong method: %d", got)
	}
}

// TestMatchPrefersLiteralSegments checks the custom-method routing of
// ADR-0007 decision 3.
func TestMatchPrefersLiteralSegments(t *testing.T) {
	m := rbac.MustLoad()
	for path, want := range map[string]string{
		"/audit-events:verify":                               "verifyAuditChain",
		"/audit-events/0190a5c4-1234-7abc-8def-0123456789ab": "getAuditEvent",
		"/rays/0190a5c4-1234-7abc-8def-0123456789ab:revoke":  "revokeRay",
	} {
		method := http.MethodGet
		if strings.HasSuffix(path, ":revoke") {
			method = http.MethodPost
		}
		op, _ := m.Match(method, path)
		if op == nil || op.ID != want {
			t.Errorf("%s matched %v, want %s", path, op, want)
		}
	}
	if op, _ := m.Match(http.MethodGet, "/rays/:revoke"); op != nil {
		t.Errorf("empty parameter matched %s", op.ID)
	}
}

// TestMiddlewareStoresContractPrincipal proves that the middleware hands
// the authenticated principal to every workstream's handlers through
// contracts.PrincipalFromContext, with the name fallback of section 5.9,
// and that public operations carry no principal (issue #51).
func TestMiddlewareStoresContractPrincipal(t *testing.T) {
	m := rbac.MustLoad()
	var got *contracts.Principal
	h := m.Middleware(rbac.AuthenticatorFunc(func(*http.Request) (rbac.Principal, error) {
		return rbac.Principal{ID: "0193a6f0-0000-7000-8000-00000000e010", Type: adminapi.PrincipalTypeApiToken,
			Roles: []rbac.Role{rbac.SystemAdministrator, rbac.PolicyAdministrator, rbac.Auditor}}, nil
	}), func(w http.ResponseWriter, _ *http.Request, err error) {
		t.Errorf("unexpected error %v", err)
		w.WriteHeader(http.StatusInternalServerError)
	})(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = nil
		if p, ok := contracts.PrincipalFromContext(r.Context()); ok {
			got = &p
		}
	}))
	var public, protected *rbac.Operation
	for _, op := range m.Operations() {
		switch {
		case op.Public() && public == nil:
			public = op
		case !op.Public() && protected == nil:
			protected = op
		}
	}
	if public == nil || protected == nil {
		t.Fatal("matrix lacks a public or a protected operation")
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(protected.Method, rbac.BasePath+examplePath(protected.Path), nil))
	if got == nil || got.Name != got.ID || got.Type != adminapi.PrincipalTypeApiToken {
		t.Fatalf("protected operation: principal %+v", got)
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(public.Method, rbac.BasePath+examplePath(public.Path), nil))
	if got != nil {
		t.Fatalf("public operation carries principal %+v", got)
	}
	for _, c := range []struct{ email, display, id, want string }{
		{"a@example.com", "Ann", "1", "a@example.com"},
		{"", "Ann", "1", "Ann"},
		{"", "", "1", "1"},
	} {
		if n := rbac.PrincipalName(c.email, c.display, c.id); n != c.want {
			t.Errorf("PrincipalName(%q, %q, %q) = %q, want %q", c.email, c.display, c.id, n, c.want)
		}
	}
}

type ctxAuth struct{ err error }

type markKey struct{}

func (c ctxAuth) AuthenticateAdmin(*http.Request) (rbac.Principal, error) {
	return rbac.Principal{}, errors.New("AuthenticateAdmin must not be called for a ContextAuthenticator")
}

func (c ctxAuth) AuthenticateAdminContext(r *http.Request) (context.Context, rbac.Principal, error) {
	if c.err != nil {
		return r.Context(), rbac.Principal{}, c.err
	}
	return context.WithValue(r.Context(), markKey{}, "ws2"), rbac.Principal{ID: "p", Roles: []rbac.Role{rbac.SystemAdministrator, rbac.PolicyAdministrator, rbac.Auditor}}, nil
}

// TestMiddlewareContextAuthenticator proves that the handlers see the
// context a ContextAuthenticator returns (WS2 keeps its own principal and
// the request source there, issue #31), and that a rate-limited caller is
// reported as ErrTooManyRequests (429) rather than unauthenticated
// (FR-ADM-03, IF-1 error model, section 8.3).
func TestMiddlewareContextAuthenticator(t *testing.T) {
	m := rbac.MustLoad()
	var protected *rbac.Operation
	for _, op := range m.Operations() {
		if !op.Public() {
			protected = op
			break
		}
	}
	serve := func(auth rbac.Authenticator) (any, error) {
		var gotErr error
		var mark any
		h := m.Middleware(auth, func(_ http.ResponseWriter, _ *http.Request, err error) { gotErr = err })(
			http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { mark = r.Context().Value(markKey{}) }))
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(protected.Method, rbac.BasePath+examplePath(protected.Path), nil))
		return mark, gotErr
	}
	if mark, err := serve(ctxAuth{}); err != nil || mark != "ws2" {
		t.Fatalf("authenticated: err %v, context mark %v", err, mark)
	}
	if _, err := serve(ctxAuth{err: problem.New(problem.KindTooManyRequests, "slow down")}); !errors.Is(err, rbac.ErrTooManyRequests) {
		t.Fatalf("rate limited: %v", err)
	}
	if _, err := serve(ctxAuth{err: problem.New(problem.KindUnauthenticated, "bad token")}); !errors.Is(err, rbac.ErrUnauthenticated) {
		t.Fatalf("bad credentials: %v", err)
	}
}
