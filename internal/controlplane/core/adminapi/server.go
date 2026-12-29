// Package adminapi serves the Admin API (IF-1, api/openapi/admin.yaml) of
// the control plane: the generated strict chi server with the RBAC
// middleware (section 5.9), request validation against the contract,
// optimistic concurrency (ETag and If-Match) and RFC 9457 problem details.
//
// WS1 implements the Applications, Ray groups, Rays and
// Settings areas here (FR-ADM-03); a settings patch that sets
// policy.access_approver_idp_id must name an existing identity provider
// (FR-ADM-05, ADR-0069 decision 5). The other areas are implemented by WS2,
// WS3, WS9, WS10 and WS11 and plugged in through contracts.AdminHandlers;
// an area that is not plugged in yet answers 501 after authorization.
package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/pb33f/libopenapi-validator/helpers"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/contracts/oas"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminaudit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/rbac"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// RayRuntime reports the live state of rays from the tunnel map
// (section 5.4); nil means every ray is offline.
type RayRuntime interface {
	RayTunnels(rayID string) []RayTunnel
}

// RayTunnel is one tunnel a data plane replica holds to a ray.
type RayTunnel struct {
	ReplicaID   string
	Since       int64 // Unix seconds
	Draining    bool
	OpenStreams int
}

// Server implements the WS1 Admin API areas and assembles the full server.
type Server struct {
	Store  *store.Store
	Matrix *rbac.Matrix
	Auth   rbac.Authenticator
	// Envelope seals stored target credentials (NFR-SEC-04); nil refuses
	// stored credentials.
	Envelope *envelope.Envelope
	// BaseDomain forms application hostnames `<slug>.<base-domain>`.
	BaseDomain string
	// Hosted holds the areas of other workstreams; the WS1 areas are set by
	// Handler and must be left nil here.
	Hosted contracts.AdminHandlers
	// Revoker revokes the grants of a revoked ray (WS3); nil skips it.
	Revoker contracts.GrantRevoker
	// Certificates revokes the certificates of a revoked ray (WS11);
	// nil skips it.
	Certificates CertificateRevoker
	// RevocationQueued, when set, is called after a transaction queued an
	// application grant revocation, to wake the revocation job (ADR-0024).
	RevocationQueued func()
	// Policies validates policy assignments (WS3); nil skips the check.
	Policies contracts.PolicyReader
	// Identities validates Settings.policy.access_approver_idp_id (WS2,
	// FR-ADM-05, ADR-0069 decision 5); nil skips the check, which fails
	// closed at decision time for an ID that names no provider.
	Identities contracts.IdentityReader
	// Runtime supplies the online state of rays; may be nil.
	Runtime RayRuntime
	Logger  *slog.Logger

	contract *oas.Document
	// settingsCache serves Reader.GetCachedSettings (ADR-0089 decision 1).
	// It is created on first use, so a Server stays copyable; copies made
	// after that share it.
	settingsCache *settingsCache
	// clock replaces the clock of the settings cache (tests); nil is
	// time.Now.
	clock func() time.Time
}

func (s *Server) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// Handler returns the Admin API handler, mounted at rbac.BasePath.
func (s *Server) Handler() (http.Handler, error) {
	if s.Matrix == nil {
		m, err := rbac.Load()
		if err != nil {
			return nil, err
		}
		s.Matrix = m
	}
	if s.Auth == nil {
		s.Auth = rbac.DenyAll
	}
	if s.Logger == nil {
		s.Logger = slog.New(slog.DiscardHandler)
	}
	doc, err := oas.Load(oas.Admin)
	if err != nil {
		return nil, err
	}
	s.contract = doc

	handlers := s.Hosted
	handlers.ApplicationsHandlers = s
	handlers.RayGroupsHandlers = s
	handlers.RaysHandlers = s
	handlers.SettingsHandlers = s

	strict := adminapi.NewStrictHandlerWithOptions(handlers, []adminapi.StrictMiddlewareFunc{s.areaGuard}, adminapi.StrictHTTPServerOptions{
		RequestErrorHandlerFunc:  s.requestError,
		ResponseErrorHandlerFunc: s.writeError,
	})
	router := chi.NewRouter()
	router.NotFound(func(w http.ResponseWriter, r *http.Request) { s.writeError(w, r, rbac.ErrNotFound) })
	router.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) { s.writeError(w, r, rbac.ErrMethodNotAllowed) })
	router.Use(adminaudit.SourceMiddleware, s.Matrix.Middleware(s.Auth, s.writeError), s.validate)
	return adminapi.HandlerWithOptions(strict, adminapi.ChiServerOptions{
		BaseURL:          rbac.BasePath,
		BaseRouter:       router,
		ErrorHandlerFunc: s.requestError,
	}), nil
}

// provided reports whether the area of a tag has an implementation.
func (s *Server) provided(tag string) bool {
	h := s.Hosted
	switch tag {
	case "Applications", "Ray groups", "Rays", "Settings":
		return true
	case "Identity providers":
		return h.IdentityProvidersHandlers != nil
	case "Policies":
		return h.PoliciesHandlers != nil
	case "Enrollment tokens":
		return h.EnrollmentTokensHandlers != nil
	case "Certificates":
		return h.CertificatesHandlers != nil
	case "Data planes":
		return h.DataPlanesHandlers != nil
	case "Sessions":
		return h.SessionsHandlers != nil
	case "Audit events":
		return h.AuditEventsHandlers != nil
	case "SIEM destinations":
		return h.SIEMDestinationsHandlers != nil
	case "Webhook endpoints":
		return h.WebhookEndpointsHandlers != nil
	case "Admin role mappings":
		return h.AdminRoleMappingsHandlers != nil
	case "API tokens":
		return h.APITokensHandlers != nil
	case "Dashboard":
		return h.DashboardHandlers != nil
	case "Issues":
		return h.IssuesHandlers != nil
	case "Recordings":
		return h.RecordingsHandlers != nil
	case "Admin authentication":
		return h.AdminAuthenticationHandlers != nil
	case "Access requests":
		return h.AccessRequestsHandlers != nil
	case "Temporary grants":
		return h.TemporaryGrantsHandlers != nil
	}
	return false
}

// areaGuard answers 501 for areas whose workstream has not delivered its
// implementation yet, instead of calling a nil interface.
func (s *Server) areaGuard(next adminapi.StrictHandlerFunc, _ string) adminapi.StrictHandlerFunc {
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, req any) (any, error) {
		op, ok := rbac.OperationFrom(ctx)
		if !ok || !s.provided(op.Tag) {
			return nil, problem.New(problem.KindNotImplemented, "this operation is not available yet")
		}
		return next(ctx, w, r, req)
	}
}

// maxBody bounds Admin API request bodies.
const maxBody = 4 << 20

// validate checks the request against the contract before the generated
// code decodes it: a missing If-Match where the contract requires one is
// 428, malformed JSON 400, parameter violations 400 and body schema
// violations 422 with field errors (section 6.1, ADR-0005).
func (s *Server) validate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rop, ok := rbac.OperationFrom(r.Context())
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		op, ok := s.contract.Operation(rop.ID)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		if requiresIfMatch(op) && r.Header.Get("If-Match") == "" {
			s.writeError(w, r, preconditionRequired())
			return
		}
		var body []byte
		if r.Body != nil && r.Body != http.NoBody {
			var err error
			body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
			if err != nil {
				s.writeError(w, r, problem.New(problem.KindInvalidArgument, "request body too large or unreadable"))
				return
			}
			_ = r.Body.Close()
			if len(body) > 0 && !json.Valid(body) {
				s.writeError(w, r, problem.New(problem.KindInvalidArgument, "request body is not valid JSON"))
				return
			}
		}
		reset := func() {
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		}
		reset()
		valid, errs := s.contract.Validator.ValidateHttpRequestWithPathItem(r, op.PathItem, op.Path)
		reset()
		if !valid {
			var params, bodyErrs []problem.FieldError
			for _, e := range errs {
				if e == nil {
					continue
				}
				switch e.ValidationType {
				case helpers.SecurityValidation:
					// Credentials were checked by the RBAC middleware.
				case helpers.RequestBodyValidation:
					if len(e.SchemaValidationErrors) == 0 {
						bodyErrs = append(bodyErrs, problem.FieldError{Pointer: "", Detail: e.Message})
					}
					for _, se := range e.SchemaValidationErrors {
						if se == nil {
							continue
						}
						bodyErrs = append(bodyErrs, problem.FieldError{Pointer: pointer(se.InstancePath), Detail: se.Reason})
					}
				default:
					params = append(params, problem.FieldError{Pointer: "", Detail: e.Message})
				}
			}
			switch {
			case len(params) > 0:
				p := problem.New(problem.KindInvalidArgument, "request parameters do not match the contract")
				p.Fields = params
				s.writeError(w, r, p)
				return
			case len(bodyErrs) > 0:
				s.writeError(w, r, validationFailed(bodyErrs...))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func pointer(path []string) string {
	var b strings.Builder
	for _, p := range path {
		b.WriteByte('/')
		b.WriteString(strings.NewReplacer("~", "~0", "/", "~1").Replace(p))
	}
	return b.String()
}

func requiresIfMatch(op *oas.Operation) bool {
	for _, p := range op.Op.Parameters {
		if p != nil && p.In == "header" && strings.EqualFold(p.Name, "If-Match") && p.Required != nil && *p.Required {
			return true
		}
	}
	return false
}

// validationFailed is a 422 with field errors.
func validationFailed(errs ...problem.FieldError) error {
	return &httpProblem{status: http.StatusUnprocessableEntity, typeName: "validation-failed", code: "validation_failed",
		title: "Validation failed", detail: "the request does not pass validation", fields: errs}
}

// preconditionRequired is the 428 for a missing If-Match (section 6.1).
func preconditionRequired() error {
	return &httpProblem{status: http.StatusPreconditionRequired, typeName: "precondition-required", code: "precondition_required",
		title: "Precondition required", detail: "If-Match is required"}
}

// httpProblem is a problem whose status has no problem.Kind (405, 422,
// 428); internal/platform/problem covers the others.
type httpProblem struct {
	status                        int
	typeName, code, title, detail string
	fields                        []problem.FieldError
}

func (e *httpProblem) Error() string { return e.code + ": " + e.detail }

func fieldError(ptr, detail string) error {
	return validationFailed(problem.FieldError{Pointer: ptr, Detail: detail})
}

// requestError renders errors of the generated code (parameter binding,
// JSON decoding) as 400 problem details; a missing If-Match is 428.
func (s *Server) requestError(w http.ResponseWriter, r *http.Request, err error) {
	var rh *adminapi.RequiredHeaderError
	if errors.As(err, &rh) && strings.EqualFold(rh.ParamName, "If-Match") {
		s.writeError(w, r, preconditionRequired())
		return
	}
	s.writeError(w, r, problem.Wrap(err, problem.KindInvalidArgument, "the request does not match the contract"))
}

// writeError renders every error as RFC 9457 problem details.
func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, rbac.ErrUnauthenticated):
		err = problem.New(problem.KindUnauthenticated, "authentication required")
	case errors.Is(err, rbac.ErrTooManyRequests):
		err = problem.New(problem.KindTooManyRequests, "too many failed authentication attempts; retry later")
	case errors.Is(err, rbac.ErrForbidden):
		err = problem.New(problem.KindPermissionDenied, "your roles do not allow this operation")
	case errors.Is(err, rbac.ErrNotFound):
		err = problem.New(problem.KindNotFound, "no such resource")
	case errors.Is(err, rbac.ErrMethodNotAllowed):
		err = &httpProblem{status: http.StatusMethodNotAllowed, typeName: "method-not-allowed", code: "method_not_allowed", title: "Method not allowed", detail: "the resource does not support this method"}
	case errors.Is(err, store.ErrNotFound):
		err = problem.New(problem.KindNotFound, "no such resource")
	case errors.Is(err, store.ErrConflict):
		err = problem.Wrap(err, problem.KindConflict, "a resource with this name already exists")
	case errors.Is(err, store.ErrInUse):
		err = problem.Wrap(err, problem.KindConflict, "the resource is still in use")
	}
	if problem.KindOf(err) == problem.KindInternal && !errors.As(err, new(*httpProblem)) {
		s.Logger.ErrorContext(r.Context(), "admin api request failed", "operation", opID(r.Context()), "error", err)
	}
	var hp *httpProblem
	if errors.As(err, &hp) {
		d := problem.Details{Type: problem.TypeBase + hp.typeName, Title: hp.title, Status: hp.status, Detail: hp.detail,
			Code: hp.code, Errors: hp.fields, RequestID: logging.RequestID(r.Context()), Instance: r.URL.Path}
		w.Header().Set("Content-Type", problem.ContentType)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(hp.status)
		_ = json.NewEncoder(w).Encode(d)
		return
	}
	problem.Write(w, r, err)
}

func opID(ctx context.Context) string {
	if op, ok := rbac.OperationFrom(ctx); ok {
		return op.ID
	}
	return ""
}

// ETag returns the entity tag of a row version.
func ETag(version int64) string { return `"r` + strconv.FormatInt(version, 10) + `"` }

// checkIfMatch compares an If-Match header with the current entity tag;
// "*" matches any existing resource.
func checkIfMatch(header string, version int64) error {
	if header == "" {
		return nil
	}
	current := ETag(version)
	for _, v := range strings.Split(header, ",") {
		v = strings.TrimSpace(v)
		if v == "*" || v == current {
			return nil
		}
	}
	return problem.New(problem.KindPreconditionFailed, "the resource was changed; read it again")
}

func ptr[T any](v T) *T { return &v }

// rid converts a stored ID to the API type; stored IDs are always valid.
func rid(s string) adminapi.ResourceId { return uuid.MustParse(s) }

func ridp(s *string) *adminapi.ResourceId {
	if s == nil {
		return nil
	}
	return ptr(rid(*s))
}

func badRequest(err error) error { return problem.Wrap(err, problem.KindInvalidArgument, err.Error()) }

func (s *Server) revocationQueued() {
	if s.RevocationQueued != nil {
		s.RevocationQueued()
	}
}

// CertificateRevoker revokes the certificates of a ray: they enter
// the trust bundle's revocation list and cannot be renewed (FR-CON-05). It
// is implemented by WS11's pki.Service and wired inside the control plane
// binary, so it is not a contract (issue #37). It returns
// contracts.ErrNotFound for a ray without certificates.
type CertificateRevoker interface {
	RevokeRay(ctx context.Context, rayID, reason string) error
}
