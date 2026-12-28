package identity

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/contracts/contracttest"
	"github.com/zerorayhq/zeroray/internal/contracts/oas"
	"github.com/zerorayhq/zeroray/internal/contracts/protocheck"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// TestAuthServiceContract covers IF-2 and the issue #31 criterion that the
// AuthService contract suite passes against the real implementation.
func TestAuthServiceContract(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.PortalURL = "https://portal.example.org" })
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-c", h.clock.Now)
	// The examples use this provider ID, crm.example.org as return URL and
	// alice@example.org for home realm discovery.
	h.seedIdP(idpA, f, providerKeycloak, "example.org")
	var skip []string
	for _, svc := range protocheck.EdgeServices {
		if svc == "zeroray.edge.v1.AuthService" {
			continue
		}
		skip = append(skip, edgeMethods(t, string(svc))...)
	}
	contracttest.RunEdge(t, contracttest.EdgeTarget{
		Conn: clientConn(h),
		Skip: skip,
		RequireOK: []string{
			edgev1.AuthService_StartLogin_FullMethodName,
			edgev1.AuthService_Logout_FullMethodName,
		},
	})
}

// adminServer serves the WS2 Admin API areas on the generated strict server,
// with a stand-in for WS1's authentication middleware that uses the real
// Authenticator.
func adminServer(t *testing.T, h *harness) *httptest.Server {
	t.Helper()
	handlers := contracts.AdminHandlers{
		IdentityProvidersHandlers:   h.s.IdentityProvidersHandlers(),
		SessionsHandlers:            h.s.SessionsHandlers(),
		APITokensHandlers:           h.s.APITokensHandlers(),
		AdminAuthenticationHandlers: h.s.AdminAuthenticationHandlers(),
		AdminRoleMappingsHandlers:   h.s.AdminRoleMappingsHandlers(),
	}
	public := []string{"GetAdminLoginOptions", "StartAdminLogin", "CompleteAdminLogin", "BreakGlassLogin"}
	auth := h.s.Authenticator()
	mw := func(next adminapi.StrictHandlerFunc, op string) adminapi.StrictHandlerFunc {
		return func(ctx context.Context, w http.ResponseWriter, r *http.Request, req any) (any, error) {
			src := contracts.RequestSource{ClientIP: "10.20.1.15", UserAgent: r.UserAgent()}
			ctx = contracts.WithRequestSource(ctx, src)
			if slices.Contains(public, op) {
				return next(ctx, w, r, req)
			}
			// Like WS1's middleware (cmd/controlplane): a bearer token, else
			// the admin session cookie, whose CSRF check is WS2's.
			var (
				p   contracts.Principal
				err error
			)
			if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
				p, err = auth.AuthenticateBearer(ctx, token, src)
			} else if c, cerr := r.Cookie(AdminSessionCookie); cerr == nil && c.Value != "" {
				p, err = auth.AuthenticateSession(ctx, c.Value, src)
			} else {
				err = problem.New(problem.KindUnauthenticated, "authentication required")
			}
			if err != nil {
				return nil, err
			}
			return next(contracts.WithPrincipal(ctx, p), w, r, req)
		}
	}
	si := adminapi.NewStrictHandlerWithOptions(handlers, []adminapi.StrictMiddlewareFunc{mw}, adminapi.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			problem.Write(w, r, problem.Wrap(err, problem.KindInvalidArgument, "malformed request"))
		},
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) { problem.Write(w, r, err) },
	})
	router := chi.NewRouter()
	// logging.Middleware gives every request an ID, as on the real
	// listeners (internal/platform/app).
	srv := httptest.NewServer(logging.Middleware(AdminRequestMiddleware(adminapi.HandlerWithOptions(si, adminapi.ChiServerOptions{
		BaseURL:    "/api/admin/v1",
		BaseRouter: router,
		ErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			problem.Write(w, r, problem.Wrap(err, problem.KindInvalidArgument, "malformed request"))
		},
	}))))
	t.Cleanup(srv.Close)
	return srv
}

const testBreakGlass = "test-only-break-glass-token-0123456789abcdef"

// TestAdminAPIContract covers IF-1 for the WS2 areas: the Admin API contract
// suite passes against the real handlers for identity providers, sessions,
// API tokens, admin authentication and admin role mappings (FR-ADM-02).
func TestAdminAPIContract(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass })
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-d", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice"})
	h.seedIdP(idpA, f, providerKeycloak)
	h.login(f, idpA, "alice", "")
	srv := adminServer(t, h)

	doc, err := oas.Load(oas.Admin)
	if err != nil {
		t.Fatal(err)
	}
	ws2 := []string{"Identity providers", "Sessions", "API tokens", "Admin authentication", "Admin role mappings"}
	var skip []string
	for _, op := range doc.Operations {
		if op.IsWebhook() {
			continue
		}
		mine := false
		for _, tag := range op.Op.Tags {
			mine = mine || slices.Contains(ws2, tag)
		}
		if !mine {
			skip = append(skip, op.ID)
		}
	}
	// The issuer of the create example is not reachable from the test; it
	// is only discovered at login, so create succeeds. The examples use the
	// fixed example IDs, which are not seeded: get, update and delete pass
	// with the documented 404 or 412.
	contracttest.RunREST(t, contracttest.RESTTarget{
		Contract: oas.Admin,
		BaseURL:  srv.URL,
		Client:   srv.Client(),
		Authenticate: func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+testBreakGlass)
		},
		Skip:           skip,
		RequireSuccess: []string{"listIdentityProviders", "createIdentityProvider", "listSessions", "listApiTokens", "createApiToken", "getAdminLoginOptions", "getCurrentPrincipal"},
	})
}
