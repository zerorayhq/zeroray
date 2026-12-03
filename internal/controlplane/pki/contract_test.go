package pki

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/go-chi/chi/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/contracts/contracttest"
	"github.com/zerorayhq/zeroray/internal/contracts/oas"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

var contractsListAll = contracts.ListOptions{Limit: 200}

// TestEnrollmentServiceContract runs the IF-2 Edge API contract suite
// against EnrollmentService (FR-CON-02). The other services belong to WS1,
// WS2, WS3 and WS9 and are skipped. The example requests carry example
// tokens and certificates the store does not know, so the suite expects
// documented refusals; the success paths are covered by the tests in
// enrollment_test.go.
func TestEnrollmentServiceContract(t *testing.T) {
	e := newEnv(t)
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	edgev1.RegisterEnrollmentServiceServer(srv, e.s.EnrollmentServer())
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	var skip []string
	for _, name := range []string{"AuthService", "AccessService", "ConfigService", "TunnelRegistryService", "TelemetryService", "RecordingService", "AccessRequestService"} {
		skip = append(skip, edgeMethods(t, "zeroray.edge.v1."+name)...)
	}
	contracttest.RunEdge(t, contracttest.EdgeTarget{Conn: conn, Skip: skip})
}

// TestAdminAPIContract runs the IF-1 contract suite against the WS11 areas
// (enrollment tokens and certificates) on the generated strict server, with
// a stand-in for WS1's authentication middleware and error handler.
func TestAdminAPIContract(t *testing.T) {
	e := newEnv(t)
	h := e.s.AdminHandlers()
	opts := adminapi.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			problem.Write(w, r, problem.Wrap(err, problem.KindInvalidArgument, "malformed request"))
		},
		ResponseErrorHandlerFunc: problem.Write,
	}
	strict := adminapi.NewStrictHandlerWithOptions(contracts.AdminHandlers{EnrollmentTokensHandlers: h, CertificatesHandlers: h}, nil, opts)
	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "" && r.Header.Get("Cookie") == "" {
				problem.Write(w, r, problem.New(problem.KindUnauthenticated, "credentials required"))
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	adminapi.HandlerWithOptions(strict, adminapi.ChiServerOptions{BaseURL: "/api/admin/v1", BaseRouter: router})
	ts := httptest.NewServer(router)
	t.Cleanup(ts.Close)

	doc, err := oas.Load(oas.Admin)
	if err != nil {
		t.Fatal(err)
	}
	mine := []string{"listEnrollmentTokens", "createEnrollmentToken", "getEnrollmentToken", "deleteEnrollmentToken",
		"listCertificates", "createCertificate", "getCertificate", "updateCertificate", "deleteCertificate", "renewCertificate"}
	var skip []string
	for _, op := range doc.Operations {
		if !slices.Contains(mine, op.ID) {
			skip = append(skip, op.ID) // other workstreams' areas
		}
	}
	contracttest.RunREST(t, contracttest.RESTTarget{
		Contract: oas.Admin, BaseURL: ts.URL, Client: ts.Client(),
		Authenticate:   contracttest.DummyCredentials(oas.Admin),
		Skip:           skip,
		RequireSuccess: []string{"listEnrollmentTokens", "createEnrollmentToken", "listCertificates"},
	})
}

func edgeMethods(t *testing.T, service string) []string {
	t.Helper()
	var out []string
	for _, info := range grpcServiceInfo(service) {
		out = append(out, "/"+service+"/"+info)
	}
	if len(out) == 0 {
		t.Fatalf("no methods for %s", service)
	}
	return out
}

func grpcServiceInfo(service string) []string {
	d, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(service))
	if err != nil {
		return nil
	}
	sd := d.(protoreflect.ServiceDescriptor)
	var out []string
	for i := 0; i < sd.Methods().Len(); i++ {
		out = append(out, string(sd.Methods().Get(i).Name()))
	}
	return out
}
