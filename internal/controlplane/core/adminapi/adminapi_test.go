package adminapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zerorayhq/zeroray/internal/contracts/contracttest"
	"github.com/zerorayhq/zeroray/internal/contracts/oas"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/rbac"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// IDs used by the admin.yaml examples.
const (
	exampleGroupID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74"
	// examplePathID is the ResourceId example the contract suite puts in
	// every {id} path parameter.
	examplePathID = "0190a5c4-1234-7abc-8def-0123456789ab"
)

type harness struct {
	pool   *pgxpool.Pool
	server *adminapi.Server
	http   *httptest.Server
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	pool := coretest.StartDB(t)
	kp, err := envelope.NewRandomSoftwareProvider("test")
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	s := &adminapi.Server{
		Store:      store.New(pool),
		Auth:       coretest.Authenticator,
		Envelope:   env,
		BaseDomain: "access.example.com",
	}
	h, err := s.Handler()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &harness{pool: pool, server: s, http: srv}
}

// wsOneOperations are the operations WS1 implements (issue #30).
func wsOneOperations(t *testing.T) (ws1, others []string) {
	t.Helper()
	for _, op := range rbac.MustLoad().Operations() {
		switch op.Tag {
		case "Applications", "Ray groups", "Rays", "Settings":
			ws1 = append(ws1, op.ID)
		default:
			others = append(others, op.ID)
		}
	}
	return ws1, others
}

func seedExamples(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	if _, err := store.InsertRayGroup(ctx, pool, store.RayGroup{ID: exampleGroupID, Name: "prg-dc1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InsertRayGroup(ctx, pool, store.RayGroup{ID: examplePathID, Name: "prg-dc2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InsertRay(ctx, pool, store.Ray{
		ID: examplePathID, RayGroupID: exampleGroupID, Name: "prg-conn-1", AdminState: store.RayActive,
		SoftwareVersion: ptr("1.0.0"), EnrolledAt: ptr(time.Now()),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InsertApplication(ctx, pool, store.Application{
		ID: examplePathID, Name: "CRM", Slug: "crm", Protocol: "https", TargetHost: "crm.internal.example.com",
		TargetPort: 443, RayGroupID: exampleGroupID, Enabled: true, HTTPOptions: []byte(`{"tls_verify":true}`),
	}); err != nil {
		t.Fatal(err)
	}
}

// TestAdminAPIContract runs the IF-1 contract suite against the real
// Admin API for every operation WS1 implements (FR-ADM-03).
func TestAdminAPIContract(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	_, others := wsOneOperations(t)
	contracttest.RunREST(t, contracttest.RESTTarget{
		Contract: oas.Admin,
		BaseURL:  h.http.URL,
		Client:   h.http.Client(),
		Authenticate: func(r *http.Request) {
			r.Header.Set("Authorization", coretest.Token("sa", "pa", "au"))
		},
		// The other areas are implemented by WS2, WS3, WS9, WS10 and WS11 and
		// run their own suites; here they are not plugged in.
		Skip: others,
		RequireSuccess: []string{
			"listApplications", "createApplication", "getApplication",
			"listRayGroups", "createRayGroup", "getRayGroup",
			"listRays", "getRay", "revokeRay", "getSettings",
		},
	})
}

func ptr[T any](v T) *T { return &v }
