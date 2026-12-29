package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/zerorayhq/zeroray/api"
	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
	platformmetrics "github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/migrate"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// recordingAudit is an AuditSink that validates every event against the
// IF-8 schema and keeps it.
type recordingAudit struct {
	t      *testing.T
	schema *jsonschema.Schema
	mu     sync.Mutex
	events []map[string]any
	fail   bool
	// hang makes Append block until its context ends, like a store that
	// stopped answering; calls counts Append calls.
	hang  bool
	calls int
}

func newRecordingAudit(t *testing.T) *recordingAudit {
	t.Helper()
	data, err := api.Schemas.ReadFile("schema/audit-event.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	if err := c.AddResource("audit-event.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("audit-event.json")
	if err != nil {
		t.Fatal(err)
	}
	return &recordingAudit{t: t, schema: s}
}

func (a *recordingAudit) Append(ctx context.Context, records []*commonv1.AuditRecord) error {
	a.mu.Lock()
	a.calls++
	if a.hang {
		a.mu.Unlock()
		<-ctx.Done()
		return ctx.Err()
	}
	defer a.mu.Unlock()
	if a.fail {
		return context.DeadlineExceeded
	}
	for _, r := range records {
		inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(r.EventJson))
		if err != nil {
			a.t.Errorf("audit event is not JSON: %v", err)
			continue
		}
		if err := a.schema.Validate(inst); err != nil {
			a.t.Errorf("audit event violates IF-8: %v\n%s", err, r.EventJson)
		}
		var m map[string]any
		_ = json.Unmarshal(r.EventJson, &m)
		if m["id"] != r.EventId {
			a.t.Errorf("event_id %q differs from id %v", r.EventId, m["id"])
		}
		a.events = append(a.events, m)
	}
	return nil
}

// find returns the events of a class and action.
func (a *recordingAudit) find(class, action string) []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []map[string]any
	for _, e := range a.events {
		if e["class"] == class && e["action"] == action {
			out = append(out, e)
		}
	}
	return out
}

func (a *recordingAudit) all() []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]map[string]any(nil), a.events...)
}

type revocation struct{ kind, id, reason string }

// recordingRevoker is a GrantRevoker that records calls.
type recordingRevoker struct {
	mu    sync.Mutex
	calls []revocation
	fail  bool
}

func (r *recordingRevoker) record(kind, id, reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return context.DeadlineExceeded
	}
	r.calls = append(r.calls, revocation{kind, id, reason})
	return nil
}
func (r *recordingRevoker) RevokeSession(_ context.Context, id, reason string) error {
	return r.record("session", id, reason)
}
func (r *recordingRevoker) RevokeUser(_ context.Context, id, reason string) error {
	return r.record("user", id, reason)
}
func (r *recordingRevoker) RevokeApplication(_ context.Context, id string, reason edgev1.RevocationReason) error {
	return r.record("application", id, reason.String())
}
func (r *recordingRevoker) RevokeRay(_ context.Context, id, reason string) error {
	return r.record("ray", id, reason)
}
func (r *recordingRevoker) list() []revocation {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]revocation(nil), r.calls...)
}

// fakeSettings is a SettingsReader.
type fakeSettings struct {
	mu                    sync.Mutex
	idleSecs, absoluteSec int
	breakGlass            bool
	// approverIdP is Settings.policy.access_approver_idp_id ("" for null).
	approverIdP string
	// err, when set, is returned by GetSettings.
	err error
	// pool, when set, is acquired for every read, as the real settings
	// reader (WS1) takes a connection from the control plane pool.
	pool *pgxpool.Pool
}

func (f *fakeSettings) GetSettings(ctx context.Context) (adminapi.Settings, error) {
	if f.pool != nil {
		c, err := f.pool.Acquire(ctx)
		if err != nil {
			return adminapi.Settings{}, err
		}
		c.Release()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var s adminapi.Settings
	if f.err != nil {
		return s, f.err
	}
	s.BaseDomain = ptr("example.org")
	if f.idleSecs > 0 {
		s.Session.IdleTimeoutSeconds = ptr(f.idleSecs)
	}
	if f.absoluteSec > 0 {
		s.Session.AbsoluteLifetimeSeconds = ptr(f.absoluteSec)
	}
	s.BreakGlass.Enabled = ptr(f.breakGlass)
	if f.approverIdP != "" {
		id := uuid.MustParse(f.approverIdP)
		s.Policy.AccessApproverIdpId = &id
	}
	return s, nil
}

// fakeApps is an ApplicationReader with one application, crm.example.org.
type fakeApps struct{}

func (fakeApps) GetApplication(context.Context, string) (adminapi.Application, error) {
	return adminapi.Application{}, contracts.ErrNotFound
}
func (fakeApps) ListApplications(context.Context, contracts.ListOptions) (contracts.Page[adminapi.Application], error) {
	return contracts.Page[adminapi.Application]{Items: []adminapi.Application{
		{Enabled: true, Hostname: ptr("crm.example.org")},
		{Enabled: false, Hostname: ptr("old.example.org")},
	}}, nil
}

// syncBuffer collects log output from several goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}
func (b *syncBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.buf.String() }

type harness struct {
	t        *testing.T
	s        *Service
	db       *pgxpool.Pool
	clock    *fakeClock
	audit    *recordingAudit
	revoker  *recordingRevoker
	settings *fakeSettings
	logs     *syncBuffer
	client   edgev1.AuthServiceClient
	conn     *grpc.ClientConn
	cfg      Config
	kp       *envelope.SoftwareProvider
	metrics  *platformmetrics.ControlPlane
}

var portalURL = "https://portal.example.org"

// testTenant is the Entra ID tenant of seeded entra providers and of the
// Entra ID fixture (testdata/entra).
const testTenant = "8f6c2a3e-1b4d-4e5f-9a6b-7c8d9e0f1a2b"

// newHarness starts PostgreSQL, applies the repository migrations and
// creates the service with recording collaborators and an in-process Edge
// API AuthService server.
func newHarness(t *testing.T, mod func(*Config)) *harness {
	t.Helper()
	return newHarnessPool(t, mod, 0)
}

// newHarnessPool is newHarness with a pool of at most maxConns
// connections (0: pgx's default) that the fake settings reader also
// acquires, as the control plane binary wires it.
func newHarnessPool(t *testing.T, mod func(*Config), maxConns int32) *harness {
	t.Helper()
	dsn := pgtest.Start(t)
	ctx := context.Background()
	pcfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if maxConns > 0 {
		pcfg.MaxConns, pcfg.MinConns = maxConns, 0
	}
	pool, err := pgxpool.NewWithConfig(ctx, pcfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	migs, err := migrate.Load(os.DirFS(filepath.Join("..", "..", "..", "db", "migrations")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&migrate.Runner{Pool: pool}).Up(ctx, migs); err != nil {
		t.Fatal(err)
	}
	h := &harness{
		t:        t,
		db:       pool,
		clock:    &fakeClock{t: time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)},
		audit:    newRecordingAudit(t),
		revoker:  &recordingRevoker{},
		settings: &fakeSettings{pool: settingsPool(pool, maxConns)},
		logs:     &syncBuffer{},
		metrics:  platformmetrics.NewControlPlane(prometheus.NewRegistry()),
	}
	logger, err := logging.New(h.logs, logging.Options{Level: "debug", Component: "controlplane"})
	if err != nil {
		t.Fatal(err)
	}
	kp, err := envelope.NewRandomSoftwareProvider("test")
	if err != nil {
		t.Fatal(err)
	}
	h.kp = kp
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	h.cfg = Config{PortalURL: portalURL, AllowInsecureIssuers: true, LoginRatePerMinute: 1000}
	if mod != nil {
		mod(&h.cfg)
	}
	h.s, err = New(Deps{
		DB: pool, Envelope: env, Audit: h.audit, Revoker: h.revoker, Settings: h.settings,
		Applications: fakeApps{}, Logger: logger, Now: h.clock.Now, Metrics: h.metrics,
	}, h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	edgev1.RegisterAuthServiceServer(srv, h.s.AuthService())
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	h.conn = conn
	h.client = edgev1.NewAuthServiceClient(conn)
	return h
}

// settingsPool is the pool the fake settings reader acquires: only with a
// bounded pool, so the other tests keep their behavior.
func settingsPool(p *pgxpool.Pool, maxConns int32) *pgxpool.Pool {
	if maxConns > 0 {
		return p
	}
	return nil
}

// seedIdP inserts a provider with a chosen ID (the API assigns IDs; tests
// need the IDs of the contract examples).
func (h *harness) seedIdP(id string, f *fakeIdP, typ string, domains ...string) {
	h.t.Helper()
	ctx := context.Background()
	sealed, err := h.s.sealSecret(ctx, "identity_providers", id, "client_secret", f.clientSecret)
	if err != nil {
		h.t.Fatal(err)
	}
	var entra *entraSettings
	if typ == providerEntra {
		entra = &entraSettings{TenantID: testTenant, ResolveGroupOverage: true}
	}
	now := h.clock.Now()
	if domains == nil {
		domains = []string{}
	}
	if _, err := h.db.Exec(ctx, `INSERT INTO identity_providers (`+idpColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULL, NULL, true, $11, $11, 1, NULL)`,
		id, "IdP "+id[len(id)-4:], typ, f.issuer(), f.clientID, sealed, defaultScopes, defaultClaims(), entra, domains, now); err != nil {
		h.t.Fatal(err)
	}
}

var testContext = &edgev1.RequestContext{
	ClientIp:  "198.51.100.23",
	UserAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
	RequestId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a78",
}

// login runs flow A steps 1 to 3 for a user of the fake provider.
func (h *harness) login(f *fakeIdP, idpID, username, returnURL string) *edgev1.CompleteLoginResponse {
	h.t.Helper()
	ctx := context.Background()
	start, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpID, ReturnUrl: returnURL, Context: testContext})
	if err != nil {
		h.t.Fatalf("StartLogin: %v", err)
	}
	code, state := f.authorize(start.AuthorizationUrl, username)
	res, err := h.client.CompleteLogin(ctx, &edgev1.CompleteLoginRequest{
		Code: code, State: state, BrowserBinding: start.BrowserBinding, Context: testContext,
	})
	if err != nil {
		h.t.Fatalf("CompleteLogin: %v", err)
	}
	return res
}

func (h *harness) flush() {
	h.t.Helper()
	if err := h.s.Flush(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

// assertNoSecrets fails when any secret appears in the logs or in text
// (WS2 criterion: no IdP secret, token or refresh token in logs or Edge API
// responses).
func (h *harness) assertNoSecrets(where, text string, secrets []string) {
	h.t.Helper()
	for _, s := range secrets {
		if s != "" && strings.Contains(text, s) {
			h.t.Errorf("secret %.6s... appears in %s", s, where)
		}
	}
}

func groupNames(gs []*edgev1.Group) []string {
	out := make([]string, 0, len(gs))
	for _, g := range gs {
		out = append(out, g.ExternalId)
	}
	return out
}

func clientConn(h *harness) *grpc.ClientConn { return h.conn }

// edgeMethods lists the full method names of an Edge API service.
func edgeMethods(t *testing.T, service string) []string {
	t.Helper()
	d, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(service))
	if err != nil {
		t.Fatal(err)
	}
	sd := d.(protoreflect.ServiceDescriptor)
	var out []string
	for i := 0; i < sd.Methods().Len(); i++ {
		out = append(out, "/"+service+"/"+string(sd.Methods().Get(i).Name()))
	}
	return out
}
