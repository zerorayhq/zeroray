package pki

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/santhosh-tekuri/jsonschema/v6"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/migrate"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// repoRoot is the repository root, found from this file's location.
func repoRoot(t testing.TB) string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..")
}

// testDB returns a pool on a fresh database with all migrations applied.
// ZERORAY_TEST_DATABASE_URL points at an existing PostgreSQL server
// (local runs without Docker); otherwise pgtest starts one with
// Testcontainers.
func testDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	base := os.Getenv("ZERORAY_TEST_DATABASE_URL")
	if base == "" {
		base = pgtest.Start(t)
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(ctx) }()
	ensureAppRole(t, admin)
	name := "pki_" + strings.ReplaceAll(uuid.NewString()[:13], "-", "")
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	pool, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		if c, err := pgx.Connect(context.Background(), base); err == nil {
			_, _ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
			_ = c.Close(context.Background())
		}
	})
	migs, err := migrate.Load(os.DirFS(filepath.Join(repoRoot(t), "db", "migrations")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&migrate.Runner{Pool: pool}).Up(ctx, migs); err != nil {
		t.Fatal(err)
	}
	return pool
}

// appRole is the runtime role of ADR-0006. testDB creates it before the
// migrations run, so their conditional GRANTs apply as in a deployment.
const appRole = "zeroray_app"

// ensureAppRole creates the cluster-wide runtime role if it is missing. A
// concurrent creation by another test package is not an error.
func ensureAppRole(t *testing.T, c *pgx.Conn) {
	t.Helper()
	_, err := c.Exec(context.Background(), `DO $$ BEGIN
		IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '`+appRole+`') THEN
			CREATE ROLE `+appRole+` NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
		END IF; END $$`)
	if err == nil {
		return
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "42710" || pgErr.Code == "23505") {
		return
	}
	t.Fatal(err)
}

// appPool returns a pool on the same database as db whose connections act as
// the runtime role, so privileges are checked as in a deployment.
func appPool(t *testing.T, db *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	cfg := db.Config().Copy()
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE "+appRole)
		return err
	}
	p, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// clock is a movable test clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// auditRecorder is an AuditSink that validates every event against IF-8.
type auditRecorder struct {
	t      testing.TB
	mu     sync.Mutex
	events []map[string]any
	schema *jsonschema.Schema
}

func newAuditRecorder(t testing.TB) *auditRecorder {
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	path := filepath.Join(repoRoot(t), "api", "schema", "audit-event.json")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	doc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AddResource("audit-event.json", doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile("audit-event.json")
	if err != nil {
		t.Fatal(err)
	}
	return &auditRecorder{t: t, schema: sch}
}

func (a *auditRecorder) Append(_ context.Context, recs []*commonv1.AuditRecord) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range recs {
		v, err := jsonschema.UnmarshalJSON(strings.NewReader(string(r.GetEventJson())))
		if err != nil {
			a.t.Errorf("audit event is not JSON: %v", err)
			continue
		}
		if err := a.schema.Validate(v); err != nil {
			a.t.Errorf("audit event violates IF-8: %v\n%s", err, r.GetEventJson())
		}
		var m map[string]any
		_ = json.Unmarshal(r.GetEventJson(), &m)
		if m["id"] != r.GetEventId() {
			a.t.Errorf("event_id %q does not match id %v", r.GetEventId(), m["id"])
		}
		a.events = append(a.events, m)
	}
	return nil
}

// find returns events with action and outcome.
func (a *auditRecorder) find(action, outcome string) []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []map[string]any
	for _, e := range a.events {
		if e["action"] == action && e["outcome"] == outcome {
			out = append(out, e)
		}
	}
	return out
}

// hasReason reports whether an event with action and outcome failure names reason.
func (a *auditRecorder) hasReason(action, reason string) bool {
	for _, e := range a.find(action, "failure") {
		if d, ok := e["details"].(map[string]any); ok && d["reason"] == reason {
			return true
		}
	}
	return false
}

type notifyRecorder struct {
	mu      sync.Mutex
	reasons []string
}

func (n *notifyRecorder) ConfigChanged(_ context.Context, reason string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.reasons = append(n.reasons, reason)
	return nil
}

func (n *notifyRecorder) count() int { n.mu.Lock(); defer n.mu.Unlock(); return len(n.reasons) }

// groups is a RayReader that knows every group except deleted ones.
type groups struct {
	mu      sync.Mutex
	deleted map[string]bool
}

func (g *groups) GetRayGroup(_ context.Context, id string) (adminapi.RayGroup, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.deleted[id] {
		return adminapi.RayGroup{}, contracts.ErrNotFound
	}
	return adminapi.RayGroup{Name: "group"}, nil
}
func (g *groups) ListRayGroups(context.Context, contracts.ListOptions) (contracts.Page[adminapi.RayGroup], error) {
	return contracts.Page[adminapi.RayGroup]{}, nil
}
func (g *groups) GetRay(context.Context, string) (adminapi.Ray, error) {
	return adminapi.Ray{}, contracts.ErrNotFound
}
func (g *groups) delete(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.deleted == nil {
		g.deleted = map[string]bool{}
	}
	g.deleted[id] = true
}

// env is a PKI service wired to a fresh database, an in-memory key store
// and recording fakes.
type env struct {
	s      *Service
	db     *pgxpool.Pool
	keys   KeyStore
	audit  *auditRecorder
	notify *notifyRecorder
	groups *groups
	clock  *clock
	ctx    context.Context
}

func newEnv(t *testing.T, opts ...func(*Config, *Deps)) *env {
	t.Helper()
	db := testDB(t)
	kp, err := envelope.NewRandomSoftwareProvider("test-master")
	if err != nil {
		t.Fatal(err)
	}
	en, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{db: db, keys: NewMemoryKeyStore(), audit: newAuditRecorder(t), notify: &notifyRecorder{}, groups: &groups{},
		clock: &clock{t: time.Now().UTC().Truncate(time.Second)}, ctx: context.Background()}
	cfg := Config{TunnelEndpoints: []string{"tunnel.access.example.com:443"}, AllowSoftwareKeys: true, EnrollBurst: 1000}
	deps := Deps{DB: db, Keys: e.keys, Envelope: en, Audit: e.audit, Notifier: e.notify, Rays: e.groups,
		Now: e.clock.Now, Actor: func(context.Context) string { return "admin@example.com" }}
	for _, o := range opts {
		o(&cfg, &deps)
	}
	e.keys = deps.Keys
	s, err := New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Bootstrap(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.s = s
	return e
}

// rayKeys is what a ray generates for one CSR (IF-4).
type rayKeys struct {
	key     *ecdsa.PrivateKey
	csrPEM  string
	csrDER  []byte
	credKey []byte
}

func newRayKeys(t testing.TB) rayKeys {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ignored"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return rayKeys{key: key, csrDER: der, csrPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
		credKey: cred.PublicKey().Bytes()}
}

// proof signs the credential key proof with signer (the CSR key on enroll,
// the current certificate key on renew).
func (k rayKeys) proof(t testing.TB, signer *ecdsa.PrivateKey, label string, serial []byte) []byte {
	t.Helper()
	sig, err := ecdsa.SignASN1(rand.Reader, signer, proofDigest(label, k.credKey, k.csrDER, serial))
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func parsePEMCert(t testing.TB, s string) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		t.Fatalf("no PEM certificate in %q", s)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func poolFromPEM(t testing.TB, s string) *x509.CertPool {
	t.Helper()
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM([]byte(s)) {
		t.Fatal("CA bundle holds no certificate")
	}
	return p
}

func mustToken(t *testing.T, e *env, kind string, group *uuid.UUID, lifetime time.Duration) (enrollmentToken, string) {
	t.Helper()
	tok, secret, err := e.s.createToken(e.ctx, kind, group, "test", lifetime, "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	return tok, secret
}

func newGroup(t testing.TB) *uuid.UUID {
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return &id
}
