package policy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/zerorayhq/zeroray/api"
	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
	"github.com/zerorayhq/zeroray/internal/ray/agent"
)

// IDs of the Edge API examples (api/proto/examples), so the contract suite
// runs against seeded data.
const (
	exToken   = "kA5x0uRZ7bS1oV3mW8qY2cE6tH9jL4nP0rT3vX6zB1d"
	exIDP     = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a71"
	exApp     = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a72"
	exGroup   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74"
	exPrevJTI = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a76"
	exIP      = "198.51.100.23"
	exUA      = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
)

// clock is a settable test clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// fakeApps is an in-memory contracts.ApplicationReader (WS1 stand-in).
type fakeApps struct {
	mu   sync.Mutex
	apps map[string]adminapi.Application
	fail error
}

func (f *fakeApps) put(a adminapi.Application) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.apps == nil {
		f.apps = map[string]adminapi.Application{}
	}
	f.apps[a.Id.String()] = a
}

func (f *fakeApps) GetApplication(_ context.Context, id string) (adminapi.Application, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return adminapi.Application{}, f.fail
	}
	a, ok := f.apps[id]
	if !ok {
		return adminapi.Application{}, contracts.ErrNotFound
	}
	return a, nil
}

// ListApplications pages two at a time to exercise cursors.
func (f *fakeApps) ListApplications(_ context.Context, opts contracts.ListOptions) (contracts.Page[adminapi.Application], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return contracts.Page[adminapi.Application]{}, f.fail
	}
	var ids []string
	for id := range f.apps {
		if id > opts.Cursor {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	var p contracts.Page[adminapi.Application]
	for i, id := range ids {
		if i == 2 {
			p.NextCursor = ids[1]
			break
		}
		p.Items = append(p.Items, f.apps[id])
	}
	return p, nil
}

func app(id, name, policyID string) adminapi.Application {
	a := adminapi.Application{
		Id: ptr(uuid.MustParse(id)), Name: name, Hostname: ptr(name + ".example.org"),
		Protocol: adminapi.ApplicationProtocolHttps, RayGroupId: uuid.MustParse(exGroup), Enabled: true,
	}
	if policyID != "" {
		a.PolicyId = ptr(uuid.MustParse(policyID))
	}
	return a
}

// fakeSessions resolves tokens like WS2's AuthService.
type fakeSessions struct {
	mu       sync.Mutex
	sessions map[string]*edgev1.Session
	store    *fakeSessionStore // receives the token hash of every session put
	err      error             // returned by every lookup when set
	after    func(call int)    // runs after each lookup, unlocked
	calls    int
}

func (f *fakeSessions) remove(token string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sessions, token)
}

func (f *fakeSessions) put(token string, s *edgev1.Session) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sessions == nil {
		f.sessions = map[string]*edgev1.Session{}
	}
	f.sessions[token] = s
	if f.store != nil {
		f.store.add(s.GetSessionId(), token)
	}
}

func (f *fakeSessions) GetSession(_ context.Context, req *edgev1.GetSessionRequest) (*edgev1.GetSessionResponse, error) {
	f.mu.Lock()
	f.calls++
	call, after, ferr := f.calls, f.after, f.err
	s, ok := f.sessions[req.GetSessionToken()]
	f.mu.Unlock()
	if after != nil {
		after(call)
	}
	if ferr != nil {
		return nil, ferr
	}
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "unknown session")
	}
	return &edgev1.GetSessionResponse{Session: s}, nil
}

func session(id, user string, groups ...string) *edgev1.Session {
	s := &edgev1.Session{
		SessionId: id,
		User:      &edgev1.User{UserId: user, IdpId: exIDP, Subject: "subject-" + user, Email: user + "@example.org"},
		Amr:       []string{"pwd", "otp"},
		CreatedAt: timestamppb.Now(), ExpiresAt: timestamppb.New(time.Now().Add(10 * time.Hour)),
	}
	for _, g := range groups {
		s.Groups = append(s.Groups, &edgev1.Group{GroupId: uuid.Must(uuid.NewV7()).String(), ExternalId: g, DisplayName: g})
	}
	return s
}

// exampleSession is the GetSessionResponse example of the contract.
func exampleSession(t testing.TB) *edgev1.Session {
	t.Helper()
	data, err := api.ProtoExamples.ReadFile("proto/examples/zeroray.edge.v1.GetSessionResponse.basic.json")
	if err != nil {
		t.Fatal(err)
	}
	var r edgev1.GetSessionResponse
	if err := protojson.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	return r.Session
}

// auditRecorder is a contracts.AuditSink (WS9 stand-in) that validates
// every event against api/schema/audit-event.json.
type auditRecorder struct {
	t      testing.TB
	mu     sync.Mutex
	events []map[string]any
	fail   error
	schema *jsonschema.Schema
}

func newAuditRecorder(t testing.TB) *auditRecorder {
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
	if err := c.AddResource("https://zeroray.dev/schema/audit-event.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("https://zeroray.dev/schema/audit-event.json")
	if err != nil {
		t.Fatal(err)
	}
	return &auditRecorder{t: t, schema: s}
}

func (a *auditRecorder) Append(_ context.Context, recs []*commonv1.AuditRecord) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail != nil {
		return a.fail
	}
	for _, r := range recs {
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
			a.t.Errorf("event_id %s differs from id %v", r.EventId, m["id"])
		}
		a.events = append(a.events, m)
	}
	return nil
}

func (a *auditRecorder) all() []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.events)
}

// fakeSigner is the WS11 GrantSigner over an in-memory Ed25519 key.
type fakeSigner struct {
	key      grant.Ed25519Signer
	from     time.Time
	fail     error
	broken   bool  // returns an empty token with a nil error
	signFail error // fails Sign (ConfigSigner)
}

// Sign implements contracts.ConfigSigner with the same key, over the
// SignedMessage input of ADR-0003 decision 5, without a certificate chain.
func (f *fakeSigner) Sign(_ context.Context, payloadType string, payload []byte) (*commonv1.SignedMessage, error) {
	if f.signFail != nil {
		return nil, f.signFail
	}
	return agent.SignMessage(f.key.Key, nil, payloadType, payload), nil
}

func newFakeSigner(t testing.TB, now time.Time) *fakeSigner {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeSigner{key: grant.Ed25519Signer{Key: priv}, from: now.Add(-time.Hour)}
}

func (f *fakeSigner) SignGrant(ctx context.Context, payload []byte) (string, string, error) {
	if f.fail != nil {
		return "", "", f.fail
	}
	if f.broken {
		return "", "", nil
	}
	tok, err := grant.SignPayload(ctx, f.key, payload)
	return tok, f.key.KeyID(), err
}

// keys returns the verification key of the signer.
func (f *fakeSigner) keys() []grant.Key {
	pub := f.key.Key.Public().(ed25519.PublicKey)
	return []grant.Key{{KID: f.key.KeyID(), Public: pub, NotBefore: f.from, NotAfter: f.from.Add(48 * time.Hour)}}
}

// fakeSessionStore is the WS2 SessionReader: it knows the token hash of
// every session put into fakeSessions, including ended ones.
type fakeSessionStore struct {
	mu     sync.Mutex
	hashes map[string][32]byte
}

func (f *fakeSessionStore) add(id, token string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hashes == nil {
		f.hashes = map[string][32]byte{}
	}
	f.hashes[id] = sha256.Sum256([]byte(token))
}

func (f *fakeSessionStore) GetSession(context.Context, string) (adminapi.Session, error) {
	return adminapi.Session{}, contracts.ErrNotFound
}

func (f *fakeSessionStore) SessionByTokenHash(context.Context, [32]byte) (adminapi.Session, error) {
	return adminapi.Session{}, contracts.ErrNotFound
}

func (f *fakeSessionStore) SessionTokenHash(_ context.Context, id string) ([32]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h, ok := f.hashes[id]
	if !ok {
		return [32]byte{}, contracts.ErrNotFound
	}
	return h, nil
}

// adminCtx is an Admin API request context of carol.
var adminCtx = contracts.WithPrincipal(context.Background(), contracts.Principal{Type: "admin_user", ID: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b01", Name: "carol@example.org"})

// harness wires a Service with fakes.
type harness struct {
	svc      *Service
	store    Store
	apps     *fakeApps
	sessions *fakeSessions
	tokens   *fakeSessionStore
	signer   *fakeSigner
	audit    *auditRecorder
	clock    *clock
}

func newHarness(t testing.TB, store Store) *harness {
	t.Helper()
	return newHarnessWith(t, store, nil)
}

// newHarnessWith is newHarness with a hook that adjusts the Config.
func newHarnessWith(t testing.TB, store Store, mod func(*Config)) *harness {
	t.Helper()
	if store == nil {
		store = NewMemoryStore()
	}
	now := time.Now().UTC().Truncate(time.Second)
	h := &harness{
		store: store, apps: &fakeApps{}, tokens: &fakeSessionStore{}, signer: newFakeSigner(t, now),
		audit: newAuditRecorder(t), clock: &clock{t: now},
	}
	h.sessions = &fakeSessions{store: h.tokens}
	var err error
	cfg := Config{
		Store: store, Signer: h.signer, Applications: h.apps, Sessions: h.sessions, SessionStore: h.tokens, Audit: h.audit,
		Now: h.clock.Now, Logger: slog.New(slog.DiscardHandler),
	}
	if mod != nil {
		mod(&cfg)
	}
	h.svc, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// createPolicy stores a policy through the Admin API handler and returns
// its ID; it fails the test on any refusal.
func (h *harness) createPolicy(t testing.TB, name, kind, root string) string {
	t.Helper()
	var doc adminapi.PolicyDocument
	if err := json.Unmarshal([]byte(`{"schema":"zeroray.policy/v1","root":`+root+`}`), &doc); err != nil {
		t.Fatal(err)
	}
	resp, err := h.svc.AdminHandlers().CreatePolicy(adminCtx, adminapi.CreatePolicyRequestObject{
		Body: &adminapi.PolicyCreate{Name: name, Kind: adminapi.PolicyCreateKind(kind), Document: doc},
	})
	if err != nil {
		t.Fatal(err)
	}
	ok, isOK := resp.(adminapi.CreatePolicy201JSONResponse)
	if !isOK {
		t.Fatalf("create %s: %+v", name, resp)
	}
	return ok.Body.Id.String()
}

func groupRule(groups ...string) string {
	b, _ := json.Marshal(groups)
	return `{"rule":"group","idp":"` + exIDP + `","in":` + string(b) + `}`
}

func userRule(subjects ...string) string {
	b, _ := json.Marshal(subjects)
	return `{"rule":"user","idp":"` + exIDP + `","in":` + string(b) + `}`
}

func reqCtx() *edgev1.RequestContext {
	return &edgev1.RequestContext{ClientIp: exIP, UserAgent: exUA, RequestId: "req-test-1"}
}
