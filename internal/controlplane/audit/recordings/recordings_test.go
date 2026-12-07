package recordings

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/platform/migrate"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

var testdata = filepath.Join("..", "..", "..", "..", "api", "spec", "testdata", "recording")

// vectorChunks is a *.chunks.json file of api/spec/testdata/recording.
type vectorChunks struct {
	RecordingID string `json:"recording_id"`
	KeyHex      string `json:"key_hex"`
	Chunks      []struct {
		Sequence   uint64 `json:"sequence"`
		Plaintext  string `json:"plaintext_sha256"`
		Ciphertext string `json:"ciphertext_base64"`
	} `json:"chunks"`
	FinalChunkCount uint64 `json:"final_chunk_count"`
	ChunkList       string `json:"chunk_list_sha256"`
}

func loadVector(t *testing.T, name string) (vectorChunks, []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(testdata, name+".chunks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vectorChunks
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(filepath.Join(testdata, name+".guac"))
	if err != nil {
		t.Fatal(err)
	}
	return v, file
}

// testKeys wraps recording keys with a TEST-ONLY AES-GCM key in place of
// the PKCS#11 master key.
type testKeys struct{ aead cipher.AEAD }

func newTestKeys() *testKeys {
	k := sha256.Sum256([]byte("zeroray TEST-ONLY recording wrap key"))
	b, _ := aes.NewCipher(k[:])
	g, _ := cipher.NewGCM(b)
	return &testKeys{aead: g}
}

func (k *testKeys) Seal(_ context.Context, pt, ad []byte) ([]byte, error) {
	n := make([]byte, k.aead.NonceSize())
	_, _ = rand.Read(n)
	return k.aead.Seal(n, n, pt, ad), nil
}

func (k *testKeys) Open(_ context.Context, sealed, ad []byte) ([]byte, error) {
	ns := k.aead.NonceSize()
	if len(sealed) < ns {
		return nil, errors.New("short")
	}
	return k.aead.Open(nil, sealed[:ns], sealed[ns:], ad)
}

type fakeSessions struct{ byHash map[[32]byte]adminapi.Session }

func (f *fakeSessions) GetSession(context.Context, string) (adminapi.Session, error) {
	return adminapi.Session{}, contracts.ErrNotFound
}

func (f *fakeSessions) SessionByTokenHash(_ context.Context, h [32]byte) (adminapi.Session, error) {
	s, ok := f.byHash[h]
	if !ok {
		return adminapi.Session{}, contracts.ErrNotFound
	}
	return s, nil
}

func (f *fakeSessions) SessionTokenHash(context.Context, string) ([32]byte, error) {
	return [32]byte{}, contracts.ErrNotFound
}

type fakeApps struct {
	m map[string]adminapi.Application
}

func (f *fakeApps) GetApplication(_ context.Context, id string) (adminapi.Application, error) {
	a, ok := f.m[id]
	if !ok {
		return adminapi.Application{}, contracts.ErrNotFound
	}
	return a, nil
}

func (f *fakeApps) ListApplications(context.Context, contracts.ListOptions) (contracts.Page[adminapi.Application], error) {
	return contracts.Page[adminapi.Application]{}, nil
}

const (
	sessionToken = "test-only-session-token"
	appSSH       = "0193a6f0-0000-7000-8000-00000000a002"
	appOff       = "0193a6f0-0000-7000-8000-00000000a003"
	sessionID    = "0193a6f0-0000-7000-8000-00000000d001"
	userID       = "0193a6f0-0000-7000-8000-00000000e001"
	idpID        = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a71"
)

func remoteApp(id, name, proto, mode string, retention *int) adminapi.Application {
	raw, _ := json.Marshal(map[string]any{
		"id": id, "name": name, "protocol": proto, "hostname": name + ".example.test",
		"remote": map[string]any{"recording": map[string]any{"mode": mode, "retention_days": retention}},
	})
	var app adminapi.Application
	if err := json.Unmarshal(raw, &app); err != nil {
		panic(err)
	}
	return app
}

func ptr[T any](v T) *T { return &v }

// gatedObjects holds the first Get until gate is closed, after signalling
// entered; later Gets pass straight through.
type gatedObjects struct {
	ObjectStore
	entered, gate chan struct{}
	once          sync.Once
}

func (g *gatedObjects) Get(ctx context.Context, key string) ([]byte, error) {
	first := false
	g.once.Do(func() { first = true })
	if first {
		close(g.entered)
		<-g.gate
	}
	return g.ObjectStore.Get(ctx, key)
}

func fmtBool(b *bool) string {
	if b == nil {
		return "null"
	}
	return fmt.Sprint(*b)
}

// env is one migrated database with a recording store, the audit store it
// anchors in, and a gRPC client for IF-10.
type env struct {
	app     *pgxpool.Pool
	owner   *pgxpool.Pool
	audit   *audit.Store
	svc     *Service
	objects *MemoryObjects
	client  edgev1.RecordingServiceClient
	clock   *atomic.Pointer[time.Time]
}

type cluster struct {
	dsn string
	n   atomic.Int32
}

const appPassword = "test-only-app"

func startCluster(t *testing.T) *cluster {
	t.Helper()
	dsn := pgtest.Start(t)
	root := newPool(t, dsn)
	if _, err := root.Exec(t.Context(), "CREATE ROLE zeroray_app LOGIN PASSWORD '"+appPassword+"' NOSUPERUSER NOCREATEDB NOCREATEROLE"); err != nil {
		t.Fatal(err)
	}
	return &cluster{dsn: dsn}
}

func newPool(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

var baseTime = time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)

func (c *cluster) newEnv(t *testing.T) *env {
	t.Helper()
	return c.newEnvKeys(t, newTestKeys())
}

// newEnvKeys is newEnv with keys sealing the recording keys.
func (c *cluster) newEnvKeys(t *testing.T, keys KeySealer) *env {
	t.Helper()
	ctx := t.Context()
	name := fmt.Sprintf("rec_%d", c.n.Add(1))
	if _, err := newPool(t, c.dsn).Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(c.dsn)
	u.Path = "/" + name
	owner := newPool(t, u.String())
	if _, err := owner.Exec(ctx, "GRANT USAGE ON SCHEMA public TO zeroray_app"); err != nil {
		t.Fatal(err)
	}
	migs, err := migrate.Load(os.DirFS("../../../../db/migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&migrate.Runner{Pool: owner}).Up(ctx, migs); err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("zeroray_app", appPassword)
	app := newPool(t, u.String())
	store, err := audit.New(app, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	user := adminapi.UserRef{Id: uuid.MustParse(userID), IdpId: uuid.MustParse(idpID), Subject: "alice", DisplayName: ptr("Alice")}
	sess := adminapi.Session{Id: uuid.MustParse(sessionID), User: user, ExpiresAt: baseTime.Add(24 * time.Hour)}
	clock := &atomic.Pointer[time.Time]{}
	now := baseTime
	clock.Store(&now)
	objs := NewMemoryObjects()
	svc, err := New(Deps{
		Pool: app, Objects: objs, Keys: keys,
		Sessions: &fakeSessions{byHash: map[[32]byte]adminapi.Session{sha256.Sum256([]byte(sessionToken)): sess}},
		Applications: &fakeApps{m: map[string]adminapi.Application{
			appSSH: remoteApp(appSSH, "Ops bastion", "ssh", "required", ptr(30)),
			appOff: remoteApp(appOff, "Lab", "vnc", "off", nil),
		}},
		Audit:   store,
		Metrics: prometheus.NewRegistry(),
		Now:     func() time.Time { return *clock.Load() },
	})
	if err != nil {
		t.Fatal(err)
	}
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	edgev1.RegisterRecordingServiceServer(srv, svc)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &env{app: app, owner: owner, audit: store, svc: svc, objects: objs, client: edgev1.NewRecordingServiceClient(conn), clock: clock}
}

func (e *env) advance(d time.Duration) {
	n := e.clock.Load().Add(d)
	e.clock.Store(&n)
}

// open opens a recording of appSSH with the given recording ID and key, as
// the data plane does, and returns the key it unsealed.
func (e *env) open(t *testing.T, id string, key []byte) []byte {
	t.Helper()
	e.svc.newID = func() string { return id }
	e.svc.rand = bytes.NewReader(key)
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := e.client.OpenRecording(t.Context(), &edgev1.OpenRecordingRequest{
		SessionToken: sessionToken, ApplicationId: appSSH, GrantJti: "0193a6f0-0000-7000-8000-00000000f001",
		Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, RecipientPublicKey: priv.PublicKey().Bytes(),
		StartedAt: timestamppb.New(baseTime), RequestId: "req-7f3a9c30",
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetRecordingId() != id || resp.GetMode() != edgev1.RecordingMode_RECORDING_MODE_REQUIRED ||
		resp.GetMaxChunkBytes() != MaxChunkPlaintext || resp.GetAckTimeout().AsDuration() != 10*time.Second {
		t.Fatalf("open response %+v", resp)
	}
	hk, _ := hpke.NewDHKEMPrivateKey(priv)
	r, err := hpke.NewRecipient(resp.GetEncapsulatedKey(), hk, hpke.HKDFSHA256(), hpke.AES256GCM(), keyInfo(uuid.MustParse(id)))
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Open(nil, resp.GetSealedKey())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

type chunk struct {
	seq uint64
	ct  []byte
	sum []byte
}

func vectorChunkList(t *testing.T, v vectorChunks) []chunk {
	t.Helper()
	var out []chunk
	for _, c := range v.Chunks {
		ct, _ := base64.StdEncoding.DecodeString(c.Ciphertext)
		sum, _ := hex.DecodeString(c.Plaintext)
		out = append(out, chunk{seq: c.Sequence, ct: ct, sum: sum})
	}
	return out
}

// write sends chunks on one stream and returns the acknowledged sequence
// numbers and the stream's final error.
func (e *env) write(t *testing.T, id string, chunks []chunk) ([]uint64, error) {
	t.Helper()
	st, err := e.client.WriteChunks(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var acks []uint64
	for _, c := range chunks {
		if err := st.Send(&edgev1.WriteChunksRequest{RecordingId: id, Sequence: c.seq, Ciphertext: c.ct, PlaintextSha256: c.sum}); err != nil {
			break
		}
		resp, err := st.Recv()
		if err != nil {
			return acks, err
		}
		acks = append(acks, resp.GetSequence())
	}
	_ = st.CloseSend()
	_, err = st.Recv()
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return acks, err
}

func (e *env) events(t *testing.T, action string) []map[string]any {
	t.Helper()
	rows, err := e.app.Query(t.Context(), "SELECT event FROM audit_events WHERE action = $1 ORDER BY seq", action)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		var m map[string]any
		_ = json.Unmarshal([]byte(s), &m)
		out = append(out, m)
	}
	return out
}

func (e *env) recordVector(t *testing.T, name string) (vectorChunks, []byte) {
	t.Helper()
	v, file := loadVector(t, name)
	key, _ := hex.DecodeString(v.KeyHex)
	if got := e.open(t, v.RecordingID, key); !bytes.Equal(got, key) {
		t.Fatal("unsealed key differs")
	}
	if _, err := e.write(t, v.RecordingID, vectorChunkList(t, v)); err != nil {
		t.Fatal(err)
	}
	e.advance(2 * time.Minute) // the server clock passes the reported end time
	if _, err := e.client.CloseRecording(t.Context(), &edgev1.CloseRecordingRequest{
		RecordingId: v.RecordingID, Reason: edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_USER_DISCONNECT,
		FinalChunkCount: v.FinalChunkCount, EndedAt: timestamppb.New(baseTime.Add(time.Minute)),
	}); err != nil {
		t.Fatal(err)
	}
	return v, file
}

func readAll(t *testing.T, r io.Reader) []byte {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func adminCtx(t *testing.T) context.Context {
	return contracts.WithPrincipal(t.Context(), contracts.Principal{
		Type: adminapi.PrincipalTypeAdminUser, ID: "0193a6f0-0000-7000-8000-00000000e00a", Name: "carol@example.test",
		IdpID: idpID, Roles: []adminapi.PrincipalRoles{adminapi.PrincipalRolesAuditor}, SessionID: "admin-session-1",
	})
}

// startReplay calls POST /recordings/{id}:replay and returns the token.
func (e *env) startReplay(t *testing.T, ctx context.Context, id uuid.UUID) adminapi.StartRecordingReplay201JSONResponse {
	t.Helper()
	resp, err := e.svc.StartRecordingReplay(ctx, adminapi.StartRecordingReplayRequestObject{Id: id})
	if err != nil {
		t.Fatal(err)
	}
	ok, isOK := resp.(adminapi.StartRecordingReplay201JSONResponse)
	if !isOK {
		t.Fatalf("start replay: %T", resp)
	}
	return ok
}

func streamParams(token string, rng *string) adminapi.ReplayRecordingParams {
	return adminapi.ReplayRecordingParams{ZerorayReplayToken: token, Range: rng}
}

func TestRecordingStore(t *testing.T) {
	c := startCluster(t)

	// FR-REC-03, FR-REC-01: a recording of the IF-10 vector is opened with
	// a key sealed to the data plane, its chunks are stored encrypted and
	// unchanged, and closing anchors the chunk-hash list in the audit chain.
	t.Run("lifecycle anchors the chunk list", func(t *testing.T) {
		e := c.newEnv(t)
		v, _ := e.recordVector(t, "ssh-sample")
		for _, ch := range vectorChunkList(t, v) {
			got, err := e.objects.Get(t.Context(), chunkKey(v.RecordingID, ch.seq))
			if err != nil || !bytes.Equal(got, ch.ct) {
				t.Fatalf("chunk %d not stored as sent: %v", ch.seq, err)
			}
		}
		starts := e.events(t, "recording_start")
		ends := e.events(t, "recording_end")
		if len(starts) != 1 || len(ends) != 1 {
			t.Fatalf("start %d end %d events", len(starts), len(ends))
		}
		d := ends[0]["details"].(map[string]any)
		if d["chunk_list_sha256"] != v.ChunkList || d["chunk_count"] != float64(v.FinalChunkCount) ||
			d["reason"] != "user_disconnect" || ends[0]["outcome"] != "success" || ends[0]["session_id"] != sessionID {
			t.Fatalf("recording_end %v", ends[0])
		}
		r, err := e.svc.GetRecording(t.Context(), adminapi.GetRecordingRequestObject{Id: uuid.MustParse(v.RecordingID)})
		if err != nil {
			t.Fatal(err)
		}
		rec := r.(adminapi.GetRecording200JSONResponse)
		if rec.State != adminapi.RecordingStateComplete || rec.ChunkCount != 2 || rec.Integrity.AuditEventId == nil ||
			rec.Integrity.AuditEventId.String() != ends[0]["id"] || !rec.RetentionUntil.Equal(baseTime.Add(time.Minute).AddDate(0, 0, 30)) {
			t.Fatalf("recording %+v", rec)
		}
		if res, err := e.audit.Verify(t.Context(), nil, nil); err != nil || !res.Valid {
			t.Fatalf("audit chain: %+v %v", res, err)
		}
		// Closing again returns the stored result.
		again, err := e.client.CloseRecording(t.Context(), &edgev1.CloseRecordingRequest{RecordingId: v.RecordingID, FinalChunkCount: 2})
		if err != nil || again.GetAuditEventId() != ends[0]["id"] {
			t.Fatalf("second close: %v %v", again, err)
		}
	})

	// FR-REC-04: starting a replay is audited with its replay_id and
	// returns a token; the stream returns the verified file and seeks with
	// that token and writes no further audit entry; export is audited as
	// such.
	t.Run("replay and export", func(t *testing.T) {
		e := c.newEnv(t)
		v, file := e.recordVector(t, "ssh-sample")
		id := uuid.MustParse(v.RecordingID)
		ctx := adminCtx(t)
		st := e.startReplay(t, ctx, id)
		if !st.ExpiresAt.Equal(e.clock.Load().Add(ReplayTokenTTL)) || len(st.Token) != 43 {
			t.Fatalf("start replay %+v", st)
		}
		resp, err := e.svc.ReplayRecording(ctx, adminapi.ReplayRecordingRequestObject{Id: id, Params: streamParams(st.Token, nil)})
		if err != nil {
			t.Fatal(err)
		}
		full := resp.(adminapi.ReplayRecording200ApplicationoctetStreamResponse)
		if got := readAll(t, full.Body); !bytes.Equal(got, file) || full.ContentLength != int64(len(file)) {
			t.Fatalf("replay returned %d bytes, want the %d-byte sample", len(got), len(file))
		}
		rng := "bytes=100-4199"
		resp, err = e.svc.ReplayRecording(ctx, adminapi.ReplayRecordingRequestObject{Id: id, Params: streamParams(st.Token, &rng)})
		if err != nil {
			t.Fatal(err)
		}
		part := resp.(adminapi.ReplayRecording206ApplicationoctetStreamResponse)
		if got := readAll(t, part.Body); !bytes.Equal(got, file[100:4200]) || *part.Headers.ContentRange != fmt.Sprintf("bytes 100-4199/%d", len(file)) {
			t.Fatalf("range returned %d bytes, %s", len(got), *part.Headers.ContentRange)
		}
		bad := fmt.Sprintf("bytes=%d-", len(file))
		resp, _ = e.svc.ReplayRecording(ctx, adminapi.ReplayRecordingRequestObject{Id: id, Params: streamParams(st.Token, &bad)})
		if _, ok := resp.(adminapi.ReplayRecording416ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("range beyond the end: %T", resp)
		}
		replays := e.events(t, "replay")
		if len(replays) != 1 || replays[0]["actor"].(map[string]any)["name"] != "carol@example.test" ||
			replays[0]["target"].(map[string]any)["id"] != v.RecordingID ||
			replays[0]["details"].(map[string]any)["replay_id"] != st.ReplayId.String() {
			t.Fatalf("replay events %v", replays)
		}
		ex, err := e.svc.ExportRecording(ctx, adminapi.ExportRecordingRequestObject{Id: id})
		if err != nil {
			t.Fatal(err)
		}
		exp := ex.(adminapi.ExportRecording200ApplicationoctetStreamResponse)
		if got := readAll(t, exp.Body); !bytes.Equal(got, file) || *exp.Headers.ContentDisposition != `attachment; filename="`+v.RecordingID+`.guac"` {
			t.Fatal("export differs from the sample")
		}
		if n := len(e.events(t, "export")); n != 1 {
			t.Fatalf("%d export events", n)
		}
	})

	// FR-REC-04, FR-AUD-01: a stream request needs a live replay token for
	// this recording, principal and admin session, including a seek; the
	// token is stored only as its SHA-256; a missing or malformed header is
	// 400, other refusals are 403 replay_token_invalid, and neither writes
	// an audit entry; a failed start is audited without a replay_id.
	t.Run("replay token required", func(t *testing.T) {
		e := c.newEnv(t)
		v, _ := e.recordVector(t, "ssh-sample")
		id, id2 := uuid.MustParse(v.RecordingID), uuid.New()
		ctx := adminCtx(t)
		st := e.startReplay(t, ctx, id)
		var stored int
		if err := e.owner.QueryRow(t.Context(), `SELECT count(*) FROM recording_replay_tokens
			WHERE token_hash = sha256(convert_to($1, 'UTF8')) AND replay_id = $2`, st.Token, st.ReplayId).Scan(&stored); err != nil || stored != 1 {
			t.Fatalf("token not stored hashed: %d %v", stored, err)
		}
		var plain int
		_ = e.owner.QueryRow(t.Context(), `SELECT count(*) FROM recording_replay_tokens
			WHERE position(convert_to($1, 'UTF8') in token_hash) > 0`, st.Token).Scan(&plain)
		if plain != 0 {
			t.Fatal("token stored in clear")
		}
		other := func(mut func(*contracts.Principal)) context.Context {
			p, _ := contracts.PrincipalFromContext(ctx)
			mut(&p)
			return contracts.WithPrincipal(t.Context(), p)
		}
		rng := "bytes=100-199"
		cases := []struct {
			name  string
			ctx   context.Context
			id    uuid.UUID
			token string
			rng   *string
		}{
			{"unknown", ctx, id, strings.Repeat("A", 43), nil},
			{"other recording", ctx, id2, st.Token, nil},
			{"other principal", other(func(p *contracts.Principal) { p.ID = "0193a6f0-0000-7000-8000-00000000e00b" }), id, st.Token, nil},
			{"other session", other(func(p *contracts.Principal) { p.SessionID = "admin-session-2" }), id, st.Token, nil},
		}
		for _, tc := range cases {
			resp, err := e.svc.ReplayRecording(tc.ctx, adminapi.ReplayRecordingRequestObject{Id: tc.id, Params: streamParams(tc.token, tc.rng)})
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			f, ok := resp.(adminapi.ReplayRecording403ApplicationProblemPlusJSONResponse)
			if !ok || f.Code == nil || *f.Code != "replay_token_invalid" {
				t.Fatalf("%s: %T %+v", tc.name, resp, resp)
			}
		}
		// A missing or malformed header is a bad request, a seek included.
		for _, tc := range []struct {
			token string
			rng   *string
		}{{"", nil}, {"not-a-token", nil}, {"", &rng}, {st.Token + "A", nil}} {
			resp, err := e.svc.ReplayRecording(ctx, adminapi.ReplayRecordingRequestObject{Id: id, Params: streamParams(tc.token, tc.rng)})
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := resp.(adminapi.ReplayRecording400ApplicationProblemPlusJSONResponse); !ok {
				t.Fatalf("token %q: %T", tc.token, resp)
			}
		}
		resp, err := e.svc.ReplayRecording(ctx, adminapi.ReplayRecordingRequestObject{Id: id, Params: streamParams(st.Token, &rng)})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := resp.(adminapi.ReplayRecording206ApplicationoctetStreamResponse); !ok {
			t.Fatalf("seek with token: %T", resp)
		}
		// Expired tokens are refused and removed by the job.
		e.advance(ReplayTokenTTL)
		resp, _ = e.svc.ReplayRecording(ctx, adminapi.ReplayRecordingRequestObject{Id: id, Params: streamParams(st.Token, nil)})
		if _, ok := resp.(adminapi.ReplayRecording403ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("expired token: %T", resp)
		}
		if err := e.svc.DeleteExpiredReplayTokens(t.Context()); err != nil {
			t.Fatal(err)
		}
		_ = e.owner.QueryRow(t.Context(), `SELECT count(*) FROM recording_replay_tokens`).Scan(&stored)
		if stored != 0 {
			t.Fatalf("%d expired tokens left", stored)
		}
		if n := len(e.events(t, "replay")); n != 1 {
			t.Fatalf("%d replay events, want only the start", n)
		}
		// Starting needs an authenticated caller and a live recording.
		start, _ := e.svc.StartRecordingReplay(t.Context(), adminapi.StartRecordingReplayRequestObject{Id: id})
		if _, ok := start.(adminapi.StartRecordingReplay401ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("unauthenticated start: %T", start)
		}
		start, err = e.svc.StartRecordingReplay(ctx, adminapi.StartRecordingReplayRequestObject{Id: uuid.Must(uuid.NewV7())})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := start.(adminapi.StartRecordingReplay404ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("unknown recording: %T", start)
		}
		// A UUID that cannot be a recording ID is not found and not audited.
		start, err = e.svc.StartRecordingReplay(ctx, adminapi.StartRecordingReplayRequestObject{Id: uuid.New()})
		if _, ok := start.(adminapi.StartRecordingReplay404ApplicationProblemPlusJSONResponse); err != nil || !ok {
			t.Fatalf("non-v7 id: %T %v", start, err)
		}
		// The failed start is audited without a replay_id.
		replays := e.events(t, "replay")
		if len(replays) != 2 || replays[1]["outcome"] != "failure" || replays[1]["details"].(map[string]any)["replay_id"] != nil ||
			replays[1]["details"].(map[string]any)["error"] != "not_found" {
			t.Fatalf("failed start not audited as such: %v", replays)
		}
	})

	// FR-REC-03, recording.md section 5: a chunk modified after the stream
	// request verified it ends the body with an error, and the failure is
	// audited once.
	t.Run("tampering during a stream is audited", func(t *testing.T) {
		e := c.newEnv(t)
		v, _ := e.recordVector(t, "ssh-sample")
		id := uuid.MustParse(v.RecordingID)
		st := e.startReplay(t, adminCtx(t), id)
		resp, err := e.svc.ReplayRecording(adminCtx(t), adminapi.ReplayRecordingRequestObject{Id: id, Params: streamParams(st.Token, nil)})
		if err != nil {
			t.Fatal(err)
		}
		ok, isOK := resp.(adminapi.ReplayRecording200ApplicationoctetStreamResponse)
		if !isOK {
			t.Fatalf("stream: %T", resp)
		}
		key := chunkKey(v.RecordingID, 1)
		ct, _ := e.objects.Get(t.Context(), key)
		ct[0] ^= 1
		_ = e.objects.Put(t.Context(), key, ct)
		if _, err := io.ReadAll(ok.Body); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("body after tampering: %v", err)
		}
		replays := e.events(t, "replay")
		if len(replays) != 2 || replays[1]["outcome"] != "failure" ||
			replays[1]["details"].(map[string]any)["error"] != "integrity_check_failed" ||
			replays[1]["details"].(map[string]any)["replay_id"] != nil {
			t.Fatalf("stream integrity failure not audited: %v", replays)
		}

		if n := testutil.ToFloat64(e.svc.integrity); n != 1 {
			t.Fatalf("integrity failures counted: %v, want 1", n)
		}

		// The player has often gone away by then: the entry is written
		// with a cancelled request context too.
		gone, cancel := context.WithCancel(adminCtx(t))
		cancel()
		if err := e.svc.streamIntegrityFailed(gone, v.RecordingID, e.clock.Load().UTC()); err != nil {
			t.Fatalf("audit after the request ended: %v", err)
		}
		if replays := e.events(t, "replay"); len(replays) != 3 || replays[2]["outcome"] != "failure" {
			t.Fatalf("stream integrity failure after the request ended not audited: %v", replays)
		}
	})

	// FR-REC-03: a modified chunk, or a changed index hash, is detected
	// when a replay starts, refused with 409 and audited as a failed
	// replay; a stream request with an earlier token is refused with 409.
	t.Run("tampering detected on replay", func(t *testing.T) {
		e := c.newEnv(t)
		v, _ := e.recordVector(t, "ssh-sample")
		id := uuid.MustParse(v.RecordingID)
		st := e.startReplay(t, adminCtx(t), id)
		key := chunkKey(v.RecordingID, 1)
		ct, _ := e.objects.Get(t.Context(), key)
		ct[0] ^= 1
		_ = e.objects.Put(t.Context(), key, ct)
		resp, err := e.svc.ReplayRecording(adminCtx(t), adminapi.ReplayRecordingRequestObject{Id: id, Params: streamParams(st.Token, nil)})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := resp.(adminapi.ReplayRecording409ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("modified chunk: %T", resp)
		}
		start, err := e.svc.StartRecordingReplay(adminCtx(t), adminapi.StartRecordingReplayRequestObject{Id: id})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := start.(adminapi.StartRecordingReplay409ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("start on modified chunk: %T", start)
		}
		if err := e.svc.Verify(t.Context(), v.RecordingID); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("verify: %v", err)
		}
		ex, err := e.svc.ExportRecording(adminCtx(t), adminapi.ExportRecordingRequestObject{Id: id})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := ex.(adminapi.ExportRecording409ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("export of modified chunk: %T", ex)
		}
		// recording.md section 5: each failure is counted for the
		// dashboard issue (stream request, start and export).
		if n := testutil.ToFloat64(e.svc.integrity); n != 3 {
			t.Fatalf("integrity failures counted: %v, want 3", n)
		}
		// The count does not depend on the audit write: with the audit
		// store failing, start and export are still counted.
		sink := e.svc.d.Audit
		e.svc.d.Audit = failingAudit{}
		if _, err := e.svc.StartRecordingReplay(adminCtx(t), adminapi.StartRecordingReplayRequestObject{Id: id}); err == nil {
			t.Fatal("start with a failing audit store succeeded")
		}
		if _, err := e.svc.ExportRecording(adminCtx(t), adminapi.ExportRecordingRequestObject{Id: id}); err == nil {
			t.Fatal("export with a failing audit store succeeded")
		}
		e.svc.d.Audit = sink
		if n := testutil.ToFloat64(e.svc.integrity); n != 5 {
			t.Fatalf("integrity failures counted with the audit store down: %v, want 5", n)
		}
		// The start, the refused stream request and the refused start.
		fails := e.events(t, "replay")
		if len(fails) != 3 {
			t.Fatalf("replay events: %v", fails)
		}
		for _, f := range fails[1:] {
			d := f["details"].(map[string]any)
			if f["outcome"] != "failure" || d["replay_id"] != nil || d["error"] != "integrity_check_failed" {
				t.Fatalf("failed replay not audited: %v", fails)
			}
		}

		// A rewritten index (hash list and chunk hash) no longer matches
		// the audit anchor.
		e2 := c.newEnv(t)
		v2, _ := e2.recordVector(t, "ssh-sample")
		if _, err := e2.owner.Exec(t.Context(), `UPDATE recording_chunks SET plaintext_sha256 = decode(repeat('ab', 32), 'hex')
			WHERE recording_id = $1 AND sequence = 0`, v2.RecordingID); err != nil {
			t.Fatal(err)
		}
		if err := e2.svc.Verify(t.Context(), v2.RecordingID); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("changed index: %v", err)
		}
	})

	// FR-REC-03, issue #218: the result and time of the last integrity
	// check are stored with the recording and returned as
	// integrity.verified by GET /recordings/{id} and GET /recordings: null
	// until a check ran, true after a full check passed (replay start,
	// export, stream without a range, Verify), false after any check found
	// a mismatch, and a later check replaces an earlier result.
	t.Run("last integrity check is stored", func(t *testing.T) {
		e := c.newEnv(t)
		v, _ := e.recordVector(t, "ssh-sample")
		id := uuid.MustParse(v.RecordingID)
		ctx := adminCtx(t)
		get := func() adminapi.Recording {
			t.Helper()
			r, err := e.svc.GetRecording(t.Context(), adminapi.GetRecordingRequestObject{Id: id})
			if err != nil {
				t.Fatal(err)
			}
			return adminapi.Recording(r.(adminapi.GetRecording200JSONResponse))
		}
		checkedAt := func() *time.Time {
			t.Helper()
			var at *time.Time
			if err := e.owner.QueryRow(t.Context(), `SELECT integrity_checked_at FROM recordings WHERE id = $1`, v.RecordingID).Scan(&at); err != nil {
				t.Fatal(err)
			}
			return at
		}
		want := func(step string, verified *bool, at *time.Time) {
			t.Helper()
			got := get().Integrity.Verified
			if (got == nil) != (verified == nil) || (got != nil && *got != *verified) {
				t.Fatalf("%s: integrity.verified %v, want %v", step, fmtBool(got), fmtBool(verified))
			}
			gotAt := checkedAt()
			if (gotAt == nil) != (at == nil) || (gotAt != nil && !gotAt.Equal(*at)) {
				t.Fatalf("%s: checked at %v, want %v", step, gotAt, at)
			}
		}
		yes, no := ptr(true), ptr(false)
		want("before any check", nil, nil)
		r, err := e.svc.ListRecordings(t.Context(), adminapi.ListRecordingsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		if items := r.(adminapi.ListRecordings200JSONResponse).Items; len(items) != 1 || items[0].Integrity.Verified != nil {
			t.Fatalf("list before any check: %+v", items)
		}

		// A replay start checks every chunk.
		e.advance(time.Minute)
		t1 := *e.clock.Load()
		st := e.startReplay(t, ctx, id)
		want("after the replay start", yes, &t1)
		r, err = e.svc.ListRecordings(t.Context(), adminapi.ListRecordingsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		if items := r.(adminapi.ListRecordings200JSONResponse).Items; len(items) != 1 || items[0].Integrity.Verified == nil || !*items[0].Integrity.Verified {
			t.Fatalf("list after the replay start: %+v", items)
		}

		// A stream range checks only the chunks it returns: no new result.
		e.advance(time.Minute)
		rng := "bytes=0-99"
		resp, err := e.svc.ReplayRecording(ctx, adminapi.ReplayRecordingRequestObject{Id: id, Params: streamParams(st.Token, &rng)})
		if err != nil {
			t.Fatal(err)
		}
		readAll(t, resp.(adminapi.ReplayRecording206ApplicationoctetStreamResponse).Body)
		want("after a stream range", yes, &t1)

		// A stream request without a range checks the whole file.
		t2 := *e.clock.Load()
		resp, err = e.svc.ReplayRecording(ctx, adminapi.ReplayRecordingRequestObject{Id: id, Params: streamParams(st.Token, nil)})
		if err != nil {
			t.Fatal(err)
		}
		readAll(t, resp.(adminapi.ReplayRecording200ApplicationoctetStreamResponse).Body)
		want("after a full stream", yes, &t2)

		// An export checks every chunk.
		e.advance(time.Minute)
		t3 := *e.clock.Load()
		ex, err := e.svc.ExportRecording(ctx, adminapi.ExportRecordingRequestObject{Id: id})
		if err != nil {
			t.Fatal(err)
		}
		readAll(t, ex.(adminapi.ExportRecording200ApplicationoctetStreamResponse).Body)
		want("after the export", yes, &t3)

		// A modified chunk found by a stream range is stored as failed.
		key := chunkKey(v.RecordingID, 1)
		orig, _ := e.objects.Get(t.Context(), key)
		bad := bytes.Clone(orig)
		bad[0] ^= 1
		_ = e.objects.Put(t.Context(), key, bad)
		e.advance(time.Minute)
		t4 := *e.clock.Load()
		tail := "bytes=-1"
		resp, err = e.svc.ReplayRecording(ctx, adminapi.ReplayRecordingRequestObject{Id: id, Params: streamParams(st.Token, &tail)})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := resp.(adminapi.ReplayRecording409ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("stream range over the modified chunk: %T", resp)
		}
		want("after a failed stream range", no, &t4)

		// So is a failed replay start, and the failure stays until a check
		// passes again.
		e.advance(time.Minute)
		t5 := *e.clock.Load()
		start, err := e.svc.StartRecordingReplay(ctx, adminapi.StartRecordingReplayRequestObject{Id: id})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := start.(adminapi.StartRecordingReplay409ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("start on the modified chunk: %T", start)
		}
		want("after a failed replay start", no, &t5)

		// Verify finds the mismatch too.
		e.advance(time.Minute)
		t5v := *e.clock.Load()
		if err := e.svc.Verify(t.Context(), v.RecordingID); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("verify of the modified chunk: %v", err)
		}
		want("after a failed Verify", no, &t5v)

		// With the chunk restored, Verify passes and replaces the failure.
		_ = e.objects.Put(t.Context(), key, orig)
		e.advance(time.Minute)
		t6 := *e.clock.Load()
		if err := e.svc.Verify(t.Context(), v.RecordingID); err != nil {
			t.Fatalf("verify: %v", err)
		}
		want("after Verify", yes, &t6)

		// A failure found while a body streams is stored even when the
		// request context is already cancelled.
		e.advance(time.Minute)
		t7 := *e.clock.Load()
		gone, cancel := context.WithCancel(ctx)
		cancel()
		_ = e.svc.streamIntegrityFailed(gone, v.RecordingID, t7)
		want("after a failure in a streaming body", no, &t7)

		// Results are ordered by the start of their check: an older check
		// never replaces a newer result, and at the same start a mismatch
		// wins over a pass.
		e.svc.storeCheck(t.Context(), v.RecordingID, true, t7.Add(-time.Hour))
		want("after an older passed check", no, &t7)
		e.svc.storeCheck(t.Context(), v.RecordingID, true, t7)
		want("after a passed check that began with the failed one", no, &t7)
		t8 := t7.Add(time.Minute)
		e.svc.storeCheck(t.Context(), v.RecordingID, true, t8)
		want("after a newer passed check", yes, &t8)
		e.svc.storeCheck(t.Context(), v.RecordingID, false, t8)
		want("after a failed check that began with the passed one", no, &t8)
	})

	// FR-REC-03, issue #218: a long full check that passes cannot hide a
	// mismatch that another check found and stored while it ran, because
	// results are ordered by the start of their check, not by the time
	// they are written.
	t.Run("a long passed check does not hide a mismatch found meanwhile", func(t *testing.T) {
		e := c.newEnv(t)
		v, _ := e.recordVector(t, "ssh-sample")
		id := uuid.MustParse(v.RecordingID)
		gated := &gatedObjects{ObjectStore: e.objects, entered: make(chan struct{}), gate: make(chan struct{})}
		e.svc.d.Objects = gated
		e.advance(time.Minute)
		long := make(chan error, 1)
		go func() { long <- e.svc.Verify(context.Background(), v.RecordingID) }()
		<-gated.entered // the long check has begun and waits on its first chunk

		// Meanwhile a chunk is modified, a replay start finds it and
		// stores the mismatch, and the chunk is put back.
		e.advance(time.Minute)
		t1 := *e.clock.Load()
		key := chunkKey(v.RecordingID, 1)
		orig, _ := e.objects.Get(t.Context(), key)
		bad := bytes.Clone(orig)
		bad[0] ^= 1
		_ = e.objects.Put(t.Context(), key, bad)
		start, err := e.svc.StartRecordingReplay(adminCtx(t), adminapi.StartRecordingReplayRequestObject{Id: id})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := start.(adminapi.StartRecordingReplay409ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("start on the modified chunk: %T", start)
		}
		_ = e.objects.Put(t.Context(), key, orig)

		// The long check now reads unmodified chunks and passes, later.
		e.advance(time.Minute)
		close(gated.gate)
		if err := <-long; err != nil {
			t.Fatalf("long check: %v", err)
		}
		r, err := e.svc.GetRecording(t.Context(), adminapi.GetRecordingRequestObject{Id: id})
		if err != nil {
			t.Fatal(err)
		}
		if got := r.(adminapi.GetRecording200JSONResponse).Integrity.Verified; got == nil || *got {
			t.Fatalf("integrity.verified %s after the long check, want false", fmtBool(got))
		}
		var at time.Time
		if err := e.owner.QueryRow(t.Context(), `SELECT integrity_checked_at FROM recordings WHERE id = $1`, v.RecordingID).Scan(&at); err != nil || !at.Equal(t1) {
			t.Fatalf("checked at %v (%v), want %v", at, err, t1)
		}
	})

	// FR-REC-01: chunks are acknowledged only once stored; a resent chunk
	// is acknowledged again, a gap, a wrong hash or a forged chunk is
	// refused.
	t.Run("chunk stream rules", func(t *testing.T) {
		e := c.newEnv(t)
		v, _ := loadVector(t, "ssh-sample")
		key, _ := hex.DecodeString(v.KeyHex)
		e.open(t, v.RecordingID, key)
		chunks := vectorChunkList(t, v)
		if acks, err := e.write(t, v.RecordingID, chunks[:1]); err != nil || len(acks) != 1 {
			t.Fatalf("first chunk: %v %v", acks, err)
		}
		if acks, err := e.write(t, v.RecordingID, chunks); err != nil || len(acks) != 2 || acks[0] != 0 || acks[1] != 1 {
			t.Fatalf("resend: %v %v", acks, err)
		}
		gap := chunk{seq: 5, ct: chunks[1].ct, sum: chunks[1].sum}
		if _, err := e.write(t, v.RecordingID, []chunk{gap}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("gap: %v", err)
		}
		wrong := chunk{seq: 2, ct: chunks[1].ct, sum: chunks[1].sum} // authenticated for sequence 1 only
		if _, err := e.write(t, v.RecordingID, []chunk{wrong}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("moved chunk: %v", err)
		}
		pt := []byte("sync,1;")
		ct, _ := sealChunk(key, uuid.MustParse(v.RecordingID), 2, pt)
		if _, err := e.write(t, v.RecordingID, []chunk{{seq: 2, ct: ct, sum: make([]byte, 32)}}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("wrong hash: %v", err)
		}
		if n := len(e.objects.Keys()); n != 2 {
			t.Fatalf("%d objects stored", n)
		}
	})

	// FR-REC-03 (review of !115): a stale chunk stream that loaded the
	// recording before it was closed cannot overwrite a stored chunk; the
	// object is written only under the row lock of an open recording for a
	// sequence not yet stored. Recording IDs are accepted in any spelling and
	// handled in canonical form.
	t.Run("stale stream cannot overwrite a closed recording", func(t *testing.T) {
		e := c.newEnv(t)
		v, _ := loadVector(t, "ssh-sample")
		key, _ := hex.DecodeString(v.KeyHex)
		e.open(t, v.RecordingID, key)
		chunks := vectorChunkList(t, v)
		rid := uuid.MustParse(v.RecordingID)

		stale, err := e.client.WriteChunks(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		upper := strings.ToUpper(v.RecordingID)
		if err := stale.Send(&edgev1.WriteChunksRequest{RecordingId: upper, Sequence: 0, Ciphertext: chunks[0].ct, PlaintextSha256: chunks[0].sum}); err != nil {
			t.Fatal(err)
		}
		if _, err := stale.Recv(); err != nil {
			t.Fatal(err)
		}
		// Another stream stores the rest and the recording is closed and
		// anchored.
		if _, err := e.write(t, v.RecordingID, chunks[1:]); err != nil {
			t.Fatal(err)
		}
		if _, err := e.client.CloseRecording(t.Context(), &edgev1.CloseRecordingRequest{
			RecordingId: upper, Reason: edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_USER_DISCONNECT,
			FinalChunkCount: v.FinalChunkCount, EndedAt: timestamppb.New(baseTime.Add(time.Minute)),
		}); err != nil {
			t.Fatal(err)
		}
		before, _ := e.objects.Get(t.Context(), chunkKey(v.RecordingID, 1))

		// The stale stream still believes sequence 1 is next and sends a
		// different, correctly encrypted chunk for it.
		pt := []byte("forged frame;")
		ct, err := sealChunk(key, rid, 1, pt)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(pt)
		if err := stale.Send(&edgev1.WriteChunksRequest{RecordingId: upper, Sequence: 1, Ciphertext: ct, PlaintextSha256: sum[:]}); err != nil {
			t.Fatal(err)
		}
		if _, err := stale.Recv(); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("stale write: got %v, want FAILED_PRECONDITION", err)
		}
		after, _ := e.objects.Get(t.Context(), chunkKey(v.RecordingID, 1))
		if !bytes.Equal(before, after) {
			t.Fatal("stored chunk overwritten by a stale stream")
		}
		if err := e.svc.Verify(t.Context(), upper); err != nil {
			t.Fatalf("verify after the stale write: %v", err)
		}
		for _, k := range e.objects.Keys() {
			if !strings.Contains(k, v.RecordingID) {
				t.Fatalf("object key %q not in canonical form", k)
			}
		}
	})

	// FR-REC-01, FR-REC-03: closing with missing chunks finalizes the
	// recording as failed, audited, and returns FAILED_PRECONDITION; a
	// recording without chunks for a while is finalized by the job.
	t.Run("incomplete and abandoned", func(t *testing.T) {
		e := c.newEnv(t)
		v, _ := loadVector(t, "ssh-sample")
		key, _ := hex.DecodeString(v.KeyHex)
		e.open(t, v.RecordingID, key)
		if _, err := e.write(t, v.RecordingID, vectorChunkList(t, v)[:1]); err != nil {
			t.Fatal(err)
		}
		_, err := e.client.CloseRecording(t.Context(), &edgev1.CloseRecordingRequest{RecordingId: v.RecordingID, FinalChunkCount: 2,
			Reason: edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_RECORDING_FAILED})
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("close with a missing chunk: %v", err)
		}
		ends := e.events(t, "recording_end")
		if len(ends) != 1 || ends[0]["outcome"] != "failure" || ends[0]["details"].(map[string]any)["chunk_count"] != float64(1) {
			t.Fatalf("recording_end %v", ends)
		}

		e2 := c.newEnv(t)
		e2.open(t, "0193a6f1-1000-7000-8000-0000000000f1", key)
		e2.advance(DefaultAbandonAfter + time.Minute)
		if err := e2.svc.FinalizeAbandoned(t.Context()); err != nil {
			t.Fatal(err)
		}
		ends = e2.events(t, "recording_end")
		if len(ends) != 1 || ends[0]["details"].(map[string]any)["reason"] != "error" {
			t.Fatalf("abandoned recording_end %v", ends)
		}
	})

	// FR-REC-01: a session that is not recorded, an unknown session or an
	// unknown application cannot open a recording.
	t.Run("open refused", func(t *testing.T) {
		e := c.newEnv(t)
		priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
		cases := []struct {
			token, app string
			proto      commonv1.ApplicationProtocol
			want       codes.Code
		}{
			{sessionToken, appOff, commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_VNC, codes.FailedPrecondition},
			{"other-token", appSSH, commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, codes.Unauthenticated},
			{sessionToken, "0193a6f0-0000-7000-8000-00000000a0ff", commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, codes.NotFound},
			{sessionToken, appSSH, commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP, codes.InvalidArgument},
			{sessionToken, appSSH, commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTPS, codes.InvalidArgument},
		}
		for _, tc := range cases {
			_, err := e.client.OpenRecording(t.Context(), &edgev1.OpenRecordingRequest{
				SessionToken: tc.token, ApplicationId: tc.app, Protocol: tc.proto, RecipientPublicKey: priv.PublicKey().Bytes(),
			})
			if status.Code(err) != tc.want {
				t.Errorf("%s %s: got %v, want %v", tc.app, tc.proto, err, tc.want)
			}
		}
		if n := len(e.events(t, "recording_start")); n != 0 {
			t.Fatalf("%d start events", n)
		}
	})

	// FR-REC-03: retention deletes expired recordings with their chunks and
	// writes system.recording_delete; an administrator's deletion is
	// refused while recording and audited as admin.delete.
	t.Run("retention and deletion", func(t *testing.T) {
		e := c.newEnv(t)
		v, _ := e.recordVector(t, "ssh-sample")
		if err := e.svc.DeleteExpired(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := len(e.objects.Keys()); n != 2 {
			t.Fatalf("deleted before expiry: %d objects", n)
		}
		e.advance(31 * 24 * time.Hour)
		if err := e.svc.DeleteExpired(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := len(e.objects.Keys()); n != 0 {
			t.Fatalf("%d objects left", n)
		}
		dels := e.events(t, "recording_delete")
		if len(dels) != 1 || dels[0]["target"].(map[string]any)["id"] != v.RecordingID {
			t.Fatalf("recording_delete %v", dels)
		}
		var n int
		_ = e.app.QueryRow(t.Context(), "SELECT count(*) FROM recordings").Scan(&n)
		if n != 0 {
			t.Fatalf("%d index rows left", n)
		}

		e2 := c.newEnv(t)
		key, _ := hex.DecodeString(v.KeyHex)
		e2.open(t, v.RecordingID, key)
		id := uuid.MustParse(v.RecordingID)
		resp, err := e2.svc.DeleteRecording(adminCtx(t), adminapi.DeleteRecordingRequestObject{Id: id})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := resp.(adminapi.DeleteRecording409ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("delete while recording: %T", resp)
		}
		if _, err := e2.client.CloseRecording(t.Context(), &edgev1.CloseRecordingRequest{RecordingId: v.RecordingID}); err != nil {
			t.Fatal(err)
		}
		resp, err = e2.svc.DeleteRecording(adminCtx(t), adminapi.DeleteRecordingRequestObject{Id: id})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := resp.(adminapi.DeleteRecording204Response); !ok {
			t.Fatalf("delete: %T", resp)
		}
		ad := e2.events(t, "delete")
		if len(ad) != 1 || ad[0]["details"].(map[string]any)["before"] == nil {
			t.Fatalf("admin.delete %v", ad)
		}
	})

	// FR-REC-04: recordings are searched by user, application, session and
	// time, newest first, with pagination.
	t.Run("search", func(t *testing.T) {
		e := c.newEnv(t)
		key := make([]byte, 32)
		var ids []string
		for i := range 3 {
			id := fmt.Sprintf("0193a6f1-1000-7000-8000-0000000000a%d", i)
			ids = append(ids, id)
			e.svc.newID = func() string { return id }
			e.open(t, id, key)
			if _, err := e.app.Exec(t.Context(), "UPDATE recordings SET started_at = $2 WHERE id = $1", id, baseTime.Add(time.Duration(i)*time.Minute)); err != nil {
				t.Fatal(err)
			}
		}
		list := func(p adminapi.ListRecordingsParams) adminapi.ListRecordings200JSONResponse {
			t.Helper()
			r, err := e.svc.ListRecordings(t.Context(), adminapi.ListRecordingsRequestObject{Params: p})
			if err != nil {
				t.Fatal(err)
			}
			return r.(adminapi.ListRecordings200JSONResponse)
		}
		page := list(adminapi.ListRecordingsParams{Limit: ptr(2)})
		if len(page.Items) != 2 || page.Items[0].Id.String() != ids[2] || page.NextCursor == nil {
			t.Fatalf("first page %+v", page)
		}
		page2 := list(adminapi.ListRecordingsParams{Limit: ptr(2), Cursor: page.NextCursor})
		if len(page2.Items) != 1 || page2.Items[0].Id.String() != ids[0] || page2.NextCursor != nil {
			t.Fatalf("second page %+v", page2)
		}
		u := uuid.MustParse(userID)
		from := baseTime.Add(30 * time.Second)
		if got := list(adminapi.ListRecordingsParams{UserId: &u, From: &from}); len(got.Items) != 2 {
			t.Fatalf("filtered: %d", len(got.Items))
		}
		other := uuid.MustParse(appOff)
		if got := list(adminapi.ListRecordingsParams{ApplicationId: &other}); len(got.Items) != 0 {
			t.Fatalf("other application: %d", len(got.Items))
		}
	})
}

// The chunk crypto reproduces the IF-10 vectors (api/spec/recording.md
// section 4 and 5, FR-REC-03).
func TestChunkCryptoVectors_FR_REC_03(t *testing.T) {
	for _, name := range []string{"ssh-sample", "vnc-sample"} {
		v, file := loadVector(t, name)
		key, _ := hex.DecodeString(v.KeyHex)
		rid := uuid.MustParse(v.RecordingID)
		var hashes [][]byte
		var got []byte
		for _, c := range vectorChunkList(t, v) {
			pt, err := openChunk(key, rid, c.seq, c.ct)
			if err != nil {
				t.Fatalf("%s chunk %d: %v", name, c.seq, err)
			}
			if _, err := openChunk(key, rid, c.seq+1, c.ct); err == nil {
				t.Fatalf("%s chunk %d opens at another sequence", name, c.seq)
			}
			got = append(got, pt...)
			hashes = append(hashes, c.sum)
		}
		if !bytes.Equal(got, file) || chunkListSHA256(hashes) != v.ChunkList {
			t.Fatalf("%s: file or chunk list differs", name)
		}
	}
	if chunkListSHA256(nil) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal("empty chunk list")
	}
}

func TestParseRange(t *testing.T) {
	cases := []struct {
		h        string
		from, to int64
		ok       bool
	}{
		{"bytes=0-", 0, 99, true}, {"bytes=10-19", 10, 19, true}, {"bytes=90-200", 90, 99, true},
		{"bytes=-10", 90, 99, true}, {"bytes=100-", 0, 0, false}, {"bytes=20-10", 0, 0, false},
		{"bytes=-", 0, 0, false}, {"bytes=-0", 0, 0, false}, {"items=0-1", 0, 0, false},
	}
	for _, c := range cases {
		f, to, ok := parseRange(c.h, 100)
		if ok != c.ok || (ok && (f != c.from || to != c.to)) {
			t.Errorf("%s: %d-%d %v", c.h, f, to, ok)
		}
	}
}

// failingAudit is an audit store that is down.
type failingAudit struct{}

func (failingAudit) Append(context.Context, []*commonv1.AuditRecord) error {
	return errors.New("audit store down")
}
