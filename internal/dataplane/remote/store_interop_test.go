package remote

// Recording capture end to end against the real recording store (WS9,
// internal/controlplane/audit/recordings) over IF-10 gRPC: for each remote
// protocol the data plane recorder writes a multi-chunk recording, the store
// decrypts and anchors it, and the exported plaintext replays with the
// recorded timing (FR-REC-01, FR-REC-03). Needs Docker for PostgreSQL; skips
// without it outside CI (internal/platform/pgtest).

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit/recordings"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
	"github.com/zerorayhq/zeroray/internal/platform/migrate"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

const interopToken = "TEST-ONLY-interop-session-token"

// interopClock is the clock the recorder and the store share, so chunk
// timestamps and the store's checks agree while the test moves time.
type interopClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *interopClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *interopClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type interopKeys struct{ aead cipher.AEAD }

func (k *interopKeys) Seal(_ context.Context, pt, ad []byte) ([]byte, error) {
	n := make([]byte, k.aead.NonceSize())
	_, _ = rand.Read(n)
	return k.aead.Seal(n, n, pt, ad), nil
}

func (k *interopKeys) Open(_ context.Context, sealed, ad []byte) ([]byte, error) {
	ns := k.aead.NonceSize()
	if len(sealed) < ns {
		return nil, errors.New("short")
	}
	return k.aead.Open(nil, sealed[:ns], sealed[ns:], ad)
}

type interopSessions struct{ s adminapi.Session }

func (f *interopSessions) GetSession(context.Context, string) (adminapi.Session, error) {
	return adminapi.Session{}, contracts.ErrNotFound
}

func (f *interopSessions) SessionByTokenHash(_ context.Context, h [32]byte) (adminapi.Session, error) {
	if h != sha256.Sum256([]byte(interopToken)) {
		return adminapi.Session{}, contracts.ErrNotFound
	}
	return f.s, nil
}

func (f *interopSessions) SessionTokenHash(context.Context, string) ([32]byte, error) {
	return [32]byte{}, contracts.ErrNotFound
}

type interopApps struct {
	m map[string]adminapi.Application
}

func (f *interopApps) GetApplication(_ context.Context, id string) (adminapi.Application, error) {
	a, ok := f.m[id]
	if !ok {
		return adminapi.Application{}, contracts.ErrNotFound
	}
	return a, nil
}

func (f *interopApps) ListApplications(context.Context, contracts.ListOptions) (contracts.Page[adminapi.Application], error) {
	return contracts.Page[adminapi.Application]{}, nil
}

func interopApp(id, proto string) adminapi.Application {
	raw, _ := json.Marshal(map[string]any{
		"id": id, "name": "interop-" + proto, "protocol": proto, "hostname": proto + ".example.test",
		"remote": map[string]any{"recording": map[string]any{"mode": "on"}},
	})
	var app adminapi.Application
	if err := json.Unmarshal(raw, &app); err != nil {
		panic(err)
	}
	return app
}

func interopPool(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// startInteropStore runs the real recording store on a migrated database
// and returns an IF-10 client to it.
func startInteropStore(t *testing.T, clock *interopClock, apps map[string]adminapi.Application) (*recordings.Service, edgev1.RecordingServiceClient) {
	t.Helper()
	ctx := t.Context()
	dsn := pgtest.Start(t)
	root := interopPool(t, dsn)
	const appPassword = "test-only-app"
	if _, err := root.Exec(ctx, "CREATE ROLE zeroray_app LOGIN PASSWORD '"+appPassword+"' NOSUPERUSER NOCREATEDB NOCREATEROLE"); err != nil {
		t.Fatal(err)
	}
	if _, err := root.Exec(ctx, "GRANT USAGE ON SCHEMA public TO zeroray_app"); err != nil {
		t.Fatal(err)
	}
	migs, err := migrate.Load(os.DirFS("../../../db/migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&migrate.Runner{Pool: root}).Up(ctx, migs); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(dsn)
	u.User = url.UserPassword("zeroray_app", appPassword)
	pool := interopPool(t, u.String())
	auditStore, err := audit.New(pool, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	k := sha256.Sum256([]byte("zeroray TEST-ONLY interop recording wrap key"))
	b, _ := aes.NewCipher(k[:])
	g, _ := cipher.NewGCM(b)
	user := adminapi.UserRef{Id: uuid.MustParse(testUserID), IdpId: uuid.MustParse("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a71"), Subject: "alice"}
	sess := adminapi.Session{Id: uuid.MustParse(testSessID), User: user, ExpiresAt: clock.Now().Add(24 * time.Hour)}
	svc, err := recordings.New(recordings.Deps{
		Pool: pool, Objects: recordings.NewMemoryObjects(), Keys: &interopKeys{aead: g},
		Sessions:     &interopSessions{s: sess},
		Applications: &interopApps{m: apps},
		Audit:        auditStore,
		Metrics:      prometheus.NewRegistry(),
		Now:          clock.Now,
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
	return svc, edgev1.NewRecordingServiceClient(conn)
}

// waitAcked waits until the store acknowledged every flushed chunk, so the
// test clock never runs past the acknowledgement deadline.
func waitAcked(t *testing.T, rec *Recorder) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		rec.mu.Lock()
		n := len(rec.pending)
		rec.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("chunks not acknowledged")
}

func TestRecordingThroughStoreReplays_FR_REC_01_FR_REC_03(t *testing.T) {
	protocols := []struct {
		name  string
		proto commonv1.ApplicationProtocol
		app   string
	}{
		{"rdp", commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP, "0193a6f0-0000-7000-8000-00000000f001"},
		{"vnc", commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_VNC, "0193a6f0-0000-7000-8000-00000000f002"},
		{"ssh", commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, "0193a6f0-0000-7000-8000-00000000f003"},
		{"telnet", commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_TELNET, "0193a6f0-0000-7000-8000-00000000f004"},
	}
	clock := &interopClock{t: time.Now().UTC().Truncate(time.Millisecond)}
	apps := map[string]adminapi.Application{}
	for _, p := range protocols {
		apps[p.app] = interopApp(p.app, p.name)
	}
	svc, client := startInteropStore(t, clock, apps)

	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			ctx := t.Context()
			rec, err := OpenRecorder(ctx, client, RecordingStart{
				SessionToken: interopToken, SessionID: testSessID, UserID: testUserID,
				ApplicationID: p.app, GrantJTI: uuid.Must(uuid.NewV7()).String(),
				Protocol: p.proto, Mode: edgev1.RecordingMode_RECORDING_MODE_ON,
			}, clock.Now)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if err := rec.WaitFirstAck(ctx, 5*time.Second); err != nil {
				t.Fatalf("first ack: %v", err)
			}
			// 30 frames 450 ms apart: about 13.5 s, so the 5 s duration rule
			// splits the recording into several chunks. The server's own
			// sync timestamps are replaced by the recorded offsets.
			rec.Server(guac.New("size", "0", "1024", "768"))
			var want []int64
			for i := range 30 {
				clock.Advance(450 * time.Millisecond)
				rec.Server(guac.New("rect", "0", "0", "0", strconv.Itoa(10+i), "10"))
				rec.Browser(guac.New("key", "65", "1"))
				rec.Server(guac.New("sync", strconv.Itoa(1_000_000+i)))
				want = append(want, int64(450*(i+1)))
				waitAcked(t, rec)
			}
			if err := rec.Close(ctx, edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_USER_DISCONNECT, ""); err != nil {
				t.Fatalf("close: %v", err)
			}
			if rec.seq < 3 {
				t.Fatalf("only %d chunks; want a multi-chunk recording", rec.seq)
			}

			res, err := svc.ExportRecording(ctx, adminapi.ExportRecordingRequestObject{Id: uuid.MustParse(rec.id)})
			if err != nil {
				t.Fatalf("export: %v", err)
			}
			ok, isOK := res.(adminapi.ExportRecording200ApplicationoctetStreamResponse)
			if !isOK {
				t.Fatalf("export response %T %+v", res, res)
			}
			file, err := io.ReadAll(ok.Body)
			if err != nil {
				t.Fatal(err)
			}
			ins, err := guac.ParseMessage(file, 0)
			if err != nil {
				t.Fatalf("exported recording does not parse: %v", err)
			}
			h := ins[0]
			if h.Opcode != "zeroray-recording-header" || h.Arg(0) != "1" || h.Arg(1) != rec.id || h.Arg(5) != p.name || h.Arg(6) != "on" {
				t.Fatalf("header %s", h)
			}
			if e := ins[len(ins)-1]; e.Opcode != "zeroray-recording-end" || e.Arg(0) != "user_disconnect" {
				t.Fatalf("end %s", e)
			}
			// Replay timing: the frame syncs carry exactly the elapsed
			// milliseconds, followed by the final sync written at close.
			var syncs []int64
			keys := 0
			for _, in := range ins {
				switch in.Opcode {
				case "sync":
					v, err := strconv.ParseInt(in.Arg(0), 10, 64)
					if err != nil {
						t.Fatalf("sync %s", in)
					}
					syncs = append(syncs, v)
				case "key":
					keys++
				}
			}
			if len(syncs) != len(want)+1 {
				t.Fatalf("%d syncs, want %d", len(syncs), len(want)+1)
			}
			for i, w := range want {
				if syncs[i] != w {
					t.Fatalf("frame %d at %d ms, want %d ms", i, syncs[i], w)
				}
			}
			if keys != 30 {
				t.Fatalf("%d key instructions recorded, want 30", keys)
			}
			if err := svc.Verify(ctx, rec.id); err != nil {
				t.Fatalf("store integrity check: %v", err)
			}
		})
	}
}
