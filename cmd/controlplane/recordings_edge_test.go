package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	adminv1 "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgeapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// liveSession is a WS2 session reader with one live session.
type liveSession struct{ stubSessions }

func (liveSession) SessionByTokenHash(context.Context, [32]byte) (adminv1.Session, error) {
	now := time.Now()
	return adminv1.Session{
		Id: uuid.MustParse("0193a6f0-0000-7000-8000-0000000000a1"), CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
		IdpId: uuid.MustParse("0193a6f0-0000-7000-8000-0000000000a2"),
		User:  adminv1.UserRef{Id: uuid.MustParse("0193a6f0-0000-7000-8000-0000000000a3"), IdpId: uuid.MustParse("0193a6f0-0000-7000-8000-0000000000a2"), Subject: "alice"},
	}, nil
}

// TestRecordingServiceOnEdgeAPI proves the control plane side of finding
// F11 (FR-REC-01, FR-REC-03, IF-10): with object storage configured, the
// Edge API that data planes reach over the edge link serves WS9's
// RecordingService, so a remote session of an application with recording
// mode "required" gets its recording opened instead of Unimplemented or
// Unavailable, and an application that is not recorded is refused.
func TestRecordingServiceOnEdgeAPI(t *testing.T) {
	ctx := context.Background()
	pool := coretest.StartDB(t)
	const group, recorded, plain = "0193a6f0-0000-7000-8000-0000000000b1", "0193a6f0-0000-7000-8000-0000000000b2", "0193a6f0-0000-7000-8000-0000000000b3"
	if _, err := store.InsertRayGroup(ctx, pool, store.RayGroup{ID: group, Name: "dc1"}); err != nil {
		t.Fatal(err)
	}
	for _, a := range []store.Application{
		{ID: recorded, Name: "Ops bastion", Slug: "ops-ssh", Protocol: "ssh", TargetHost: "10.20.4.17", TargetPort: 22,
			RayGroupID: group, Enabled: true, RemoteOptions: []byte(`{"recording":{"mode":"required"}}`)},
		{ID: plain, Name: "Lab", Slug: "lab-ssh", Protocol: "ssh", TargetHost: "10.20.4.18", TargetPort: 22,
			RayGroupID: group, Enabled: true, RemoteOptions: []byte(`{"recording":{"mode":"off"}}`)},
	} {
		if _, err := store.InsertApplication(ctx, pool, a); err != nil {
			t.Fatal(err)
		}
	}
	kp, err := envelope.NewRandomSoftwareProvider("test")
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	cfg := defaultConfig()
	cfg.Recordings.ObjectStorage = ObjectStorage{Endpoint: "127.0.0.1:1", Bucket: "recordings", Insecure: true}
	srv := &adminapi.Server{Store: store.New(pool), Envelope: env}
	var p Plugged
	d := pluginDeps{cfg: cfg, pool: pool, store: srv.Store, env: env, readers: adminapi.Reader{S: srv}, logger: slog.New(slog.DiscardHandler)}
	if err := plugRecordings(&p, d, nopAudit{}, liveSession{}); err != nil {
		t.Fatal(err)
	}

	// The Edge API as edgeLink registers it, on an in-memory connection.
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer()
	edgeapi.Register(gs, &configdist.ConfigService{}, &edgeapi.TelemetryService{}, &edgeapi.TunnelRegistryService{}, p.Edge)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	conn, err := grpc.NewClient("passthrough:///edge", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := edgev1.NewRecordingServiceClient(conn)

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	open := func(app string) (*edgev1.OpenRecordingResponse, error) {
		return client.OpenRecording(ctx, &edgev1.OpenRecordingRequest{
			SessionToken: "test-only-session-token", ApplicationId: app,
			Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, RecipientPublicKey: priv.PublicKey().Bytes(),
		})
	}
	resp, err := open(recorded)
	if err != nil {
		t.Fatalf("open a recording for an application with mode required: %v", err)
	}
	if resp.GetMode() != edgev1.RecordingMode_RECORDING_MODE_REQUIRED || resp.GetRecordingId() == "" || len(resp.GetSealedKey()) == 0 {
		t.Fatalf("open response: mode %v, id %q", resp.GetMode(), resp.GetRecordingId())
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM recordings WHERE id = $1`, resp.GetRecordingId()).Scan(&state); err != nil || state != "recording" {
		t.Fatalf("recording row: %q, %v", state, err)
	}
	if _, err := open(plain); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("application without recording: %v", err)
	}
}
