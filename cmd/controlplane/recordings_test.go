package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	adminv1 "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// TestRecordingsConfig proves that the recording store settings are
// checked at start and that the object storage credentials are never
// logged (section 5.12, ADR-0034, FR-REC-03, NFR-SEC-04).
func TestRecordingsConfig(t *testing.T) {
	cases := map[string]map[string]string{
		"endpoint without bucket": {"ZERORAY_RECORDINGS_OBJECT_STORAGE_ENDPOINT": "minio:9000"},
		"without the token": {
			"ZERORAY_RECORDINGS_OBJECT_STORAGE_ENDPOINT": "minio:9000",
			"ZERORAY_RECORDINGS_OBJECT_STORAGE_BUCKET":   "recordings",
		},
		"invalid bucket name": {
			"ZERORAY_RECORDINGS_OBJECT_STORAGE_ENDPOINT": "minio:9000",
			"ZERORAY_RECORDINGS_OBJECT_STORAGE_BUCKET":   "Recordings_2026",
		},
	}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			err := run(t.Context(), nil, apptest.Env(env), &apptest.SyncBuffer{}, nil)
			if err == nil || !strings.Contains(err.Error(), "recordings.object_storage") {
				t.Fatalf("got %v", err)
			}
		})
	}
	cfg := defaultConfig()
	cfg.Recordings.ObjectStorage = ObjectStorage{Endpoint: "minio:9000", Bucket: "recordings", AccessKeyID: "s3cr3t-id", SecretAccessKey: "s3cr3t-key"}
	var buf strings.Builder
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("config", "config", cfg)
	if strings.Contains(buf.String(), "s3cr3t") {
		t.Fatalf("object storage credentials logged: %s", buf.String())
	}
	if !strings.Contains(buf.String(), `"bucket":"recordings"`) {
		t.Fatalf("non-secret field missing: %s", buf.String())
	}
}

// TestRecordingsCredentialsEnvOnly proves that the object storage
// credentials are accepted only from the environment or a mounted secret
// file, never from the configuration file (NFR-SEC-04, FR-REC-03).
func TestRecordingsCredentialsEnvOnly(t *testing.T) {
	dir := t.TempDir()
	for _, key := range []string{"access_key_id", "secret_access_key"} {
		path := filepath.Join(dir, key+".yaml")
		if err := os.WriteFile(path, []byte("recordings:\n  object_storage:\n    "+key+": test-only-value\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := config.Load(path, config.EnvPrefix, apptest.Env(nil), defaultConfig())
		if err == nil || !strings.Contains(err.Error(), "only accepted from") {
			t.Fatalf("%s in the configuration file: %v", key, err)
		}
	}
	idFile, keyFile := filepath.Join(dir, "id"), filepath.Join(dir, "key")
	if err := os.WriteFile(idFile, []byte("test-only-id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte("test-only-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := defaultConfig()
	if err := config.Load("", config.EnvPrefix, apptest.Env(map[string]string{
		"ZERORAY_RECORDINGS_OBJECT_STORAGE_ACCESS_KEY_ID_FILE":     idFile,
		"ZERORAY_RECORDINGS_OBJECT_STORAGE_SECRET_ACCESS_KEY_FILE": keyFile,
	}), cfg); err != nil {
		t.Fatal(err)
	}
	if o := cfg.Recordings.ObjectStorage; o.AccessKeyID != "test-only-id" || o.SecretAccessKey != "test-only-key" {
		t.Fatal("credentials not read from the _FILE variables")
	}
}

// TestValidBucketName covers the S3 naming rules checked at start.
func TestValidBucketName(t *testing.T) {
	for name, want := range map[string]bool{
		"recordings": true, "zeroray-recordings.prod": true, "abc": true,
		"ab": false, "Recordings": false, "rec_ordings": false, "-rec": false, "rec-": false,
		"rec..x": false, "rec.-x": false, "192.168.1.1": false, strings.Repeat("a", 64): false,
	} {
		if got := validBucketName(name); got != want {
			t.Errorf("validBucketName(%q) = %v, want %v", name, got, want)
		}
	}
}

// flakyBucket fails a number of times before the bucket exists.
type flakyBucket struct {
	mu       sync.Mutex
	failures int
	calls    int
}

func (b *flakyBucket) EnsureBucket(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls++
	if b.calls <= b.failures {
		return errors.New("connection refused")
	}
	return nil
}

// TestEnsureBucketRetries proves that the recording bucket is retried in
// the background until object storage answers, and that the retry stops
// with the control plane (FR-REC-03, NFR-HA-03).
func TestEnsureBucketRetries(t *testing.T) {
	initial, maxWait := bucketRetryInitial, bucketRetryMax
	bucketRetryInitial, bucketRetryMax = time.Millisecond, 4*time.Millisecond
	t.Cleanup(func() { bucketRetryInitial, bucketRetryMax = initial, maxWait })
	log := slog.New(slog.DiscardHandler)

	b := &flakyBucket{failures: 5}
	done := make(chan struct{})
	go func() { defer close(done); ensureBucket(context.Background(), b, log) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ensureBucket did not finish after object storage came up")
	}
	if b.calls != 6 {
		t.Fatalf("%d attempts, want 6", b.calls)
	}

	never := &flakyBucket{failures: 1 << 30}
	ctx, cancel := context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { defer close(done); ensureBucket(ctx, never, log) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ensureBucket did not stop with its context")
	}
}

type stubSessions struct{}

func (stubSessions) GetSession(context.Context, string) (adminv1.Session, error) {
	return adminv1.Session{}, errors.New("no sessions")
}

func (stubSessions) SessionByTokenHash(context.Context, [32]byte) (adminv1.Session, error) {
	return adminv1.Session{}, errors.New("no sessions")
}

func (stubSessions) SessionTokenHash(context.Context, string) ([32]byte, error) {
	return [32]byte{}, errors.New("no sessions")
}

type nopAudit struct{}

func (nopAudit) Append(context.Context, []*commonv1.AuditRecord) error { return nil }

// TestPlugRecordings proves that with object storage configured WS9's
// recording store serves the Edge API RecordingService (IF-10) and the
// Admin API recordings area (IF-1), and that the bucket check runs in the
// background (FR-REC-03, FR-REC-04, ADR-0034).
func TestPlugRecordings(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://test@127.0.0.1:1/test") // never connected here
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	kp, err := envelope.NewRandomSoftwareProvider("test")
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	cfg := defaultConfig()
	var p Plugged
	d := pluginDeps{cfg: cfg, pool: pool, env: env, readers: adminapi.Reader{S: &adminapi.Server{}}, logger: slog.New(slog.DiscardHandler)}
	if err := plugRecordings(&p, d, nopAudit{}, nil); err != nil || p.Edge.Recording != nil || len(p.Background) != 0 {
		t.Fatalf("without object storage: err %v, recording service %v", err, p.Edge.Recording != nil)
	}
	cfg.Recordings.ObjectStorage = ObjectStorage{Endpoint: "127.0.0.1:1", Bucket: "recordings", Insecure: true}
	if err := plugRecordings(&p, d, nopAudit{}, stubSessions{}); err != nil {
		t.Fatal(err)
	}
	if p.Edge.Recording == nil || p.Hosted.RecordingsHandlers == nil {
		t.Fatalf("recording service %v, recordings area %v", p.Edge.Recording != nil, p.Hosted.RecordingsHandlers != nil)
	}
	if len(p.Background) != 2 {
		t.Fatalf("%d background functions, want the bucket check and the store's jobs", len(p.Background))
	}
}
