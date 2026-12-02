package recordings

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// minioImage is the S3-compatible store of the demo profile, the same pin
// as the chart (WS12 !198; docker.io/minio/minio is no longer published).
// The server binary is started directly, because the image's start scripts
// need a writable root file system. Set ZERORAY_TEST_MINIO_IMAGE to use a
// mirror of the same image.
const (
	minioImage  = "docker.io/bitnamilegacy/minio:2025.7.23-debian-12-r5"
	minioBinary = "/opt/bitnami/minio/bin/minio"
)

// FR-REC-03, NFR-HA-03: the S3 adapter stores, reads and deletes chunk
// objects in a MinIO bucket.
func TestS3Objects_FR_REC_03(t *testing.T) {
	if testing.Short() || !pgtest.DockerAvailable() {
		t.Skip("needs Docker")
	}
	ctx := t.Context()
	image := minioImage
	if v := os.Getenv("ZERORAY_TEST_MINIO_IMAGE"); v != "" {
		image = v
	}
	// TEST-ONLY credentials of a throwaway container.
	const user, pass = "test-only-access", "test-only-secret-key"
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        image,
			Entrypoint:   []string{minioBinary},
			Cmd:          []string{"server", "/data"},
			Tmpfs:        map[string]string{"/data": "rw,mode=1777"},
			Env:          map[string]string{"MINIO_ROOT_USER": user, "MINIO_ROOT_PASSWORD": pass},
			ExposedPorts: []string{"9000/tcp"},
			// The readiness endpoint answers 200 only once the object layer
			// is initialized; the liveness endpoint already answers before
			// that, and the first S3 call then fails with "Server not
			// initialized yet" (#61).
			WaitingFor: wait.ForHTTP("/minio/health/ready").WithPort("9000/tcp").WithStartupTimeout(2 * time.Minute),
		},
		Started: true,
	})
	if err != nil && strings.Contains(err.Error(), "pull") {
		// In CI a missing image must fail, not hide the test.
		if os.Getenv("CI") != "" {
			t.Fatalf("MinIO image %s cannot be pulled: %v", image, err)
		}
		t.Skipf("MinIO image %s cannot be pulled here: %v", image, err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctr.Terminate(t.Context()) })
	endpoint, err := ctr.PortEndpoint(ctx, "9000/tcp", "")
	if err != nil {
		t.Fatal(err)
	}
	o, err := NewS3(S3Config{Endpoint: endpoint, Bucket: "recordings", Insecure: true, AccessKeyID: user, SecretAccessKey: pass})
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureBucketWhenReady(t, o); err != nil {
		t.Fatal(err)
	}
	if err := o.EnsureBucket(ctx); err != nil {
		t.Fatal(err)
	}
	id := "0193a6f1-1000-7000-8000-0000000000e1"
	for seq := range uint64(3) {
		if err := o.Put(ctx, chunkKey(id, seq), []byte{byte(seq), 1, 2}); err != nil {
			t.Fatal(err)
		}
	}
	other := chunkKey("0193a6f1-1000-7000-8000-0000000000e2", 0)
	if err := o.Put(ctx, other, []byte("x")); err != nil {
		t.Fatal(err)
	}
	got, err := o.Get(ctx, chunkKey(id, 2))
	if err != nil || !bytes.Equal(got, []byte{2, 1, 2}) {
		t.Fatalf("get: %v %v", got, err)
	}
	if err := o.DeletePrefix(ctx, recordingPrefix(id)); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Get(ctx, chunkKey(id, 0)); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if _, err := o.Get(ctx, other); err != nil {
		t.Fatalf("other recording deleted: %v", err)
	}
	// A replaced object larger than any chunk is refused without reading it
	// whole into memory.
	big := chunkKey(id, 9)
	if err := o.Put(ctx, big, make([]byte, maxObjectSize+1)); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Get(ctx, big); !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("oversized object: %v", err)
	}
}

// ensureBucketWhenReady creates the bucket, retrying with a bounded backoff
// while MinIO still reports that its object layer is initializing. A node can
// pass its readiness probe a moment before every subsystem accepts requests,
// so the first call is retried on that one error only (#61).
func ensureBucketWhenReady(t *testing.T, o *S3Objects) error {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	backoff := 100 * time.Millisecond
	for {
		err := o.EnsureBucket(t.Context())
		if err == nil || !strings.Contains(err.Error(), "Server not initialized") || time.Now().After(deadline) {
			return err
		}
		t.Logf("MinIO not initialized yet, retrying in %s: %v", backoff, err)
		select {
		case <-t.Context().Done():
			return err
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, 2*time.Second)
	}
}
