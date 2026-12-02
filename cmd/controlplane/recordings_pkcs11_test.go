//go:build pkcs11

package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// recordingsMinioImage is the S3-compatible store of the demo profile, the
// same pin as the chart and WS9's adapter test (docker.io/minio/minio is no
// longer published). The server binary is started directly, because the
// image's start scripts need a writable root file system. Set
// ZERORAY_TEST_MINIO_IMAGE to use a mirror of the same image.
const (
	recordingsMinioImage  = "docker.io/bitnamilegacy/minio:2025.7.23-debian-12-r5"
	recordingsMinioBinary = "/opt/bitnami/minio/bin/minio"
)

// TestRecordingsBucketWithMinIO proves the recording store wiring against a
// real bucket (FR-REC-03, NFR-SEC-04): the control plane takes the
// credentials from mounted secret files and creates the bucket in the
// background. The late start of object storage is covered by
// TestEnsureBucketRetries. Run with make test-pkcs11; it skips where the
// MinIO image cannot be pulled.
func TestRecordingsBucketWithMinIO(t *testing.T) {
	module, token, pin := os.Getenv("ZERORAY_TEST_PKCS11_MODULE"), os.Getenv("ZERORAY_TEST_PKCS11_TOKEN_LABEL"), os.Getenv("ZERORAY_TEST_PKCS11_PIN")
	if module == "" || token == "" || pin == "" {
		t.Skip("ZERORAY_TEST_PKCS11_* not set; skipping SoftHSM2 test")
	}
	if !pgtest.DockerAvailable() {
		t.Skip("needs Docker")
	}
	ctx := t.Context()
	image := recordingsMinioImage
	if v := os.Getenv("ZERORAY_TEST_MINIO_IMAGE"); v != "" {
		image = v
	}
	// TEST-ONLY credentials of a throwaway container.
	const user, pass = "test-only-access", "test-only-secret-key"
	req := testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        image,
			Entrypoint:   []string{recordingsMinioBinary},
			Cmd:          []string{"server", "/data"},
			Tmpfs:        map[string]string{"/data": "rw,mode=1777"},
			Env:          map[string]string{"MINIO_ROOT_USER": user, "MINIO_ROOT_PASSWORD": pass},
			ExposedPorts: []string{"9000/tcp"},
			WaitingFor:   wait.ForHTTP("/minio/health/live").WithPort("9000/tcp").WithStartupTimeout(2 * time.Minute),
		},
	}
	req.Started = true
	ctr, err := testcontainers.GenericContainer(ctx, req)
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
	t.Cleanup(func() { _ = ctr.Terminate(context.Background()) })

	dir := t.TempDir()
	write := func(name, value string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pinFile, idFile, keyFile := write("pin", pin), write("access-key-id", user), write("secret-access-key", pass)

	endpoint, err := ctr.PortEndpoint(ctx, "9000/tcp", "")
	if err != nil {
		t.Fatal(err)
	}
	p := apptest.Start(t, run, map[string]string{
		"ZERORAY_DATABASE_URL":                                     pgtest.Start(t),
		"ZERORAY_DATABASE_MIGRATIONS_DIR":                          "../../db/migrations",
		"ZERORAY_BASE_DOMAIN":                                      "access.example.com",
		"ZERORAY_KEY_PROVIDER_TYPE":                                "pkcs11",
		"ZERORAY_KEY_PROVIDER_PKCS11_MODULE_PATH":                  module,
		"ZERORAY_KEY_PROVIDER_PKCS11_TOKEN_LABEL":                  token,
		"ZERORAY_KEY_PROVIDER_PKCS11_PIN_FILE":                     pinFile,
		"ZERORAY_KEY_PROVIDER_PKCS11_KEY_LABEL":                    "controlplane-test-minio-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		"ZERORAY_RECORDINGS_OBJECT_STORAGE_ENDPOINT":               endpoint,
		"ZERORAY_RECORDINGS_OBJECT_STORAGE_BUCKET":                 "recordings",
		"ZERORAY_RECORDINGS_OBJECT_STORAGE_INSECURE":               "true",
		"ZERORAY_RECORDINGS_OBJECT_STORAGE_ACCESS_KEY_ID_FILE":     idFile,
		"ZERORAY_RECORDINGS_OBJECT_STORAGE_SECRET_ACCESS_KEY_FILE": keyFile,
	})
	mc, err := minio.New(endpoint, &minio.Options{Creds: credentials.NewStaticV4(user, pass, ""), Secure: false})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		ok, err := mc.BucketExists(ctx, "recordings")
		if err == nil && ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("bucket not created: exists %v, err %v\n%s", ok, err, p.Logs.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	if strings.Contains(p.Logs.String(), pass) {
		t.Fatal("object storage secret written to the log")
	}
}
