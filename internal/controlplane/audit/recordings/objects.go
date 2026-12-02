package recordings

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// ErrObjectNotFound is returned by ObjectStore.Get for a missing object.
var ErrObjectNotFound = errors.New("recordings: object not found")

// ObjectStore is the S3-compatible object storage in the management network
// that holds the encrypted chunks (section 5.12). Put must be durable when
// it returns.
type ObjectStore interface {
	Put(ctx context.Context, key string, data []byte) error
	Get(ctx context.Context, key string) ([]byte, error)
	// DeletePrefix removes every object whose key starts with prefix.
	DeletePrefix(ctx context.Context, prefix string) error
}

// chunkKey is recordings/<recording_id>/<sequence, 10 digits>.chunk
// (api/spec/recording.md section 6).
func chunkKey(id string, seq uint64) string {
	return fmt.Sprintf("recordings/%s/%010d.chunk", id, seq)
}

func recordingPrefix(id string) string { return "recordings/" + id + "/" }

// MemoryObjects is an in-memory ObjectStore for tests and development.
type MemoryObjects struct {
	mu sync.Mutex
	m  map[string][]byte
}

// NewMemoryObjects returns an empty MemoryObjects.
func NewMemoryObjects() *MemoryObjects { return &MemoryObjects{m: map[string][]byte{}} }

// Put implements ObjectStore.
func (o *MemoryObjects) Put(_ context.Context, key string, data []byte) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.m[key] = bytes.Clone(data)
	return nil
}

// Get implements ObjectStore.
func (o *MemoryObjects) Get(_ context.Context, key string) ([]byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	d, ok := o.m[key]
	if !ok {
		return nil, ErrObjectNotFound
	}
	return bytes.Clone(d), nil
}

// maxObjectSize is the largest object the store writes: one chunk's
// ciphertext with its GCM tag.
const maxObjectSize = MaxChunkPlaintext + gcmTagSize

// ErrObjectTooLarge reports a stored object larger than any chunk, which
// can only be a replaced or corrupted object (FR-REC-03).
var ErrObjectTooLarge = errors.New("recordings: object larger than a chunk")

// DeletePrefix implements ObjectStore.
func (o *MemoryObjects) DeletePrefix(_ context.Context, prefix string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for k := range o.m {
		if strings.HasPrefix(k, prefix) {
			delete(o.m, k)
		}
	}
	return nil
}

// Keys returns the stored keys in order.
func (o *MemoryObjects) Keys() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]string, 0, len(o.m))
	for k := range o.m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// S3Config configures S3Objects. The access key pair is a secret and comes
// from the environment or a mounted secret, never from the repository.
type S3Config struct {
	// Endpoint is host[:port] of the S3 API, for example
	// minio.zeroray.svc:9000.
	Endpoint string `yaml:"endpoint"`
	Bucket   string `yaml:"bucket"`
	Region   string `yaml:"region"`
	// Insecure uses plain HTTP; only for local development.
	Insecure        bool   `yaml:"insecure"`
	AccessKeyID     string `yaml:"access_key_id"`
	SecretAccessKey string `yaml:"secret_access_key"`
	// CABundlePEM, when set, is the only trust for the endpoint's TLS
	// certificate.
	CABundlePEM string `yaml:"ca_bundle_pem"`
}

// S3Objects stores objects in an S3-compatible bucket (MinIO in the demo
// profile).
type S3Objects struct {
	c      *minio.Client
	bucket string
}

// NewS3 returns an ObjectStore on the configured bucket.
func NewS3(cfg S3Config) (*S3Objects, error) {
	if cfg.Endpoint == "" || cfg.Bucket == "" {
		return nil, errors.New("recordings: object storage endpoint and bucket are required")
	}
	opts := &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.AccessKeyID, cfg.SecretAccessKey, ""),
		Secure: !cfg.Insecure,
		Region: cfg.Region,
	}
	if cfg.CABundlePEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(cfg.CABundlePEM)) {
			return nil, errors.New("recordings: object storage CA bundle has no certificate")
		}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		opts.Transport = tr
	}
	c, err := minio.New(cfg.Endpoint, opts)
	if err != nil {
		return nil, fmt.Errorf("recordings: object storage client: %w", err)
	}
	return &S3Objects{c: c, bucket: cfg.Bucket}, nil
}

// EnsureBucket creates the bucket when it does not exist.
func (o *S3Objects) EnsureBucket(ctx context.Context) error {
	ok, err := o.c.BucketExists(ctx, o.bucket)
	if err != nil {
		return fmt.Errorf("recordings: bucket: %w", err)
	}
	if ok {
		return nil
	}
	if err := o.c.MakeBucket(ctx, o.bucket, minio.MakeBucketOptions{}); err != nil {
		return fmt.Errorf("recordings: create bucket: %w", err)
	}
	return nil
}

// Put implements ObjectStore.
func (o *S3Objects) Put(ctx context.Context, key string, data []byte) error {
	_, err := o.c.PutObject(ctx, o.bucket, key, bytes.NewReader(data), int64(len(data)),
		minio.PutObjectOptions{ContentType: "application/octet-stream"})
	if err != nil {
		return fmt.Errorf("recordings: put object: %w", err)
	}
	return nil
}

// Get implements ObjectStore.
func (o *S3Objects) Get(ctx context.Context, key string) ([]byte, error) {
	obj, err := o.c.GetObject(ctx, o.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, fmt.Errorf("recordings: get object: %w", err)
	}
	defer func() { _ = obj.Close() }()
	// Read at most one byte more than the largest object the store writes,
	// so a replaced or corrupted object cannot exhaust memory.
	data, err := io.ReadAll(io.LimitReader(obj, maxObjectSize+1))
	if err != nil {
		if minio.ToErrorResponse(err).Code == minio.NoSuchKey {
			return nil, ErrObjectNotFound
		}
		return nil, fmt.Errorf("recordings: get object: %w", err)
	}
	if len(data) > maxObjectSize {
		return nil, ErrObjectTooLarge
	}
	return data, nil
}

// DeletePrefix implements ObjectStore.
func (o *S3Objects) DeletePrefix(ctx context.Context, prefix string) error {
	objs := o.c.ListObjects(ctx, o.bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true})
	for res := range o.c.RemoveObjects(ctx, o.bucket, objs, minio.RemoveObjectsOptions{}) {
		if res.Err != nil {
			return fmt.Errorf("recordings: delete object %s: %w", res.ObjectName, res.Err)
		}
	}
	return nil
}
