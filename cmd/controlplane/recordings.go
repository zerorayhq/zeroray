package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"time"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit/recordings"
)

// Recordings configures WS9's recording store (section 5.12, ADR-0034).
type Recordings struct {
	// ObjectStorage is the S3-compatible bucket that holds the encrypted
	// recording chunks (MinIO in the demo profile). Without an endpoint no
	// recording store runs, and applications with recording mode
	// "required" cannot be used (FR-REC-01).
	ObjectStorage ObjectStorage `yaml:"object_storage"`
}

// ObjectStorage is the S3 bucket of the recording store.
type ObjectStorage struct {
	// Endpoint is host[:port] of the S3 API, for example
	// minio.zeroray.svc:9000.
	Endpoint string `yaml:"endpoint"`
	Bucket   string `yaml:"bucket"`
	Region   string `yaml:"region"`
	// Insecure uses plain HTTP; development only.
	Insecure bool `yaml:"insecure"`
	// AccessKeyID and SecretAccessKey come only from the environment or a
	// mounted secret (ZERORAY_RECORDINGS_OBJECT_STORAGE_ACCESS_KEY_ID_FILE
	// and ..._SECRET_ACCESS_KEY_FILE); a configuration file that sets them
	// is rejected, and they are never logged (NFR-SEC-04).
	AccessKeyID     string `yaml:"access_key_id" zeroray:"env-only"`
	SecretAccessKey string `yaml:"secret_access_key" zeroray:"env-only"`
	// CAFile, when set, is the only trust for the endpoint's TLS
	// certificate.
	CAFile string `yaml:"ca_file"`
}

// Enabled reports whether object storage is configured.
func (o ObjectStorage) Enabled() bool { return o.Endpoint != "" }

// validate checks the recording store settings; it needs the master key
// (recording keys are wrapped by it) and so key_provider pkcs11.
func (r Recordings) validate(keyProvider string) error {
	o := r.ObjectStorage
	if !o.Enabled() {
		return nil
	}
	if o.Bucket == "" {
		return errors.New("recordings.object_storage.bucket is required with an endpoint")
	}
	if !validBucketName(o.Bucket) {
		return fmt.Errorf("recordings.object_storage.bucket %q is not a valid S3 bucket name (3 to 63 lower-case letters, digits, dots and hyphens, starting and ending with a letter or digit)", o.Bucket)
	}
	if keyProvider != "pkcs11" {
		return errors.New("recordings.object_storage requires key_provider.type pkcs11: recording keys are wrapped by the master key")
	}
	return nil
}

var (
	bucketNameRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	bucketBadDotsRE = regexp.MustCompile(`\.\.|\.-|-\.`)
	bucketIPRE      = regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`)
)

// validBucketName checks the S3 bucket naming rules that a bucket created
// by EnsureBucket must meet, so that a wrong name stops the start instead
// of failing in the background forever.
func validBucketName(name string) bool {
	return bucketNameRE.MatchString(name) && !bucketBadDotsRE.MatchString(name) && !bucketIPRE.MatchString(name)
}

// Retry timing of the recording bucket check; variables so that tests can
// shorten them.
var (
	bucketRetryInitial = 2 * time.Second
	bucketRetryMax     = time.Minute
	bucketCheckTimeout = 30 * time.Second
)

// bucketEnsurer is the part of the S3 store ensureBucket needs.
type bucketEnsurer interface {
	EnsureBucket(ctx context.Context) error
}

// ensureBucket creates the recording bucket if it is missing, retrying
// with backoff until it succeeds or ctx ends: object storage may start
// after the control plane, and until the bucket exists every recording
// write fails and is reported per recording (FR-REC-03, NFR-HA-03).
func ensureBucket(ctx context.Context, b bucketEnsurer, logger *slog.Logger) {
	wait := bucketRetryInitial
	for attempt := 1; ; attempt++ {
		cctx, cancel := context.WithTimeout(ctx, bucketCheckTimeout)
		err := b.EnsureBucket(cctx)
		cancel()
		if err == nil {
			if attempt > 1 {
				logger.InfoContext(ctx, "recording bucket ready", "attempts", attempt)
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
		logger.WarnContext(ctx, "recording bucket not ready; recordings cannot be stored until it is", "error", err, "retry_in", wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, bucketRetryMax)
	}
}

// plugRecordings builds WS9's recording store on the configured bucket and
// plugs it into the Edge API (IF-10), the Admin API recordings area (IF-1)
// and the background jobs (abandoned recordings and retention).
func plugRecordings(p *Plugged, d pluginDeps, auditSink contracts.AuditSink, sessions contracts.SessionReader) error {
	o := d.cfg.Recordings.ObjectStorage
	if !o.Enabled() {
		d.logger.Warn("no recording object storage configured; applications that require recording cannot be used")
		return nil
	}
	s3 := recordings.S3Config{
		Endpoint: o.Endpoint, Bucket: o.Bucket, Region: o.Region, Insecure: o.Insecure,
		AccessKeyID: o.AccessKeyID, SecretAccessKey: o.SecretAccessKey,
	}
	if o.CAFile != "" {
		pem, err := os.ReadFile(o.CAFile)
		if err != nil {
			return fmt.Errorf("recordings.object_storage.ca_file: %w", err)
		}
		s3.CABundlePEM = string(pem)
	}
	objs, err := recordings.NewS3(s3)
	if err != nil {
		return err
	}
	if o.Insecure {
		d.logger.Warn("recordings.object_storage.insecure is set: recording chunks travel to object storage over plain HTTP; use it for development only")
	}
	deps := recordings.Deps{
		Pool: d.pool, Objects: objs, Keys: d.env, Sessions: sessions,
		Applications: d.readers, Settings: d.readers, Audit: auditSink,
		Logger: d.logger.With("subsystem", "recordings"), Metrics: d.metrics,
	}
	if d.cpMetrics != nil {
		// WS10's metric set owns both metrics (ADR-0030).
		deps.Active, deps.Bytes, deps.Metrics = d.cpMetrics.RecordingsActive, d.cpMetrics.RecordingBytes, nil
	}
	rec, err := recordings.New(deps)
	if err != nil {
		return err
	}
	p.Edge.Recording = rec
	p.Hosted.RecordingsHandlers = rec
	bucketLog := d.logger.With("subsystem", "recordings")
	p.Background = append(p.Background,
		func(ctx context.Context) { ensureBucket(ctx, objs, bucketLog) },
		func(ctx context.Context) { _ = rec.Run(ctx) },
	)
	return nil
}
