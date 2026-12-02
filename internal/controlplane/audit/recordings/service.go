// Package recordings is the recording store of WS9: the control plane side
// of IF-10 (RecordingService), the recordings index, the encrypted chunks in
// object storage, the integrity anchor in the audit chain, retention, and
// the recordings area of the Admin API (sections 5.12 and 6.10,
// api/spec/recording.md, FR-REC-03, FR-REC-04, ADR-0034).
package recordings

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/platform/telemetry"
)

// KeySealer wraps recording keys under the PKCS#11-held master key
// (NFR-SEC-04). *envelope.Envelope implements it.
type KeySealer interface {
	Seal(ctx context.Context, plaintext, associatedData []byte) ([]byte, error)
	Open(ctx context.Context, sealed, associatedData []byte) ([]byte, error)
}

// Defaults (section 5.12, ADR-0034).
const (
	DefaultRetentionDays = 90
	DefaultAbandonAfter  = 15 * time.Minute
	DefaultJobInterval   = 5 * time.Minute
	ackTimeout           = 10 * time.Second
	maxChunkDuration     = 5 * time.Second
)

// Deps are the dependencies of the recording store.
type Deps struct {
	// Pool connects as the runtime role with the grants of the recordings
	// migration.
	Pool    *pgxpool.Pool
	Objects ObjectStore
	Keys    KeySealer
	// Sessions resolves the session token of OpenRecording (WS2).
	Sessions contracts.SessionReader
	// Applications gives the recording mode, retention and name (WS1).
	Applications contracts.ApplicationReader
	// Settings gives the default retention (WS1); optional.
	Settings contracts.SettingsReader
	// Audit receives recording_start, recording_end, replay, export,
	// delete and recording_delete events (IF-8).
	Audit contracts.AuditSink

	Logger *slog.Logger
	// Active and Bytes are zeroray_controlplane_recordings_active and
	// zeroray_controlplane_recording_bytes_total from WS10's metric set
	// (metrics.ControlPlane.RecordingsActive and RecordingBytes, ADR-0030),
	// which owns their registration. Each one left nil is created here and
	// registered with Metrics.
	Active prometheus.Gauge
	Bytes  prometheus.Counter
	// IntegrityFailures is
	// zeroray_controlplane_recording_integrity_failures_total
	// (metrics.ControlPlane.RecordingIntegrity, ADR-0030): every integrity
	// failure found on replay start, stream or export. WS10's issue detection
	// raises a dashboard issue from it (recording.md section 5). Left nil it
	// is created here and registered with Metrics like Active and Bytes.
	IntegrityFailures prometheus.Counter
	// Metrics registers the collectors created here (tests and hosts
	// without the WS10 metric set). Nil registers nothing.
	Metrics prometheus.Registerer
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Rand is the source of recording keys; nil means crypto/rand.
	Rand io.Reader
	// AbandonAfter is how long an open recording may go without a chunk
	// before the job finalizes it as failed (default DefaultAbandonAfter).
	AbandonAfter time.Duration
	// JobInterval is how often Run looks for abandoned and expired
	// recordings (default DefaultJobInterval).
	JobInterval time.Duration
}

// Service implements edgev1.RecordingServiceServer (IF-10) and
// contracts.RecordingsHandlers (IF-1).
type Service struct {
	edgev1.UnimplementedRecordingServiceServer

	d         Deps
	log       *slog.Logger
	now       func() time.Time
	rand      io.Reader
	newID     func() string // recording IDs; tests fix it to the vector ID
	active    prometheus.Gauge
	bytes     prometheus.Counter
	integrity prometheus.Counter
}

var (
	_ edgev1.RecordingServiceServer = (*Service)(nil)
	_ contracts.RecordingsHandlers  = (*Service)(nil)
)

// New returns the recording store.
func New(d Deps) (*Service, error) {
	switch {
	case d.Pool == nil:
		return nil, errors.New("recordings: no database pool")
	case d.Objects == nil:
		return nil, errors.New("recordings: no object store")
	case d.Keys == nil:
		return nil, errors.New("recordings: no key sealer")
	case d.Sessions == nil || d.Applications == nil:
		return nil, errors.New("recordings: session and application readers are required")
	case d.Audit == nil:
		return nil, errors.New("recordings: no audit sink")
	}
	s := &Service{d: d, log: d.Logger, now: d.Now, rand: d.Rand, newID: audit.NewEventID}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.rand == nil {
		s.rand = rand.Reader
	}
	if s.d.AbandonAfter <= 0 {
		s.d.AbandonAfter = DefaultAbandonAfter
	}
	if s.d.JobInterval <= 0 {
		s.d.JobInterval = DefaultJobInterval
	}
	var own []prometheus.Collector
	s.active, s.bytes, s.integrity = d.Active, d.Bytes, d.IntegrityFailures
	if s.active == nil {
		s.active = prometheus.NewGauge(prometheus.GaugeOpts{
			Name: telemetry.Name("controlplane", "recordings", "active"),
			Help: "Recordings open.",
		})
		own = append(own, s.active)
	}
	if s.bytes == nil {
		s.bytes = prometheus.NewCounter(prometheus.CounterOpts{
			Name: telemetry.Name("controlplane", "recording_bytes", "total"),
			Help: "Ciphertext bytes stored.",
		})
		own = append(own, s.bytes)
	}
	if s.integrity == nil {
		s.integrity = prometheus.NewCounter(prometheus.CounterOpts{
			Name: telemetry.Name("controlplane", "recording_integrity_failures", "total"),
			Help: "Recording integrity failures found on replay or export.",
		})
		own = append(own, s.integrity)
	}
	if d.Metrics != nil {
		for _, c := range own {
			if err := d.Metrics.Register(c); err != nil {
				return nil, fmt.Errorf("recordings: register metrics: %w", err)
			}
		}
	}
	return s, nil
}

// Run finalizes abandoned recordings and deletes expired ones every
// JobInterval until ctx ends (FR-REC-03). Every replica may run it: each
// recording is locked while it is finalized; no transaction is held across
// an audit append.
func (s *Service) Run(ctx context.Context) error {
	t := time.NewTicker(s.d.JobInterval)
	defer t.Stop()
	s.refreshActive(ctx)
	for {
		if err := s.FinalizeAbandoned(ctx); err != nil && ctx.Err() == nil {
			s.log.ErrorContext(ctx, "finalizing abandoned recordings failed", "error", err)
		}
		if err := s.ReconcileAnchors(ctx); err != nil && ctx.Err() == nil {
			s.log.ErrorContext(ctx, "appending missing recording anchors failed", "error", err)
		}
		if err := s.DeleteExpired(ctx); err != nil && ctx.Err() == nil {
			s.log.ErrorContext(ctx, "recording retention failed", "error", err)
		}
		if err := s.DeleteExpiredReplayTokens(ctx); err != nil && ctx.Err() == nil {
			s.log.ErrorContext(ctx, "deleting expired replay tokens failed", "error", err)
		}
		s.refreshActive(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// refreshActive sets the active gauge from the index, so it is right across
// replicas and restarts.
func (s *Service) refreshActive(ctx context.Context) {
	var n int64
	if err := s.d.Pool.QueryRow(ctx, `SELECT count(*) FROM recordings WHERE state = 'recording'`).Scan(&n); err == nil {
		s.active.Set(float64(n))
	}
}
