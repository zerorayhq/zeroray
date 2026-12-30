// Package observability is the control plane's component registry, issue
// detection, dashboard data and Zabbix status summary (WS10; specification
// sections 5.11 and 7.1, api/spec/observability.md, IF-1 dashboard and
// issues; FR-MON-02, FR-MON-03, FR-ADM-04).
//
// Data flow (ADR-0030):
//
//   - WS1's Edge API forwards ComponentState events and tunnel reports to
//     the Service, which implements contracts.ComponentStateSink and keeps
//     the components and component_tunnels tables.
//   - Every control plane replica runs Publish: it registers itself as a
//     component and copies a few of its own metrics (webhook call counters,
//     SIEM backlog, active sessions and recordings) into
//     observability_samples, so the leader sees what every replica observed.
//   - The leader runs DetectJob every 15 seconds. It derives the open issues
//     from the registry, the samples and the certificate and revision
//     sources, opens new ones and resolves those whose condition cleared.
//   - The Admin API handlers (GetDashboard, ListIssues, GetIssue) and
//     StatusHandler (/status.json) read the same tables. None of this needs a
//     Prometheus server (section 5.11).
package observability

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
)

// RayLookup reads one ray (WS1). contracts.RayReader
// satisfies it.
type RayLookup interface {
	GetRay(ctx context.Context, id string) (adminapi.Ray, error)
}

// CertificateLister lists server certificates (WS11).
// contracts.CertificateReader satisfies it.
type CertificateLister interface {
	ListCertificates(ctx context.Context, opts contracts.ListOptions) (contracts.Page[adminapi.Certificate], error)
}

// RevisionSource returns the current configuration revision (WS1,
// table config_revisions). It is wiring inside the control plane binary,
// not a cross-component contract (ADR-0030).
type RevisionSource interface {
	CurrentRevision(ctx context.Context) (uint64, error)
}

// RevisionFunc adapts a function to RevisionSource.
type RevisionFunc func(ctx context.Context) (uint64, error)

// CurrentRevision calls f.
func (f RevisionFunc) CurrentRevision(ctx context.Context) (uint64, error) { return f(ctx) }

// Denial is one entry of the dashboard's recent denials.
type Denial = struct {
	ApplicationId adminapi.ResourceId  `json:"application_id"`
	AuditEventId  *adminapi.ResourceId `json:"audit_event_id,omitempty"`
	Reason        string               `json:"reason"`
	Time          time.Time            `json:"time"`
	User          *adminapi.UserRef    `json:"user,omitempty"`
}

// DenialSource returns the most recent access denials, newest first (WS9,
// from the audit store). Optional: without it the dashboard lists none.
type DenialSource interface {
	RecentDenials(ctx context.Context, limit int) ([]Denial, error)
}

// RemoteSessionCounter returns the number of active remote sessions.
// Optional: without it active_remote is 0.
type RemoteSessionCounter interface {
	ActiveRemoteSessions(ctx context.Context) (int, error)
}

// SessionCounter returns the number of active user sessions in the shared
// session store (WS2). Optional: without it
// zeroray_controlplane_sessions_active stays 0 unless another package
// sets it.
type SessionCounter interface {
	ActiveSessions(ctx context.Context) (int, error)
}

// Thresholds tune issue detection. Zero values take the defaults, chosen so
// that every issue is raised within 60 seconds of its fault (ADR-0030).
type Thresholds struct {
	// DetectInterval is the period of DetectJob. Default 15 s.
	DetectInterval time.Duration
	// PublishInterval is the period of Publish. Default 10 s. It must
	// stay below five sixths of ReportStale (ADR-0091); New refuses
	// longer intervals.
	PublishInterval time.Duration
	// ReportStale marks a data plane or control plane replica down when it
	// has not reported for this long, and stops counting its tunnels and
	// samples. Data planes report at least every 10 s. Default 30 s.
	ReportStale time.Duration
	// RayGrace is how long a known ray may have no tunnel before
	// ray_offline is raised, so reconnects do not flap. Default 15 s.
	RayGrace time.Duration
	// DriftGrace is how long a component may run an older configuration
	// revision before revision_drift is raised. Default 30 s.
	DriftGrace time.Duration
	// CertificateWarning and CertificateCritical are the remaining lifetimes
	// that raise certificate_expiry as warning and critical. Defaults 30 and
	// 7 days.
	CertificateWarning  time.Duration
	CertificateCritical time.Duration
	// WebhookWindow and WebhookMinFailures: webhook_outage is raised when an
	// endpoint had at least WebhookMinFailures failed and no successful calls
	// in the last WebhookWindow. It clears on the first success or after
	// WebhookQuiet without failures. Defaults 60 s, 3, 5 min.
	WebhookWindow      time.Duration
	WebhookMinFailures float64
	WebhookQuiet       time.Duration
	// SIEMWindow: siem_lag is raised when a destination's backlog stayed
	// above zero without decreasing for this long; SIEMCritical raises it as
	// critical at once. It clears when the backlog decreases or reaches
	// zero. Defaults 30 s and 100000 events.
	SIEMWindow   time.Duration
	SIEMCritical float64
	// AnchorLag: audit_anchor is raised when the newest signed audit
	// checkpoint is older than this and no enabled tcp_tls SIEM destination
	// has delivered it (issue #279). Default 15 min, a quarter of the
	// default checkpoint interval plus delivery retries.
	AnchorLag time.Duration
	// IntegrityClear: recording_integrity is raised on any increase of
	// zeroray_controlplane_recording_integrity_failures_total on any
	// replica and resolves this long after the last failure. A tampered
	// recording stays tampered, but the Admin API has no acknowledge
	// operation, so the resolved issue remains listed for ResolvedRetention
	// and the audit log keeps every failure. Default 24 h.
	IntegrityClear time.Duration
	// ReplicaRetention: a control plane or data plane replica that has not
	// reported for this long leaves the registry, its tunnels and its open
	// issues, provided another replica of the same kind still reports.
	// Rolling updates and rescheduled pods replace replicas under new names,
	// so the old names would otherwise stay "down" for ever; a complete
	// outage (no replica of the kind reporting) stays visible. Default 15 min.
	ReplicaRetention time.Duration
	// ReplacementWindow: a stopped replica is hidden from the dashboard,
	// /status.json and issue detection (and leaves the registry only after
	// ReplicaRetention) when it has its own successor of the same kind: one
	// first seen after its last report minus this window and after the
	// stopped replica itself (Service.replaced). Default 5 min (#171).
	ReplacementWindow time.Duration
	// CohortWindow: replicas of the same generation (pod name up to its
	// last "-") first seen within this window of each other, while the
	// earlier one still reported, started together (an install, one
	// rollout) and never count as each other's successor
	// (Service.replaced). Default 1 min (#171).
	CohortWindow time.Duration
	// ReplacementGrace: a stale control plane or data plane replica without
	// a successor is shown down, counts as offline in /status.json and
	// raises component_down only after it has not reported for
	// ReportStale plus this grace; until then it is shown degraded. A
	// successor may report for the first time only after the old replica
	// went stale, because a data plane replica reports once a control plane
	// replica has dialed it, which a control plane restarted together with
	// the data plane does only after its own start (#198). Default 10 s:
	// with ReportStale 30 s and DetectInterval 15 s, component_down is
	// raised at most 55 s after the last report, which leaves 5 s of the
	// WS10 60 s limit for the detection run itself and clock skew between
	// control plane replicas. The successor seen in #198 reported 2 s into
	// the grace.
	ReplacementGrace time.Duration
	// ResolvedRetention is how long resolved issues are kept. Default 30 days.
	ResolvedRetention time.Duration
}

func (t Thresholds) withDefaults() Thresholds {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&t.DetectInterval, 15*time.Second)
	def(&t.PublishInterval, 10*time.Second)
	def(&t.ReportStale, 30*time.Second)
	def(&t.RayGrace, 15*time.Second)
	def(&t.DriftGrace, 30*time.Second)
	def(&t.CertificateWarning, 30*24*time.Hour)
	def(&t.CertificateCritical, 7*24*time.Hour)
	def(&t.WebhookWindow, 60*time.Second)
	def(&t.WebhookQuiet, 5*time.Minute)
	def(&t.SIEMWindow, 30*time.Second)
	def(&t.AnchorLag, 15*time.Minute)
	def(&t.IntegrityClear, 24*time.Hour)
	def(&t.ReplicaRetention, 15*time.Minute)
	def(&t.ReplacementWindow, 5*time.Minute)
	def(&t.CohortWindow, time.Minute)
	def(&t.ReplacementGrace, 10*time.Second)
	def(&t.ResolvedRetention, 30*24*time.Hour)
	if t.WebhookMinFailures <= 0 {
		t.WebhookMinFailures = 3
	}
	if t.SIEMCritical <= 0 {
		t.SIEMCritical = 100000
	}
	return t
}

// Options configure a Service.
type Options struct {
	// Pool connects as the runtime role. Required.
	Pool *pgxpool.Pool
	// Replica is this control plane replica's name. Required.
	Replica string
	// Version is the control plane software version.
	Version string
	// Metrics is this replica's metric set; Publish reads the samples it
	// shares from Gatherer and sets IssuesOpen. Optional.
	Metrics  *metrics.ControlPlane
	Gatherer prometheus.Gatherer

	Rays         RayLookup
	Certificates CertificateLister
	Revisions    RevisionSource
	Denials      DenialSource
	Remote       RemoteSessionCounter
	// Sessions feeds zeroray_controlplane_sessions_active, which Publish
	// sets before it gathers the shared samples.
	Sessions SessionCounter

	Thresholds Thresholds
	Logger     *slog.Logger
	// Now returns the current time; tests replace it.
	Now func() time.Time
}

// Service implements the component registry, issue detection and the
// dashboard and issues parts of the Admin API.
type Service struct {
	o   Options
	th  Thresholds
	log *slog.Logger
	det *detector

	// rayMu guards raySeries, the zeroray_controlplane_rays series set by
	// the last publishRays, raysOK, the time of the last successful
	// publishRays, and rayVerdicts, the deleted or revoked rays publishRays
	// found, by ray ID.
	rayMu       sync.Mutex
	raySeries   map[[2]string]int
	raysOK      time.Time
	rayVerdicts map[string]rayVerdict
}

// New returns a Service.
func New(o Options) (*Service, error) {
	if o.Pool == nil {
		return nil, errors.New("observability: Pool is required")
	}
	if o.Replica == "" {
		return nil, errors.New("observability: Replica is required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	s := &Service{o: o, th: o.Thresholds.withDefaults(), log: o.Logger}
	if s.th.ReplicaRetention <= s.th.ReportStale {
		return nil, fmt.Errorf("observability: ReplicaRetention (%s) must exceed ReportStale (%s)", s.th.ReplicaRetention, s.th.ReportStale)
	}
	// An unchanged component's last_seen_at is rewritten only when it is
	// older than seenGranularity (ADR-0091), so the control plane's own row,
	// reported every PublishInterval, can be PublishInterval plus
	// seenGranularity old; it must stay younger than ReportStale.
	if s.th.PublishInterval+s.seenGranularity() >= s.th.ReportStale {
		return nil, fmt.Errorf("observability: PublishInterval (%s) must stay below ReportStale (%s) minus a sixth of it", s.th.PublishInterval, s.th.ReportStale)
	}
	s.det = newDetector()
	return s, nil
}

var (
	_ contracts.ComponentStateSink = (*Service)(nil)
	_ contracts.DashboardHandlers  = (*Service)(nil)
	_ contracts.IssuesHandlers     = (*Service)(nil)
)

func (s *Service) now() time.Time { return s.o.Now().UTC() }
