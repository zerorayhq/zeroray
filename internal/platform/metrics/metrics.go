// Package metrics defines the Prometheus metrics every ZeroRay binary
// exposes (api/spec/observability.md section 3, FR-MON-02). WS10 owns the
// definitions; the workstreams that own the instrumented code update the
// collectors.
//
// Each component has one metric set: NewControlPlane, NewDataPlane and
// NewRay register every metric of section 3.4 that is not already
// registered by internal/platform (zeroray_<c>_build_info by
// telemetry.NewRegistry, zeroray_<c>_ready by app.New). A binary builds
// its set once from app.App.Metrics and hands the fields to the packages
// that update them.
//
// Labels whose values form a small closed set in the specification
// (outcome, protocol, stream_type) are initialized to zero, so dashboards and
// rate() see a series before the first event. Labels with open value sets
// (route, reason, endpoint, ray_group) appear on first use.
//
// Conformance (ParseSpec, CheckDefinitions, CheckExposition) compares a set
// and a binary's /metrics output with the specification, so a missing,
// undocumented or mistyped metric fails a test.
package metrics

import (
	"fmt"
	"slices"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/zerorayhq/zeroray/internal/platform/telemetry"
)

// Component names used in metric names (api/spec/observability.md 3.1).
const (
	ComponentControlPlane = "controlplane"
	ComponentDataPlane    = "dataplane"
	ComponentRay          = "ray"
)

// Components lists the three components in a fixed order.
var Components = []string{ComponentControlPlane, ComponentDataPlane, ComponentRay}

// Histogram bucket sets of api/spec/observability.md section 3.3.
var (
	// LatencyBuckets are for request and decision latency in seconds.
	LatencyBuckets = []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
	// DurationBuckets are for long durations (sessions, connections) in seconds.
	DurationBuckets = []float64{1, 10, 60, 300, 900, 1800, 3600, 7200, 14400, 28800}
	// SizeBuckets are for sizes in bytes.
	SizeBuckets = []float64{256, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304, 16777216, 67108864}
	// CountBuckets are for counts of things without a unit, such as the
	// events of one audit group commit.
	CountBuckets = []float64{1, 2, 5, 10, 20, 50, 100, 200, 500, 1000}
)

// Bounded label values from the specification, used to pre-initialize
// series.
var (
	DecisionOutcomes = []string{"allow", "deny", "pending"}
	ResultOutcomes   = []string{"success", "failure"}
	Protocols        = []string{"http", "rdp", "vnc", "ssh", "telnet"}
	StreamTypes      = []string{"tcp", "remote"}
	// DecisionPhases label
	// zeroray_controlplane_policy_decision_phase_duration_seconds: the
	// phases of one policy decision (ADR-0090 decision 3).
	DecisionPhases = []string{"session", "read", "evaluate", "previous_grant", "sign", "persist"}
)

// Reason values that observability.md section 3.4 names for the control
// plane's sign-in, denial, access request and temporary grant counters.
// NewControlPlane pre-initializes them, so the first event of a kind is
// visible to rate() and increase(). Reason returns OtherValue for a value
// outside its set.
var (
	// LoginFailureReasons label zeroray_controlplane_login_failures_total.
	LoginFailureReasons = []string{"invalid_state", "expired", "browser_binding_mismatch", "idp_error", "missing_code",
		"idp_unavailable", "code_exchange_failed", "missing_id_token", "invalid_id_token", "nonce_mismatch",
		"reauthentication_failed", "tenant_mismatch", "group_resolution_failed", "no_admin_role", "rate_limited", "internal"}
	// DenyReasons label zeroray_controlplane_policy_denials_total: the
	// IF-2 DenyReason values of a deny outcome (DENY_REASON_PENDING is the
	// pending outcome, not a denial).
	DenyReasons = []string{"policy_denied", "no_policy", "policy_invalid", "application_disabled", "context_changed",
		"error", "second_factor_required"}
	// AccessRequestReasons label zeroray_controlplane_access_requests_total.
	AccessRequestReasons = []string{"created", "approved", "rejected", "cancelled", "expired"}
	// TemporaryGrantReasons label zeroray_controlplane_temporary_grants_total.
	TemporaryGrantReasons = []string{"issued", "revoked", "expired"}
)

// Reason returns value when set contains it and OtherValue otherwise
// (observability.md section 3.2).
func Reason(value string, set []string) string {
	if slices.Contains(set, value) {
		return value
	}
	return OtherValue
}

// Type is a Prometheus metric type as written in the specification tables.
type Type string

// Metric types.
const (
	Counter   Type = "counter"
	Gauge     Type = "gauge"
	Histogram Type = "histogram"
)

// Definition describes one metric family: full name, type and label names
// in the order of the specification.
type Definition struct {
	Name   string
	Type   Type
	Labels []string
	Help   string
}

func (d Definition) String() string {
	return fmt.Sprintf("%s %s %v", d.Name, d.Type, d.Labels)
}

// builder registers metrics on one registry and records their definitions.
type builder struct {
	reg       prometheus.Registerer
	component string
	defs      []Definition
}

func (b *builder) name(name, unit string) string { return telemetry.Name(b.component, name, unit) }

// counterName appends _total after the unit, or directly after the name for
// counts of things.
func (b *builder) counterName(name, unit string) string {
	if unit == "" {
		return b.name(name, "total")
	}
	return b.name(name, unit+"_total")
}

func (b *builder) record(name string, t Type, help string, labels []string) {
	b.defs = append(b.defs, Definition{Name: name, Type: t, Labels: slices.Clone(labels), Help: help})
}

func (b *builder) gauge(name, unit, help string) prometheus.Gauge {
	n := b.name(name, unit)
	g := prometheus.NewGauge(prometheus.GaugeOpts{Name: n, Help: help})
	b.reg.MustRegister(g)
	b.record(n, Gauge, help, nil)
	return g
}

func (b *builder) gaugeVec(name, unit, help string, labels ...string) *prometheus.GaugeVec {
	n := b.name(name, unit)
	g := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: n, Help: help}, labels)
	b.reg.MustRegister(g)
	b.record(n, Gauge, help, labels)
	return g
}

func (b *builder) counter(name, unit, help string) prometheus.Counter {
	n := b.counterName(name, unit)
	c := prometheus.NewCounter(prometheus.CounterOpts{Name: n, Help: help})
	b.reg.MustRegister(c)
	b.record(n, Counter, help, nil)
	return c
}

func (b *builder) counterVec(name, unit, help string, labels ...string) *prometheus.CounterVec {
	n := b.counterName(name, unit)
	c := prometheus.NewCounterVec(prometheus.CounterOpts{Name: n, Help: help}, labels)
	b.reg.MustRegister(c)
	b.record(n, Counter, help, labels)
	return c
}

func (b *builder) histogram(name, unit, help string, buckets []float64) prometheus.Histogram {
	n := b.name(name, unit)
	h := prometheus.NewHistogram(prometheus.HistogramOpts{Name: n, Help: help, Buckets: buckets})
	b.reg.MustRegister(h)
	b.record(n, Histogram, help, nil)
	return h
}

func (b *builder) histogramVec(name, unit, help string, buckets []float64, labels ...string) *prometheus.HistogramVec {
	n := b.name(name, unit)
	h := prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: n, Help: help, Buckets: buckets}, labels)
	b.reg.MustRegister(h)
	b.record(n, Histogram, help, labels)
	return h
}

// Common holds the metrics every component registers through its set.
type Common struct {
	// CertificateExpiry is the Unix time when the component's own mTLS
	// certificate expires. Set it whenever the certificate is loaded or
	// renewed.
	CertificateExpiry prometheus.Gauge
}

func newCommon(b *builder) Common {
	return Common{
		CertificateExpiry: b.gauge("certificate_expiry_timestamp", "seconds",
			"Unix time when the component's own mTLS certificate expires."),
	}
}

// PlatformDefinitions returns the metrics of section 3.4 that
// internal/platform registers for every component (build_info, ready), so
// conformance checks can account for them.
func PlatformDefinitions(component string) []Definition {
	return []Definition{
		{Name: telemetry.Name(component, "build_info", ""), Type: Gauge, Labels: []string{"version", "revision", "goversion"}},
		{Name: telemetry.Name(component, "ready", ""), Type: Gauge, Labels: []string{"check"}},
	}
}

// ControlPlane is the control plane metric set.
type ControlPlane struct {
	Common

	HTTPRequests        *prometheus.CounterVec   // method, route, code
	HTTPRequestDuration *prometheus.HistogramVec // method, route
	GRPCRequests        *prometheus.CounterVec   // grpc_service, grpc_method, grpc_code
	GRPCRequestDuration *prometheus.HistogramVec // grpc_service, grpc_method
	EdgeLinks           prometheus.Gauge
	PolicyDecisions     *prometheus.CounterVec // outcome: allow, deny, pending
	PolicyDecisionTime  prometheus.Histogram
	PolicyDecisionPhase *prometheus.HistogramVec // phase: DecisionPhases
	PolicyDenials       *prometheus.CounterVec   // reason: DenyReasons
	WebhookCalls        *prometheus.CounterVec   // endpoint, outcome
	WebhookVerdicts     *prometheus.CounterVec   // endpoint, outcome: allow, deny, pending
	Logins              *prometheus.CounterVec   // outcome: success, failure
	LoginFailures       *prometheus.CounterVec   // reason: LoginFailureReasons
	AccessRequests      *prometheus.CounterVec   // reason: AccessRequestReasons
	TemporaryGrants     *prometheus.CounterVec   // reason: TemporaryGrantReasons
	GrantsIssued        prometheus.Counter
	Revocations         *prometheus.CounterVec // reason
	SessionsActive      prometheus.Gauge
	Rays                *prometheus.GaugeVec   // ray_group, outcome (success = online, failure = offline)
	AuditEvents         *prometheus.CounterVec // outcome
	SIEMBacklog         *prometheus.GaugeVec   // endpoint
	RecordingsActive    prometheus.Gauge
	RecordingBytes      prometheus.Counter
	RecordingIntegrity  prometheus.Counter // integrity check failures (recording.md section 5)
	IssuesOpen          prometheus.Gauge
	// DBPool exposes the database pool statistics (#409); the binary sets
	// its source once the pool exists.
	DBPool *PoolCollector
	// AuditGroupEvents, AuditGroupQueueWait and AuditGroupCommit describe
	// the audit group commit (#409, ADR-0089 decision 5): events per group
	// transaction, the wait of each caller's batch until its group starts,
	// and the time of the group transaction.
	AuditGroupEvents    prometheus.Histogram
	AuditGroupQueueWait prometheus.Histogram
	AuditGroupCommit    prometheus.Histogram

	defs []Definition
}

// NewControlPlane registers the control plane metrics on reg.
func NewControlPlane(reg prometheus.Registerer) *ControlPlane {
	b := &builder{reg: reg, component: ComponentControlPlane}
	m := &ControlPlane{Common: newCommon(b)}
	m.HTTPRequests = b.counterVec("http_requests", "", "Admin API and webhook API requests.", "method", "route", "code")
	m.HTTPRequestDuration = b.histogramVec("http_request_duration", "seconds", "Admin API and webhook API latency.", LatencyBuckets, "method", "route")
	m.GRPCRequests = b.counterVec("grpc_requests", "", "Edge API calls served.", "grpc_service", "grpc_method", "grpc_code")
	m.GRPCRequestDuration = b.histogramVec("grpc_request_duration", "seconds", "Edge API unary latency.", LatencyBuckets, "grpc_service", "grpc_method")
	m.EdgeLinks = b.gauge("edge_links", "", "Established edge links to data plane replicas.")
	m.PolicyDecisions = b.counterVec("policy_decisions", "", "Policy decisions by outcome.", "outcome")
	m.PolicyDecisionTime = b.histogram("policy_decision_duration", "seconds", "Policy decision time without webhook waits.", LatencyBuckets)
	m.PolicyDecisionPhase = b.histogramVec("policy_decision_phase_duration", "seconds", "Time of each phase of a policy decision.", LatencyBuckets, "phase")
	m.PolicyDenials = b.counterVec("policy_denials", "", "Denied policy decisions by deny reason.", "reason")
	m.WebhookCalls = b.counterVec("webhook_calls", "", "Webhook calls by endpoint and outcome.", "endpoint", "outcome")
	m.WebhookVerdicts = b.counterVec("webhook_verdicts", "", "Webhook verdicts answered or pushed, by endpoint and verdict.", "endpoint", "outcome")
	m.Logins = b.counterVec("logins", "", "Sign-ins through an identity provider by outcome.", "outcome")
	m.LoginFailures = b.counterVec("login_failures", "", "Failed sign-ins by reason.", "reason")
	m.AccessRequests = b.counterVec("access_requests", "", "Access request changes: created, approved, rejected, cancelled, expired.", "reason")
	m.TemporaryGrants = b.counterVec("temporary_grants", "", "Temporary grant changes: issued, revoked, expired.", "reason")
	m.GrantsIssued = b.counter("grants_issued", "", "Access grants signed.")
	m.Revocations = b.counterVec("revocations", "", "Revocations pushed, by reason.", "reason")
	m.SessionsActive = b.gauge("sessions_active", "", "Active user sessions.")
	m.Rays = b.gaugeVec("rays", "", "Rays per group by state (success = online, failure = offline).", "ray_group", "outcome")
	m.AuditEvents = b.counterVec("audit_events", "", "Audit events appended (success) or rejected as invalid (failure).", "outcome")
	m.SIEMBacklog = b.gaugeVec("siem_backlog_events", "", "Audit events not yet delivered per SIEM destination.", "endpoint")
	m.RecordingsActive = b.gauge("recordings_active", "", "Recordings open.")
	m.RecordingBytes = b.counter("recording", "bytes", "Ciphertext bytes of recordings stored.")
	m.RecordingIntegrity = b.counter("recording_integrity_failures", "", "Recording integrity check failures on replay, stream or export.")
	m.IssuesOpen = b.gauge("issues_open", "", "Open dashboard issues.")
	m.DBPool = b.poolCollector()
	m.AuditGroupEvents = b.histogram("audit_group_commit_events", "", "Audit events stored per group commit transaction.", CountBuckets)
	m.AuditGroupQueueWait = b.histogram("audit_group_commit_queue_wait", "seconds", "Time an audit append waited in the group commit queue until its group started.", LatencyBuckets)
	m.AuditGroupCommit = b.histogram("audit_group_commit_duration", "seconds", "Time of one audit group commit transaction, from acquiring a connection to the commit.", LatencyBuckets)
	for _, o := range DecisionOutcomes {
		m.PolicyDecisions.WithLabelValues(o)
	}
	for _, ph := range DecisionPhases {
		m.PolicyDecisionPhase.WithLabelValues(ph)
	}
	for _, o := range ResultOutcomes {
		m.AuditEvents.WithLabelValues(o)
		m.Logins.WithLabelValues(o)
	}
	for _, p := range []struct {
		vec *prometheus.CounterVec
		set []string
	}{
		{m.PolicyDenials, DenyReasons}, {m.LoginFailures, LoginFailureReasons},
		{m.AccessRequests, AccessRequestReasons}, {m.TemporaryGrants, TemporaryGrantReasons},
	} {
		for _, r := range p.set {
			p.vec.WithLabelValues(r)
		}
	}
	m.defs = b.defs
	return m
}

// Definitions returns the definitions of the metrics in this set.
func (m *ControlPlane) Definitions() []Definition { return slices.Clone(m.defs) }

// DataPlane is the data plane metric set.
type DataPlane struct {
	Common

	HTTPRequests        *prometheus.CounterVec // protocol, code
	HTTPRequestDuration prometheus.Histogram   // added proxy latency
	EdgeConnected       prometheus.Gauge
	Tunnels             *prometheus.GaugeVec   // ray_group
	StreamsOpen         *prometheus.GaugeVec   // stream_type
	StreamRejects       *prometheus.CounterVec // reason
	RemoteSessions      *prometheus.GaugeVec   // protocol
	RemoteCloses        *prometheus.CounterVec // reason
	RemoteDropped       *prometheus.CounterVec // opcode
	GrantRenewals       *prometheus.CounterVec // outcome
	RecordingChunks     *prometheus.CounterVec // outcome
	AuditDropped        *prometheus.CounterVec // reason: refused, buffer_full

	defs []Definition
}

// AuditDropReasons are the reason values of
// zeroray_dataplane_audit_events_dropped_total: the control plane
// refused the event, or the data plane's pending buffer was full.
var AuditDropReasons = []string{"refused", "buffer_full"}

// NewDataPlane registers the data plane metrics on reg.
func NewDataPlane(reg prometheus.Registerer) *DataPlane {
	b := &builder{reg: reg, component: ComponentDataPlane}
	m := &DataPlane{Common: newCommon(b)}
	m.HTTPRequests = b.counterVec("http_requests", "", "Proxied application requests and portal requests by status sent to the browser.", "protocol", "code")
	m.HTTPRequestDuration = b.histogram("http_request_duration", "seconds", "Added proxy latency up to the first upstream byte, excluding upstream time.", LatencyBuckets)
	m.EdgeConnected = b.gauge("edge_connected", "", "1 while at least one edge link is up.")
	m.Tunnels = b.gaugeVec("tunnels", "", "Ray tunnels held by this replica.", "ray_group")
	m.StreamsOpen = b.gaugeVec("streams_open", "", "Open tunnel streams.", "stream_type")
	m.StreamRejects = b.counterVec("stream_rejects", "", "StreamReject answers by code.", "reason")
	m.RemoteSessions = b.gaugeVec("remote_sessions", "", "Open remote session channels.", "protocol")
	m.RemoteCloses = b.counterVec("remote_closes", "", "Remote session channels closed, by close reason.", "reason")
	m.RemoteDropped = b.counterVec("remote_instructions_dropped", "", "Remote session instructions dropped by the channel filter.", "opcode")
	m.GrantRenewals = b.counterVec("grant_renewals", "", "RenewGrant results.", "outcome")
	m.RecordingChunks = b.counterVec("recording_chunks", "", "Recording chunks acknowledged (success) or failed (failure).", "outcome")
	m.AuditDropped = b.counterVec("audit_events_dropped", "", "Audit events the data plane dropped: refused by the control plane or buffer full.", "reason")
	for _, s := range StreamTypes {
		m.StreamsOpen.WithLabelValues(s)
	}
	for _, p := range Protocols[1:] { // remote protocols only
		m.RemoteSessions.WithLabelValues(p)
	}
	for _, o := range ResultOutcomes {
		m.GrantRenewals.WithLabelValues(o)
		m.RecordingChunks.WithLabelValues(o)
	}
	for _, r := range AuditDropReasons {
		m.AuditDropped.WithLabelValues(r)
	}
	m.defs = b.defs
	return m
}

// Definitions returns the definitions of the metrics in this set.
func (m *DataPlane) Definitions() []Definition { return slices.Clone(m.defs) }

// Ray is the ray metric set.
type Ray struct {
	Common

	Tunnels            prometheus.Gauge
	StreamsOpen        *prometheus.GaugeVec     // stream_type
	StreamRejects      *prometheus.CounterVec   // reason
	GraceStreams       *prometheus.CounterVec   // stream_type; grants in their degraded grace period (IF-5 2.3)
	TargetDialDuration *prometheus.HistogramVec // protocol
	TargetDialFailures *prometheus.CounterVec   // protocol
	StreamBytes        *prometheus.CounterVec   // stream_type
	ConfigRevision     prometheus.Gauge

	defs []Definition
}

// NewRay registers the ray metrics on reg.
func NewRay(reg prometheus.Registerer) *Ray {
	b := &builder{reg: reg, component: ComponentRay}
	m := &Ray{Common: newCommon(b)}
	m.Tunnels = b.gauge("tunnels", "", "Established tunnels.")
	m.StreamsOpen = b.gaugeVec("streams_open", "", "Open streams.", "stream_type")
	m.StreamRejects = b.counterVec("stream_rejects", "", "Streams rejected, by rejection code.", "reason")
	m.GraceStreams = b.counterVec("grace_streams", "", "Streams accepted with a grant in its degraded grace period.", "stream_type")
	m.TargetDialDuration = b.histogramVec("target_dial_duration", "seconds", "Time to connect to a target.", LatencyBuckets, "protocol")
	m.TargetDialFailures = b.counterVec("target_dial_failures", "", "Failed target connections.", "protocol")
	m.StreamBytes = b.counterVec("stream", "bytes", "Bytes copied in both directions.", "stream_type")
	m.ConfigRevision = b.gauge("config_revision", "", "Revision number of the loaded signed configuration.")
	for _, s := range StreamTypes {
		m.StreamsOpen.WithLabelValues(s)
		m.StreamBytes.WithLabelValues(s)
		m.GraceStreams.WithLabelValues(s)
	}
	for _, p := range Protocols {
		m.TargetDialFailures.WithLabelValues(p)
	}
	m.defs = b.defs
	return m
}

// Definitions returns the definitions of the metrics in this set.
func (m *Ray) Definitions() []Definition { return slices.Clone(m.defs) }

// Register registers the metric set of component on reg and returns its
// definitions. It is a convenience for tests and tools that need a
// component's set without its typed fields.
func Register(component string, reg prometheus.Registerer) ([]Definition, error) {
	switch component {
	case ComponentControlPlane:
		return NewControlPlane(reg).Definitions(), nil
	case ComponentDataPlane:
		return NewDataPlane(reg).Definitions(), nil
	case ComponentRay:
		return NewRay(reg).Definitions(), nil
	}
	return nil, fmt.Errorf("metrics: unknown component %q", component)
}
