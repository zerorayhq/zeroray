package policy

import (
	"context"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	platformmetrics "github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/policy"
)

// metrics are the policy engine's control plane metrics
// (api/spec/observability.md section 3.4). WS10 defines them in
// internal/platform/metrics; the control plane builds the set once and
// passes it as Config.Metrics, and WS3 updates these fields.
type metrics struct {
	decisions        *prometheus.CounterVec // outcome: allow, deny, pending
	decisionDuration prometheus.Histogram
	decisionPhase    *prometheus.HistogramVec // phase: platformmetrics.DecisionPhases
	webhookCalls     *prometheus.CounterVec   // endpoint, outcome: success, failure
	grantsIssued     prometheus.Counter
	revocations      *prometheus.CounterVec // reason
	denials          *prometheus.CounterVec // reason: deny reasons (ADR-0077)
	webhookVerdicts  *prometheus.CounterVec // endpoint, outcome: allow, deny, pending
	accessRequests   *prometheus.CounterVec // reason: created, approved, rejected, cancelled, expired
	temporaryGrants  *prometheus.CounterVec // reason: issued, revoked, expired
}

// newMetrics takes the policy engine fields of the control plane set. Nil
// uses an unregistered set, so the counters still work in tests and tools.
func newMetrics(cp *platformmetrics.ControlPlane) *metrics {
	if cp == nil {
		cp = platformmetrics.NewControlPlane(prometheus.NewRegistry())
	}
	return &metrics{
		decisions: cp.PolicyDecisions, decisionDuration: cp.PolicyDecisionTime, decisionPhase: cp.PolicyDecisionPhase, webhookCalls: cp.WebhookCalls,
		grantsIssued: cp.GrantsIssued, revocations: cp.Revocations,
		denials: cp.PolicyDenials, webhookVerdicts: cp.WebhookVerdicts,
		accessRequests: cp.AccessRequests, temporaryGrants: cp.TemporaryGrants,
	}
}

// Decision phases of zeroray_controlplane_policy_decision_phase_duration_seconds
// (ADR-0090 decision 3), indexes into platformmetrics.DecisionPhases.
const (
	phaseSession       = iota // resolve the session (in-process GetSession)
	phaseRead                 // application, database clock and assigned policy
	phaseEvaluate             // compile and evaluate the policy, with its reads
	phasePreviousGrant        // read the grant a renewal replaces
	phaseSign                 // sign the grant
	phasePersist              // audit event with the grant record, or the grant record alone
	numPhases
)

// phaseTimes accumulates the time of each phase one decision ran.
type phaseTimes struct {
	d   [numPhases]time.Duration
	ran [numPhases]bool
}

// add adds the time since start to phase ph.
func (t *phaseTimes) add(ph int, start time.Time) { t.addDuration(ph, time.Since(start)) }

func (t *phaseTimes) addDuration(ph int, d time.Duration) {
	t.d[ph] += d
	t.ran[ph] = true
}

// observePhases records the phases a decision ran, once per decision.
func (m *metrics) observePhases(t *phaseTimes) {
	if m == nil || m.decisionPhase == nil {
		return
	}
	for ph := range numPhases {
		if t.ran[ph] {
			m.decisionPhase.WithLabelValues(platformmetrics.DecisionPhases[ph]).Observe(t.d[ph].Seconds())
		}
	}
}

// Access request and temporary grant changes counted after their
// transaction commits, once whichever replica commits them
// (zeroray_controlplane_access_requests_total and
// zeroray_controlplane_temporary_grants_total, ADR-0077).
const (
	requestCreated   = "created"
	requestApproved  = "approved"
	requestRejected  = "rejected"
	requestCancelled = "cancelled"
	requestExpired   = "expired"
	grantIssued      = "issued"
	grantRevoked     = "revoked"
	grantExpired     = "expired"
)

func (m *metrics) accessRequest(reason string, n int) {
	if m != nil && n > 0 {
		m.accessRequests.WithLabelValues(platformmetrics.Reason(reason, platformmetrics.AccessRequestReasons)).Add(float64(n))
	}
}

func (m *metrics) temporaryGrant(reason string) {
	if m != nil {
		m.temporaryGrants.WithLabelValues(platformmetrics.Reason(reason, platformmetrics.TemporaryGrantReasons)).Inc()
	}
}

// verdict counts a verdict of a webhook endpoint: allow or deny answered
// or pushed, pending for a call answered with 202.
func (m *metrics) verdict(endpointID, outcome string) {
	if m != nil {
		m.webhookVerdicts.WithLabelValues(endpointID, outcome).Inc()
	}
}

// decision counts a recorded decision by outcome and, for a denial, by
// deny reason (zeroray_controlplane_policy_denials_total).
func (m *metrics) decision(reason string) {
	outcome := "allow"
	switch reason {
	case "":
	case policy.ReasonPending:
		outcome = "pending"
	default:
		outcome = "deny"
		m.denials.WithLabelValues(platformmetrics.Reason(reason, platformmetrics.DenyReasons)).Inc()
	}
	m.decisions.WithLabelValues(outcome).Inc()
}

// revocationReason is the reason label: the IF-2 RevocationReason name
// without its prefix, in lower case (session_terminated, policy_changed,
// webhook_deny, ...).
func revocationReason(r int32) string {
	return strings.ToLower(strings.TrimPrefix(edgev1.RevocationReason(r).String(), "REVOCATION_REASON_"))
}

// countingStore counts revocations where they are committed, once per
// revocation whichever replica commits it.
type countingStore struct {
	Store
	m *metrics
}

func (c countingStore) InsertRevocation(ctx context.Context, r RevocationRecord) (uint64, error) {
	seq, err := c.Store.InsertRevocation(ctx, r)
	if err == nil {
		c.m.revocations.WithLabelValues(revocationReason(r.Reason)).Inc()
	}
	return seq, err
}

func (c countingStore) UpdatePolicy(ctx context.Context, p PolicyRecord, newVersion bool, revs []RevocationRecord) error {
	err := c.Store.UpdatePolicy(ctx, p, newVersion, revs)
	if err == nil {
		for _, r := range revs {
			c.m.revocations.WithLabelValues(revocationReason(r.Reason)).Inc()
		}
	}
	return err
}
