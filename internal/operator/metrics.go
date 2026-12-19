package operator

import (
	"github.com/prometheus/client_golang/prometheus"
)

// Component is the component name in metric names and logs.
const Component = "operator"

// Reasons of zeroray_operator_released_resources_total.
const (
	// releaseRetained: the Retain deletion policy cleared the marker.
	releaseRetained = "retained"
	// releaseClaimedElsewhere: at deletion the marker named another tool
	// or another id, so the resource was left alone (ADR-0085 decision 6).
	releaseClaimedElsewhere = "claimed_elsewhere"
	// releaseMarkerCleared: at deletion the marker had been cleared.
	releaseMarkerCleared = "marker_cleared"
)

// Metrics are the operator's metrics (zeroray_operator_*).
type Metrics struct {
	// Released counts resources left in ZeroRay when their custom resource
	// was deleted, by kind and reason.
	Released *prometheus.CounterVec
	// Reconciles counts reconciles by kind and result: synced or the
	// reason of a Synced condition that is not true.
	Reconciles *prometheus.CounterVec
	// DriftCorrections counts patches that corrected a change made
	// elsewhere, by kind.
	DriftCorrections *prometheus.CounterVec
	// TokenExpiry is the expiry of each API token as a Unix time, by role
	// (ADR-0085 decision 7); absent while unknown.
	TokenExpiry *prometheus.GaugeVec
}

// NewMetrics creates the metrics and registers them on reg (nil: not
// registered, for tests).
func NewMetrics(reg prometheus.Registerer) *Metrics {
	name := func(n, unit string) string {
		s := "zeroray_" + Component + "_" + n
		if unit != "" {
			s += "_" + unit
		}
		return s
	}
	m := &Metrics{
		Released: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: name("released_resources", "total"),
			Help: "Resources left in ZeroRay when their custom resource was deleted, by kind and reason (retained, claimed_elsewhere, marker_cleared).",
		}, []string{"kind", "reason"}),
		Reconciles: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: name("reconciles", "total"),
			Help: "Reconciles by kind and result (synced or the reason of a Synced condition that is not true).",
		}, []string{"kind", "result"}),
		DriftCorrections: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: name("drift_corrections", "total"),
			Help: "Merge patches that corrected a change made outside the operator, by kind.",
		}, []string{"kind"}),
		TokenExpiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: name("api_token_expiry", "timestamp_seconds"),
			Help: "Expiry of the operator's API token as a Unix time, by role.",
		}, []string{"role"}),
	}
	if reg != nil {
		reg.MustRegister(m.Released, m.Reconciles, m.DriftCorrections, m.TokenExpiry)
	}
	return m
}

func roleLabel(r Role) string {
	if r == RolePolicyAdministrator {
		return "policy_administrator"
	}
	return "system_administrator"
}
