package remote

import (
	"github.com/prometheus/client_golang/prometheus"
)

// Metrics are the WS6 data plane metrics of api/spec/observability.md
// section 5 (data plane table).
type Metrics struct {
	Sessions *prometheus.GaugeVec
	Closes   *prometheus.CounterVec
	Dropped  *prometheus.CounterVec
	Renewals *prometheus.CounterVec
	Chunks   *prometheus.CounterVec
}

// NewMetrics creates the collectors and registers them with reg when reg is
// not nil.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Sessions: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "zeroray_dataplane_remote_sessions", Help: "Open IF-7 channels.",
		}, []string{"protocol"}),
		Closes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "zeroray_dataplane_remote_closes_total", Help: "IF-7 channels closed, by close reason.",
		}, []string{"reason"}),
		Dropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "zeroray_dataplane_remote_instructions_dropped_total", Help: "Browser or server instructions dropped by the IF-7 filter.",
		}, []string{"opcode"}),
		Renewals: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "zeroray_dataplane_grant_renewals_total", Help: "RenewGrant results.",
		}, []string{"outcome"}),
		Chunks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "zeroray_dataplane_recording_chunks_total", Help: "Recording chunks acknowledged or failed.",
		}, []string{"outcome"}),
	}
	if reg != nil {
		reg.MustRegister(m.Sessions, m.Closes, m.Dropped, m.Renewals, m.Chunks)
	}
	return m
}

// metricOpcodes is the IF-7 allow-list; any other opcode is labeled
// `other` to keep the label set bounded (observability.md section 3.2).
var metricOpcodes = map[string]bool{
	"size": true, "mouse": true, "touch": true, "key": true, "sync": true, "nop": true,
	"disconnect": true, "clipboard": true, "file": true, "put": true, "get": true,
	"blob": true, "end": true, "ack": true, "argv": true, "zeroray-recording-ack": true,
	"filesystem": true, "body": true, "required": true,
}

func (m *Metrics) dropped(opcode string) {
	if m == nil {
		return
	}
	if !metricOpcodes[opcode] {
		opcode = "other"
	}
	m.Dropped.WithLabelValues(opcode).Inc()
}
