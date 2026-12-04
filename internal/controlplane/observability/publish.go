package observability

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	dto "github.com/prometheus/client_model/go"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
)

// Sample names in observability_samples. Webhook counters are split by
// outcome so the label column holds only the endpoint ID.
const (
	sampleWebhookSuccess = "webhook_calls_success"
	sampleWebhookFailure = "webhook_calls_failure"
	sampleSIEMBacklog    = "siem_backlog_events"
	sampleSessions       = "sessions_active"
	sampleRecordings     = "recordings_active"
	sampleIntegrity      = "recording_integrity_failures"
	// sampleIntegritySeen rows hold, per source replica (label), the
	// integrity failure count the detector last accounted for; the leader
	// writes them so a leader change neither misses nor repeats failures.
	sampleIntegritySeen = "recording_integrity_seen"
)

type sample struct {
	metric, label string
	value         float64
}

// shared picks the samples this replica shares from its metric families.
func shared(mfs []*dto.MetricFamily) []sample {
	var out []sample
	label := func(m *dto.Metric, name string) string {
		for _, lp := range m.GetLabel() {
			if lp.GetName() == name {
				return lp.GetValue()
			}
		}
		return ""
	}
	for _, mf := range mfs {
		switch mf.GetName() {
		case "zeroray_controlplane_webhook_calls_total":
			for _, m := range mf.GetMetric() {
				name := sampleWebhookFailure
				if label(m, "outcome") == "success" {
					name = sampleWebhookSuccess
				}
				out = append(out, sample{name, label(m, "endpoint"), m.GetCounter().GetValue()})
			}
		case "zeroray_controlplane_siem_backlog_events":
			for _, m := range mf.GetMetric() {
				out = append(out, sample{sampleSIEMBacklog, label(m, "endpoint"), m.GetGauge().GetValue()})
			}
		case "zeroray_controlplane_sessions_active":
			for _, m := range mf.GetMetric() {
				out = append(out, sample{sampleSessions, "", m.GetGauge().GetValue()})
			}
		case "zeroray_controlplane_recording_integrity_failures_total":
			for _, m := range mf.GetMetric() {
				out = append(out, sample{sampleIntegrity, "", m.GetCounter().GetValue()})
			}
		case "zeroray_controlplane_recordings_active":
			for _, m := range mf.GetMetric() {
				out = append(out, sample{sampleRecordings, "", m.GetGauge().GetValue()})
			}
		}
	}
	return out
}

// PublishOnce registers this replica as a component, sets
// zeroray_controlplane_sessions_active from Options.Sessions, stores its
// shared samples and updates zeroray_controlplane_issues_open.
func (s *Service) PublishOnce(ctx context.Context) error {
	now := s.now()
	if s.o.Sessions != nil && s.o.Metrics != nil {
		n, err := s.o.Sessions.ActiveSessions(ctx)
		if err != nil {
			s.log.Warn("count active sessions", "error", err)
		} else {
			s.o.Metrics.SessionsActive.Set(float64(n))
		}
	}
	var samples []sample
	if s.o.Gatherer != nil {
		mfs, err := s.o.Gatherer.Gather()
		if err != nil {
			s.log.Warn("gather metrics for observability samples", "error", err)
		}
		samples = shared(mfs)
	}
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if err := upsertComponent(ctx, tx, componentReport{
			kind: kindControlPlane, key: s.o.Replica, version: s.o.Version,
			status: statusName(commonv1.ComponentStatus_COMPONENT_STATUS_READY), seen: now,
		}); err != nil {
			return err
		}
		for _, sm := range samples {
			if _, err := tx.Exec(ctx, `
INSERT INTO observability_samples (replica, metric, label, value, updated_at) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (replica, metric, label) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at`,
				s.o.Replica, sm.metric, sm.label, sm.value, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if s.o.Metrics != nil {
		var open int
		if err := s.o.Pool.QueryRow(ctx, `SELECT count(*) FROM issues WHERE resolved_at IS NULL`).Scan(&open); err != nil {
			return err
		}
		s.o.Metrics.IssuesOpen.Set(float64(open))
		if err := s.publishRays(ctx, now); err != nil {
			return err
		}
	}
	return nil
}

// rayOutcomes are the outcome values of zeroray_controlplane_rays:
// success counts online rays, failure offline ones (observability.md
// 3.4). Draining and revoked rays count as neither.
var rayOutcomes = map[adminapi.RayState]string{
	adminapi.RayStateOnline:  "success",
	adminapi.RayStateOffline: "failure",
}

// publishRays sets zeroray_controlplane_rays from the component registry,
// the same ray states the dashboard shows, with both outcomes for every
// group that has a ray. Series of groups without rays are removed. Every
// replica reports the same shared state, so queries take the maximum over
// replicas.
func (s *Service) publishRays(ctx context.Context, now time.Time) error {
	all, err := s.loadComponents(ctx, now)
	if err != nil {
		return err
	}
	rays, err := s.rayStates(ctx, s.visible(all, now))
	if err != nil {
		return err
	}
	counts := map[[2]string]int{}
	for _, r := range rays {
		if r.row.group == nil {
			continue
		}
		g := r.row.group.String()
		for _, o := range rayOutcomes {
			counts[[2]string{g, o}] += 0
		}
		if o, ok := rayOutcomes[r.state]; ok {
			counts[[2]string{g, o}]++
		}
	}
	s.rayMu.Lock()
	defer s.rayMu.Unlock()
	for k := range s.raySeries {
		if _, ok := counts[k]; !ok {
			s.o.Metrics.Rays.DeleteLabelValues(k[0], k[1])
		}
	}
	for k, n := range counts {
		s.o.Metrics.Rays.WithLabelValues(k[0], k[1]).Set(float64(n))
	}
	s.raySeries = counts
	return nil
}

// Publish runs PublishOnce every PublishInterval until ctx ends. Every
// control plane replica runs it (Plugged.Background in the control plane
// binary).
func (s *Service) Publish(ctx context.Context) {
	t := time.NewTicker(s.th.PublishInterval)
	defer t.Stop()
	for {
		if err := s.PublishOnce(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("publish observability samples", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// freshSamples returns metric -> label -> values of every replica that
// published within ReportStale.
func (s *Service) freshSamples(ctx context.Context, now time.Time) (map[string]map[string][]float64, error) {
	rows, err := s.o.Pool.Query(ctx, `SELECT metric, label, value FROM observability_samples WHERE updated_at >= $1`, now.Add(-s.th.ReportStale))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string][]float64{}
	for rows.Next() {
		var m, l string
		var v float64
		if err := rows.Scan(&m, &l, &v); err != nil {
			return nil, err
		}
		if out[m] == nil {
			out[m] = map[string][]float64{}
		}
		out[m][l] = append(out[m][l], v)
	}
	return out, rows.Err()
}

func sum(vs []float64) float64 {
	t := 0.0
	for _, v := range vs {
		t += v
	}
	return t
}

func maxOf(vs []float64) float64 {
	m := 0.0
	for _, v := range vs {
		m = max(m, v)
	}
	return m
}
