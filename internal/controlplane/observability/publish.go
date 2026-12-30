package observability

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dto "github.com/prometheus/client_model/go"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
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
// shared samples and updates zeroray_controlplane_issues_open and
// zeroray_controlplane_rays. When runs keep failing for ReportStale,
// this replica stops exporting zeroray_controlplane_rays until a later run
// succeeds (see publishRays).
func (s *Service) PublishOnce(ctx context.Context) (err error) {
	now := s.now()
	defer func() {
		if err != nil {
			s.raysFailed(now)
		}
	}()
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
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		if err := s.upsertComponent(ctx, tx, componentReport{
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

// rayVerdict is what a ray lookup found that cannot change again: the ray
// was deleted or revoked. publishRays keeps these per ray, so it does not
// read the same ray again on every run.
type rayVerdict int

const (
	rayDeleted rayVerdict = iota + 1
	rayRevoked
)

// publishRays sets zeroray_controlplane_rays from the component registry
// and both outcomes for every group that has a ray. A ray counts as online
// while it has a connected tunnel and as offline when it has none and is
// neither draining, revoked nor deleted; unlike the dashboard (rayStates),
// a ray revoked while its tunnel is still up counts as online until the
// tunnel closes. Series of groups without rays are removed. Every replica
// reports the same shared state, so queries take the maximum over
// replicas (max by (ray_group)).
//
// A replica whose runs have failed for ReportStale (it cannot read the
// registry or the rays) deletes all its series instead of keeping its last
// values, so the maximum over replicas shows the replicas that can (#189).
// A shorter failure keeps the last values, so a single failed run does not
// reset the for: timer of an alert such as ZeroRayRaysOffline
// (ADR-0077).
//
// It reads a ray (RayLookup.GetRay) only when the registry cannot tell its
// count: an offline ray, which may be revoked or deleted, or a ray whose
// group no tunnel reported. Deleted and revoked rays are left out, so a
// group whose only rays are revoked has no series. A deleted or revoked ray is read once per
// replica: the verdict is kept for as long as the registry lists the ray.
// An online ray counts as online without a read; a ray revoked while its
// tunnel is still up counts as online until the tunnel closes, which the
// revocation causes at once (IF-5).
func (s *Service) publishRays(ctx context.Context, now time.Time) error {
	s.rayMu.Lock()
	defer s.rayMu.Unlock()
	counts, err := s.rayCounts(ctx, now)
	if err != nil {
		s.raysFailedLocked(now)
		return err
	}
	s.raysOK = now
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

// rayCounts returns the zeroray_controlplane_rays values by group and
// outcome. Callers hold rayMu.
func (s *Service) rayCounts(ctx context.Context, now time.Time) (map[[2]string]int, error) {
	all, err := s.loadComponents(ctx, now)
	if err != nil {
		return nil, err
	}
	listed := map[string]bool{}
	counts := map[[2]string]int{}
	for _, c := range s.visible(all, now) {
		if c.kind != kindRay {
			continue
		}
		listed[c.key] = true
		state := adminapi.RayStateOffline
		switch {
		case c.tunnelsConnected > 0:
			state = adminapi.RayStateOnline
		case c.tunnelsDraining > 0:
			state = adminapi.RayStateDraining // counts as neither
		}
		group := c.group
		if s.o.Rays != nil && (state == adminapi.RayStateOffline || group == nil) {
			v, g, err := s.lookupRay(ctx, c.key)
			if err != nil {
				return nil, err
			}
			if v != 0 {
				continue
			}
			if group == nil {
				group = g
			}
		}
		if group == nil {
			continue
		}
		key := group.String()
		for _, o := range rayOutcomes {
			counts[[2]string{key, o}] += 0
		}
		if o, ok := rayOutcomes[state]; ok {
			counts[[2]string{key, o}]++
		}
	}
	for k := range s.rayVerdicts {
		if !listed[k] {
			delete(s.rayVerdicts, k)
		}
	}
	return counts, nil
}

// lookupRay returns a kept verdict for the ray, or reads it and returns
// its verdict (kept when there is one) and group. Callers hold rayMu.
func (s *Service) lookupRay(ctx context.Context, key string) (rayVerdict, *uuid.UUID, error) {
	if v, ok := s.rayVerdicts[key]; ok {
		return v, nil, nil
	}
	con, err := s.o.Rays.GetRay(ctx, key)
	var v rayVerdict
	switch {
	case errors.Is(err, contracts.ErrNotFound):
		v = rayDeleted
	case err != nil:
		return 0, nil, err
	case con.RevokedAt != nil || con.State != nil && *con.State == adminapi.RayStateRevoked:
		v = rayRevoked
	}
	if v != 0 {
		if s.rayVerdicts == nil {
			s.rayVerdicts = map[string]rayVerdict{}
		}
		s.rayVerdicts[key] = v
		return v, nil, nil
	}
	return 0, con.RayGroupId, nil
}

// raysFailed handles a failed run at now: when no run has set the rays
// gauge within ReportStale, it deletes every zeroray_controlplane_rays
// series of this replica; otherwise the last values stay.
func (s *Service) raysFailed(now time.Time) {
	if s.o.Metrics == nil {
		return
	}
	s.rayMu.Lock()
	defer s.rayMu.Unlock()
	s.raysFailedLocked(now)
}

func (s *Service) raysFailedLocked(now time.Time) {
	if !s.raysOK.IsZero() && now.Sub(s.raysOK) < s.th.ReportStale {
		return
	}
	for k := range s.raySeries {
		s.o.Metrics.Rays.DeleteLabelValues(k[0], k[1])
	}
	s.raySeries = nil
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
