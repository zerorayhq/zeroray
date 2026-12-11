package observability

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
)

// detector keeps the short history that the counter and backlog rules
// need. It lives in memory on the leader; after a leader change the rules
// start from an empty history, which delays a new issue by at most one
// window but never resolves an open one by mistake: open issues stay open
// until the history can show recovery (see detectWebhooks and detectSIEM).
type detector struct {
	mu sync.Mutex
	// started is the time of this detector's first webhook evaluation; the
	// webhook history covers WebhookQuiet only from started+WebhookQuiet on.
	started time.Time
	// last is the time of the previous DetectOnce on this replica.
	last    time.Time
	webhook map[string][]counterPoint
	siem    map[string][]gaugePoint
}

type counterPoint struct {
	t                time.Time
	success, failure float64
}

type gaugePoint struct {
	t time.Time
	v float64
}

func newDetector() *detector {
	return &detector{webhook: map[string][]counterPoint{}, siem: map[string][]gaugePoint{}}
}

// resetIfStale drops the history when this replica did not evaluate for
// longer than gap, for example because another replica held leadership in
// between: the history then has holes and must not count as covering
// WebhookQuiet.
func (d *detector) resetIfStale(now time.Time, gap time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.last.IsZero() && now.Sub(d.last) > gap {
		d.started = time.Time{}
		d.webhook = map[string][]counterPoint{}
		d.siem = map[string][]gaugePoint{}
	}
	d.last = now
}

// DetectJobName is the name of the singleton job.
const DetectJobName = "observability-detect"

// DetectInterval returns the configured period of DetectOnce, for the
// control plane's job runner.
func (s *Service) DetectInterval() time.Duration { return s.th.DetectInterval }

// DetectOnce evaluates every issue rule once and syncs the issues table.
// It runs on the job leader only (jobs.Job named DetectJobName).
func (s *Service) DetectOnce(ctx context.Context) error {
	now := s.now()
	s.det.resetIfStale(now, 2*s.th.DetectInterval)
	if err := s.expireReplicas(ctx, now); err != nil {
		return fmt.Errorf("observability: expire replicas: %w", err)
	}
	all, err := s.loadComponents(ctx, now)
	if err != nil {
		return fmt.Errorf("observability: load components: %w", err)
	}
	// Replaced replicas raise no component_down or revision_drift (#171).
	comps := s.visible(all, now)
	open, err := s.openIssueKeys(ctx)
	if err != nil {
		return err
	}
	var (
		want      []issue
		evaluated []string
		errs      []error
	)
	add := func(category string, is []issue, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", category, err))
			return
		}
		evaluated = append(evaluated, category)
		want = append(want, is...)
	}

	is, err := s.detectComponents(ctx, now, comps)
	add(CategoryComponentDown, is.down, err)
	add(CategoryRayOffline, is.offline, err)
	is2, err := s.detectDrift(ctx, now, comps)
	add(CategoryRevisionDrift, is2, err)
	is2, err = s.detectCertificates(ctx, now)
	add(CategoryCertificateExpiry, is2, err)

	is2, eval, accounted, err := s.detectIntegrity(ctx, now)
	if err != nil || eval {
		add(CategoryRecordingIntegrity, is2, err)
	}

	is2, err = s.detectAnchor(ctx, now)
	add(CategoryAuditAnchor, is2, err)

	samples, err := s.freshSamples(ctx, now)
	if err == nil {
		add(CategoryWebhookOutage, s.detectWebhooks(now, samples, open), nil)
		add(CategorySIEMLag, s.detectSIEM(now, samples, open), nil)
	} else {
		errs = append(errs, fmt.Errorf("samples: %w", err))
	}

	if err := s.syncIssues(ctx, now, evaluated, want, accounted); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (s *Service) openIssueKeys(ctx context.Context) (map[string]bool, error) {
	rows, err := s.o.Pool.Query(ctx, `SELECT dedup_key FROM issues WHERE resolved_at IS NULL`)
	if err != nil {
		return nil, err
	}
	keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(keys))
	for _, k := range keys {
		out[k] = true
	}
	return out, nil
}

type componentIssues struct{ down, offline []issue }

// detectComponents raises component_down for data plane replicas that
// stopped reporting and ray_offline for rays without a tunnel
// for longer than RayGrace. Revoked and disabled rays raise
// nothing; deleted ones leave the registry.
func (s *Service) detectComponents(ctx context.Context, now time.Time, comps []componentRow) (componentIssues, error) {
	var out componentIssues
	for _, c := range comps {
		switch c.kind {
		case kindDataPlane:
			if s.down(c, now) {
				id := c.id
				out.down = append(out.down, issue{
					dedup: CategoryComponentDown + ":" + c.id.String(), category: CategoryComponentDown,
					severity:    string(adminapi.IssueSeverityCritical),
					title:       fmt.Sprintf("Data plane %s is not reporting", c.name),
					detail:      fmt.Sprintf("No report since %s.", c.lastSeen.UTC().Format(time.RFC3339)),
					subjectType: string(adminapi.IssueSubjectTypeDataplane), subjectID: &id, subjectName: c.name,
				})
			}
		case kindRay:
			var since *time.Time
			if !s.fresh(c, now) {
				since = c.offlineSince
				if since == nil {
					since = &now
				}
			}
			if err := s.setSince(ctx, c.id, "offline_since", since); err != nil {
				return out, err
			}
			if since == nil || now.Sub(*since) < s.th.RayGrace {
				continue
			}
			name := c.name
			if s.o.Rays != nil {
				con, err := s.o.Rays.GetRay(ctx, c.key)
				switch {
				case errors.Is(err, contracts.ErrNotFound):
					if _, err := s.o.Pool.Exec(ctx, `DELETE FROM components WHERE id = $1`, c.id); err != nil {
						return out, err
					}
					continue
				case err != nil:
					return out, err
				}
				if con.State != nil && *con.State == adminapi.RayStateRevoked || con.RevokedAt != nil {
					continue
				}
				name = con.Name
			}
			id := c.id
			out.offline = append(out.offline, issue{
				dedup: CategoryRayOffline + ":" + c.id.String(), category: CategoryRayOffline,
				severity:    string(adminapi.IssueSeverityWarning),
				title:       fmt.Sprintf("Ray %s is offline", name),
				detail:      fmt.Sprintf("No tunnel to any data plane since %s.", since.UTC().Format(time.RFC3339)),
				subjectType: string(adminapi.IssueSubjectTypeRay), subjectID: &id, subjectName: name,
			})
		}
	}
	return out, nil
}

func (s *Service) setSince(ctx context.Context, id uuid.UUID, column string, since *time.Time) error {
	// column is one of two constants, never input.
	_, err := s.o.Pool.Exec(ctx, `UPDATE components SET `+column+` = $2 WHERE id = $1 AND `+column+` IS DISTINCT FROM $2`, id, since)
	return err
}

// detectDrift raises revision_drift for reachable data planes and
// rays that run an older configuration revision than the current
// one for longer than DriftGrace.
func (s *Service) detectDrift(ctx context.Context, now time.Time, comps []componentRow) ([]issue, error) {
	if s.o.Revisions == nil {
		return nil, nil
	}
	current, err := s.o.Revisions.CurrentRevision(ctx)
	if err != nil {
		return nil, err
	}
	var out []issue
	for _, c := range comps {
		if c.kind == kindControlPlane {
			continue
		}
		var since *time.Time
		if s.fresh(c, now) && c.revision > 0 && uint64(c.revision) < current {
			since = c.behindSin
			if since == nil {
				since = &now
			}
		}
		if err := s.setSince(ctx, c.id, "behind_since", since); err != nil {
			return nil, err
		}
		if since == nil || now.Sub(*since) < s.th.DriftGrace {
			continue
		}
		st := adminapi.IssueSubjectTypeDataplane
		what := "Data plane"
		if c.kind == kindRay {
			st, what = adminapi.IssueSubjectTypeRay, "Ray"
		}
		id := c.id
		out = append(out, issue{
			dedup: CategoryRevisionDrift + ":" + c.id.String(), category: CategoryRevisionDrift,
			severity:    string(adminapi.IssueSeverityWarning),
			title:       fmt.Sprintf("%s %s runs an old configuration", what, c.name),
			detail:      fmt.Sprintf("Runs revision %d, current revision is %d.", c.revision, current),
			subjectType: string(st), subjectID: &id, subjectName: c.name,
		})
	}
	return out, nil
}

// detectCertificates raises certificate_expiry for server certificates
// that expire within CertificateWarning (warning) or CertificateCritical
// (critical), or have expired.
func (s *Service) detectCertificates(ctx context.Context, now time.Time) ([]issue, error) {
	if s.o.Certificates == nil {
		return nil, nil
	}
	var out []issue
	opts := contracts.ListOptions{Limit: maxLimit}
	for range 100 { // at most 20000 certificates
		page, err := s.o.Certificates.ListCertificates(ctx, opts)
		if err != nil {
			return nil, err
		}
		for _, c := range page.Items {
			if c.NotAfter == nil || c.Id == nil {
				continue
			}
			left := c.NotAfter.Sub(now)
			if left > s.th.CertificateWarning {
				continue
			}
			sev := adminapi.IssueSeverityWarning
			title := fmt.Sprintf("Certificate %s expires in %d days", c.Name, int(math.Ceil(left.Hours()/24)))
			switch {
			case left <= 0:
				sev, title = adminapi.IssueSeverityCritical, fmt.Sprintf("Certificate %s has expired", c.Name)
			case left <= s.th.CertificateCritical:
				sev = adminapi.IssueSeverityCritical
			}
			id := *c.Id
			detail := fmt.Sprintf("Not valid after %s.", c.NotAfter.UTC().Format(time.RFC3339))
			if c.LastError != nil && *c.LastError != "" {
				detail += " Last renewal error: " + *c.LastError
			}
			out = append(out, issue{
				dedup: CategoryCertificateExpiry + ":" + id.String(), category: CategoryCertificateExpiry,
				severity: string(sev), title: title, detail: detail,
				subjectType: string(adminapi.IssueSubjectTypeCertificate), subjectID: &id, subjectName: c.Name,
			})
		}
		if page.NextCursor == "" {
			return out, nil
		}
		opts.Cursor = page.NextCursor
	}
	return out, nil
}

// detectWebhooks raises webhook_outage for endpoints with at least
// WebhookMinFailures failed and no successful calls within WebhookWindow,
// summed over the control plane replicas. An open issue stays open until a
// call succeeds or no call failed for WebhookQuiet.
func (s *Service) detectWebhooks(now time.Time, samples map[string]map[string][]float64, open map[string]bool) []issue {
	s.det.mu.Lock()
	defer s.det.mu.Unlock()
	if s.det.started.IsZero() {
		s.det.started = now
	}
	// Until the history spans WebhookQuiet (after a leader change or a
	// restart), "no call failed for WebhookQuiet" cannot be shown, so an open
	// issue clears only on a successful call.
	covered := now.Sub(s.det.started) >= s.th.WebhookQuiet
	endpoints := map[string]bool{}
	for l := range samples[sampleWebhookSuccess] {
		endpoints[l] = true
	}
	for l := range samples[sampleWebhookFailure] {
		endpoints[l] = true
	}
	for ep := range s.det.webhook {
		if !endpoints[ep] {
			delete(s.det.webhook, ep)
		}
	}
	var out []issue
	for _, ep := range sortedKeys(endpoints) {
		h := append(s.det.webhook[ep], counterPoint{now, sum(samples[sampleWebhookSuccess][ep]), sum(samples[sampleWebhookFailure][ep])})
		h = trimCounter(h, now.Add(-s.th.WebhookQuiet))
		s.det.webhook[ep] = h
		id, err := uuid.Parse(ep)
		if err != nil {
			continue
		}
		key := CategoryWebhookOutage + ":" + id.String()
		succW, failW := deltas(h, now.Add(-s.th.WebhookWindow))
		_, failQ := deltas(h, now.Add(-s.th.WebhookQuiet))
		raise := succW == 0 && failW >= s.th.WebhookMinFailures
		if open[key] {
			raise = succW == 0 && (failQ > 0 || !covered)
		}
		if !raise {
			continue
		}
		out = append(out, issue{
			dedup: key, category: CategoryWebhookOutage, severity: string(adminapi.IssueSeverityWarning),
			title:       "Webhook endpoint is failing",
			detail:      fmt.Sprintf("%.0f failed and no successful calls in the last %s.", failW, s.th.WebhookWindow),
			subjectType: string(adminapi.IssueSubjectTypeWebhookEndpoint), subjectID: &id,
		})
	}
	if !covered {
		// Endpoints whose counters no replica has published since the
		// restart have no history at all; keep their open issues as they are.
		for _, key := range sortedKeys(open) {
			ep, ok := strings.CutPrefix(key, CategoryWebhookOutage+":")
			if !ok || endpoints[ep] {
				continue
			}
			id, err := uuid.Parse(ep)
			if err != nil {
				continue
			}
			out = append(out, issue{dedup: key, category: CategoryWebhookOutage, refreshOnly: true,
				severity: string(adminapi.IssueSeverityWarning), title: "Webhook endpoint is failing",
				subjectType: string(adminapi.IssueSubjectTypeWebhookEndpoint), subjectID: &id})
		}
	}
	return out
}

// detectSIEM raises siem_lag for destinations whose backlog stayed above
// zero without decreasing for SIEMWindow, or exceeds SIEMCritical.
func (s *Service) detectSIEM(now time.Time, samples map[string]map[string][]float64, open map[string]bool) []issue {
	s.det.mu.Lock()
	defer s.det.mu.Unlock()
	cur := samples[sampleSIEMBacklog]
	for ep := range s.det.siem {
		if _, ok := cur[ep]; !ok {
			delete(s.det.siem, ep)
		}
	}
	var out []issue
	for _, ep := range sortedKeys(cur) {
		v := maxOf(cur[ep])
		h := append(s.det.siem[ep], gaugePoint{now, v})
		h = trimGauge(h, now.Add(-2*s.th.SIEMWindow))
		s.det.siem[ep] = h
		id, err := uuid.Parse(ep)
		if err != nil {
			continue
		}
		key := CategorySIEMLag + ":" + id.String()
		stuck := v > 0 && stalled(h, now.Add(-s.th.SIEMWindow))
		if open[key] {
			// Clear only once the backlog empties or delivery makes progress.
			stuck = v > 0 && !decreased(h, now.Add(-s.th.SIEMWindow))
		}
		sev := adminapi.IssueSeverityWarning
		if v >= s.th.SIEMCritical {
			stuck, sev = true, adminapi.IssueSeverityCritical
		}
		if !stuck {
			continue
		}
		out = append(out, issue{
			dedup: key, category: CategorySIEMLag, severity: string(sev),
			title:       "SIEM export is falling behind",
			detail:      fmt.Sprintf("%.0f audit events are waiting for delivery.", v),
			subjectType: string(adminapi.IssueSubjectTypeSiemDestination), subjectID: &id,
		})
	}
	return out
}

// detectAnchor raises audit_anchor when the signed audit checkpoints have
// no copy outside the deployment (issue #279, ADR-0033): a checkpoint
// exists but no enabled SIEM destination over TLS receives the export, or
// the newest checkpoint is older than AnchorLag and none of them has
// delivered it yet. UDP destinations do not count, because their cursor
// moves without any confirmation of delivery.
func (s *Service) detectAnchor(ctx context.Context, now time.Time) ([]issue, error) {
	var (
		cpSeq   *int64
		cpTime  *time.Time
		dests   int64
		deliver *int64
	)
	err := s.o.Pool.QueryRow(ctx, `
SELECT (SELECT max(event_seq) FROM audit_checkpoints),
       (SELECT max(time) FROM audit_checkpoints),
       count(d.id),
       max(c.last_seq)
FROM siem_destinations d LEFT JOIN siem_cursors c ON c.destination_id = d.id
WHERE d.enabled AND d.transport = 'tcp_tls'`).Scan(&cpSeq, &cpTime, &dests, &deliver)
	if err != nil {
		return nil, err
	}
	if cpSeq == nil {
		return nil, nil
	}
	sev := string(adminapi.IssueSeverityWarning)
	if dests == 0 {
		return []issue{{dedup: CategoryAuditAnchor, category: CategoryAuditAnchor, severity: sev,
			title: "Audit checkpoints have no copy outside the deployment",
			detail: "No enabled SIEM destination over TLS receives the signed audit checkpoints, so later tampering " +
				"with the audit log cannot be proven against an independent copy. Add one (docs/operations/siem.md).",
		}}, nil
	}
	if (deliver == nil || *deliver < *cpSeq) && now.Sub(*cpTime) > s.th.AnchorLag {
		return []issue{{dedup: CategoryAuditAnchor, category: CategoryAuditAnchor, severity: sev,
			title: "Newest audit checkpoint has not reached a SIEM",
			detail: fmt.Sprintf("The newest signed audit checkpoint was written %s ago and no SIEM destination over TLS "+
				"has delivered it yet.", now.Sub(*cpTime).Truncate(time.Minute)),
		}}, nil
	}
	return nil, nil
}

// integrityKey is the dedup key of the single recording_integrity issue.
const integrityKey = CategoryRecordingIntegrity

// detectIntegrity raises recording_integrity when the integrity failure
// counter of any control plane replica grew since the detector last
// accounted for it, and resolves the issue IntegrityClear after the last
// failure. The accounted counts live in observability_samples
// (sampleIntegritySeen), so they survive leader changes; a counter below
// its accounted count is a restarted replica and counts in full. eval is
// false when the category must be left as it is (no new failure and the
// open issue is younger than IntegrityClear). accounted stores the new
// accounted counts inside the transaction that raises the issue.
func (s *Service) detectIntegrity(ctx context.Context, now time.Time) (want []issue, eval bool, accounted func(pgx.Tx) error, err error) {
	accounted = func(pgx.Tx) error { return nil }
	rows, err := s.o.Pool.Query(ctx, `
SELECT c.replica, c.value, s.value
FROM observability_samples c
LEFT JOIN observability_samples s ON s.replica = c.replica AND s.metric = $2 AND s.label = ''
WHERE c.metric = $1 AND c.label = '' AND c.updated_at >= $3`,
		sampleIntegrity, sampleIntegritySeen, now.Add(-s.th.ReportStale))
	if err != nil {
		return nil, false, accounted, err
	}
	type cur struct {
		replica string
		value   float64
	}
	var (
		grown []cur
		added float64
	)
	for rows.Next() {
		var (
			c    cur
			seen *float64
		)
		if err := rows.Scan(&c.replica, &c.value, &seen); err != nil {
			rows.Close()
			return nil, false, accounted, err
		}
		switch {
		case seen == nil || c.value < *seen:
			added += c.value
		case c.value > *seen:
			added += c.value - *seen
		default:
			continue
		}
		grown = append(grown, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, accounted, err
	}
	accounted = func(tx pgx.Tx) error {
		for _, c := range grown {
			if _, err := tx.Exec(ctx, `
INSERT INTO observability_samples (replica, metric, label, value, updated_at) VALUES ($1, $2, '', $3, $4)
ON CONFLICT (replica, metric, label) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at`,
				c.replica, sampleIntegritySeen, c.value, now); err != nil {
				return err
			}
		}
		// Keep the accounted counts of live replicas from being pruned.
		_, err := tx.Exec(ctx, `
UPDATE observability_samples s SET updated_at = $3
FROM observability_samples c
WHERE s.metric = $2 AND c.metric = $1 AND c.replica = s.replica AND c.updated_at >= $4`,
			sampleIntegrity, sampleIntegritySeen, now, now.Add(-s.th.ReportStale))
		return err
	}
	if added > 0 {
		return []issue{{
			dedup: integrityKey, category: CategoryRecordingIntegrity, severity: string(adminapi.IssueSeverityCritical),
			title:  "Recording integrity check failed",
			detail: fmt.Sprintf("%.0f integrity check failures on replay, stream or export since the last check; the audit log names the recordings (admin.replay, admin.export with error integrity_check_failed).", added),
		}}, true, accounted, nil
	}
	var last *time.Time
	if err := s.o.Pool.QueryRow(ctx, `SELECT max(last_seen_at) FROM issues WHERE dedup_key = $1 AND resolved_at IS NULL`, integrityKey).Scan(&last); err != nil {
		return nil, false, accounted, err
	}
	// Evaluate (and so resolve) only once the last failure is old enough.
	return nil, last != nil && now.Sub(*last) >= s.th.IntegrityClear, accounted, nil
}

func trimCounter(h []counterPoint, from time.Time) []counterPoint {
	i := 0
	for i < len(h) && h[i].t.Before(from) {
		i++
	}
	return h[i:]
}

func trimGauge(h []gaugePoint, from time.Time) []gaugePoint {
	i := 0
	for i < len(h) && h[i].t.Before(from) {
		i++
	}
	return h[i:]
}

// deltas returns the increase of both counters over the points at or after
// from. A decrease (a replica restarted or left) counts as no increase.
func deltas(h []counterPoint, from time.Time) (success, failure float64) {
	var prev *counterPoint
	for i := range h {
		if h[i].t.Before(from) {
			continue
		}
		if prev != nil {
			success += max(0, h[i].success-prev.success)
			failure += max(0, h[i].failure-prev.failure)
		}
		prev = &h[i]
	}
	return success, failure
}

// stalled reports whether the history covers the window from `from` (a
// point at or before it exists) and, from the last point at or before it
// on, the value was always above zero and never decreased.
func stalled(h []gaugePoint, from time.Time) bool {
	first := -1
	for i, p := range h {
		if !p.t.After(from) {
			first = i
		}
	}
	if first < 0 {
		return false
	}
	for i := first; i < len(h); i++ {
		if h[i].v <= 0 || (i > first && h[i].v < h[i-1].v) {
			return false
		}
	}
	return true
}

// decreased reports whether the value dropped between two consecutive
// points at or after from.
func decreased(h []gaugePoint, from time.Time) bool {
	var prev float64 = -1
	for _, p := range h {
		if p.t.Before(from) {
			prev = p.v
			continue
		}
		if prev >= 0 && p.v < prev {
			return true
		}
		prev = p.v
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
