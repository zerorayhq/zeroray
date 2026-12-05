package observability

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"time"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/jobs"
)

// recentDenials is the number of denials on the dashboard.
const recentDenials = 10

// Job returns the singleton detection job for the control plane's job
// runner (Plugged.Jobs).
func (s *Service) Job() jobs.Job {
	return jobs.Job{Name: DetectJobName, Interval: s.th.DetectInterval, Run: s.DetectOnce}
}

// rayState is a ray's state for the dashboard and
// /status.json.
type rayState struct {
	row     componentRow
	name    string
	state   adminapi.RayState
	revoked bool
}

// snapshot is what the dashboard and /status.json are built from.
type snapshot struct {
	now       time.Time
	comps     []componentRow
	rays      []rayState
	sessions  int
	recording int
	issues    map[string]int
}

// rayStates derives the state of each ray in comps from its tunnels and
// its record: online with a connected tunnel, draining with draining
// tunnels only, revoked when the record says so, otherwise offline.
// Deleted rays are left out.
func (s *Service) rayStates(ctx context.Context, comps []componentRow) ([]rayState, error) {
	var out []rayState
	for _, c := range comps {
		if c.kind != kindRay {
			continue
		}
		cs := rayState{row: c, name: c.name, state: adminapi.RayStateOffline}
		switch {
		case c.tunnelsConnected > 0:
			cs.state = adminapi.RayStateOnline
		case c.tunnelsDraining > 0:
			cs.state = adminapi.RayStateDraining
		}
		if s.o.Rays != nil {
			con, err := s.o.Rays.GetRay(ctx, c.key)
			switch {
			case errors.Is(err, contracts.ErrNotFound):
				continue
			case err != nil:
				return nil, err
			}
			cs.name = con.Name
			if cs.row.group == nil && con.RayGroupId != nil {
				g := *con.RayGroupId
				cs.row.group = &g
			}
			if con.RevokedAt != nil || con.State != nil && *con.State == adminapi.RayStateRevoked {
				cs.state, cs.revoked = adminapi.RayStateRevoked, true
			}
		}
		out = append(out, cs)
	}
	return out, nil
}

func (s *Service) snapshot(ctx context.Context) (*snapshot, error) {
	now := s.now()
	all, err := s.loadComponents(ctx, now)
	if err != nil {
		return nil, err
	}
	// Replaced replicas are left out (#171).
	comps := s.visible(all, now)
	sn := &snapshot{now: now, comps: comps, issues: map[string]int{}}
	if sn.rays, err = s.rayStates(ctx, comps); err != nil {
		return nil, err
	}
	samples, err := s.freshSamples(ctx, now)
	if err != nil {
		return nil, err
	}
	// sessions_active counts sessions in the shared store, so every replica
	// reports the same number; recordings_active counts the recordings each
	// replica holds open (ADR-0030).
	sn.sessions = int(maxOf(samples[sampleSessions][""]))
	sn.recording = int(sum(samples[sampleRecordings][""]))
	rows, err := s.o.Pool.Query(ctx, `SELECT severity, count(*) FROM issues WHERE resolved_at IS NULL GROUP BY severity`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err != nil {
			return nil, err
		}
		sn.issues[sev] = n
	}
	return sn, rows.Err()
}

// apiState maps a component to the Admin API component state.
// A stale replica is degraded until it counts as down (see down).
func (s *Service) apiState(c componentRow, now time.Time) adminapi.ComponentState {
	if s.down(c, now) {
		return adminapi.Down
	}
	if !s.fresh(c, now) {
		return adminapi.Degraded
	}
	if c.kind == kindRay && c.tunnelsConnected == 0 {
		return adminapi.Degraded // draining only
	}
	switch c.status {
	case "unhealthy":
		return adminapi.Down
	case "degraded", "draining", "starting":
		return adminapi.Degraded
	}
	return adminapi.Healthy
}

// GetDashboard serves GET /dashboard (IF-1, FR-ADM-04): component health,
// sessions, ray state, recent denials and open issues, built from
// control plane state only.
func (s *Service) GetDashboard(ctx context.Context, _ adminapi.GetDashboardRequestObject) (adminapi.GetDashboardResponseObject, error) {
	sn, err := s.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	var d adminapi.Dashboard
	d.GeneratedAt = sn.now
	if s.o.Revisions != nil {
		rev, err := s.o.Revisions.CurrentRevision(ctx)
		if err != nil {
			return nil, err
		}
		d.ConfigRevision = int(min(rev, math.MaxInt32))
	}
	names := map[string]string{}
	for _, c := range sn.rays {
		names[c.row.key] = c.name
	}
	d.Components = []adminapi.Component{}
	for _, c := range sn.comps {
		name := c.name
		if c.kind == kindRay {
			n, ok := names[c.key]
			if !ok {
				continue // deleted
			}
			name = n
		}
		comp := adminapi.Component{
			Id: c.id, Kind: adminapi.ComponentKind(c.kind), Name: &name,
			State: s.apiState(c, sn.now), LastSeenAt: c.lastSeen.UTC(),
		}
		if c.version != "" {
			v := c.version
			comp.Version = &v
		}
		if c.revision > 0 {
			r := int(c.revision)
			comp.ConfigRevision = &r
		}
		d.Components = append(d.Components, comp)
	}
	var draining, revoked int
	for _, c := range sn.rays {
		d.Rays.Total++
		switch c.state {
		case adminapi.RayStateOnline:
			d.Rays.Online++
		case adminapi.RayStateDraining:
			draining++
		case adminapi.RayStateRevoked:
			revoked++
		default:
			d.Rays.Offline++
		}
	}
	d.Rays.Draining, d.Rays.Revoked = &draining, &revoked
	d.Sessions.Active = sn.sessions
	rec := sn.recording
	d.Sessions.Recording = &rec
	if s.o.Remote != nil {
		n, err := s.o.Remote.ActiveRemoteSessions(ctx)
		if err != nil {
			return nil, err
		}
		d.Sessions.ActiveRemote = n
	}
	d.RecentDenials = []Denial{}
	if s.o.Denials != nil {
		ds, err := s.o.Denials.RecentDenials(ctx, recentDenials)
		if err != nil {
			return nil, err
		}
		d.RecentDenials = append(d.RecentDenials, ds...)
	}
	d.OpenIssues.Critical = sn.issues["critical"]
	d.OpenIssues.Warning = sn.issues["warning"]
	d.OpenIssues.Info = sn.issues["info"]
	return adminapi.GetDashboard200JSONResponse(d), nil
}

// statusEntry is one data plane or ray in /status.json.
type statusEntry struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Group    string    `json:"group,omitempty"`
	State    string    `json:"state"`
	LastSeen time.Time `json:"last_seen"`
	Version  string    `json:"version"`
}

// Status is the /status.json document (api/spec/observability.md section 5).
type Status struct {
	Component      string        `json:"component"`
	Version        string        `json:"version"`
	Time           time.Time     `json:"time"`
	Dataplanes     []statusEntry `json:"dataplanes"`
	Rays           []statusEntry `json:"rays"`
	SessionsActive int           `json:"sessions_active"`
	IssuesOpen     int           `json:"issues_open"`
}

// Status builds the /status.json document.
func (s *Service) Status(ctx context.Context) (*Status, error) {
	sn, err := s.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	st := &Status{
		Component: kindControlPlane, Version: s.o.Version, Time: sn.now,
		Dataplanes: []statusEntry{}, Rays: []statusEntry{}, SessionsActive: sn.sessions,
	}
	for _, n := range sn.issues {
		st.IssuesOpen += n
	}
	for _, c := range sn.comps {
		if c.kind != kindDataPlane {
			continue
		}
		state := "online"
		if s.down(c, sn.now) {
			state = "offline"
		}
		st.Dataplanes = append(st.Dataplanes, statusEntry{ID: c.id.String(), Name: c.name, State: state, LastSeen: c.lastSeen.UTC(), Version: c.version})
	}
	for _, c := range sn.rays {
		state := "offline"
		switch c.state {
		case adminapi.RayStateOnline, adminapi.RayStateDraining:
			state = "online"
		case adminapi.RayStateRevoked:
			state = "revoked"
		}
		e := statusEntry{ID: c.row.id.String(), Name: c.name, State: state, LastSeen: c.row.lastSeen.UTC(), Version: c.row.version}
		if c.row.group != nil {
			e.Group = c.row.group.String()
		}
		st.Rays = append(st.Rays, e)
	}
	return st, nil
}

// StatusHandler serves GET /status.json on the control plane's
// observability listener (FR-MON-03). It answers 503 when the registry
// cannot be read.
func (s *Service) StatusHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		st, err := s.Status(r.Context())
		if err != nil {
			s.log.Warn("build status.json", "error", err)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"unavailable"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(st)
	})
}
