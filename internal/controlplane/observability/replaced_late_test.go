package observability

import (
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// lateRow is a data plane replica of the #198 timeline: first seen and
// last reported at offsets from the restart; a replica first seen after
// now is not in the registry yet.
type lateRow struct {
	key         string
	first, last time.Duration
}

// lateStates returns the dashboard state of every listed replica at now
// (offset from the restart), "" for a hidden one.
func lateStates(s *Service, base time.Time, rows []lateRow, now time.Duration) map[string]adminapi.ComponentState {
	var crs []componentRow
	for _, r := range rows {
		if r.first > now {
			continue
		}
		last := min(r.last, now)
		crs = append(crs, componentRow{id: uuid.New(), kind: kindDataPlane, key: r.key, name: r.key, status: "ready",
			firstSeen: base.Add(r.first), lastSeen: base.Add(last)})
	}
	out := map[string]adminapi.ComponentState{}
	for _, r := range rows {
		out[r.key] = ""
	}
	for _, c := range s.visible(crs, base.Add(now)) {
		out[c.key] = s.apiState(c, base.Add(now))
	}
	return out
}

// TestReplacedReplicaSuccessorReportsLate covers FR-ADM-04 and #198 (#171,
// ADR-0030): the data plane and then the control plane are restarted, as
// connectivity.replaced-replicas does. The old replica 9zc7p's reports end
// when the old control plane goes away, and its successor rvkbg reports
// for the first time only once the restarted control plane has dialed it.
// Run 47469703972: 9zc7p last reported at 03:24:21 (the old control plane's
// edge link went down then) and was stale at 03:24:51; the tour saw it down
// at a poll after that, and its next polls (every 2 s) found it hidden, with
// rvkbg healthy, by 03:24:53. So rvkbg first reported at about 03:24:53,
// 32 seconds after 9zc7p's last report. With the grace, 9zc7p is never
// shown down: it is degraded until rvkbg reports and then hidden.
//
// A replica revoked and removed earlier in the run (connectivity.data-plane-
// revocation) never makes an old replica visible or down: as a later
// replica of the old generation it can only serve as one more successor
// (the scale-up limitation of ADR-0030), so the competition for successors
// suspected in #198 is not the cause.
func TestReplacedReplicaSuccessorReportsLate(t *testing.T) {
	s := &Service{th: Thresholds{}.withDefaults()}
	base := time.Date(2026, 12, 5, 3, 23, 48, 0, time.UTC) // the data plane restart
	const (
		old1, old2 = "zeroray-dataplane-659cf8b7c6-9lfqh", "zeroray-dataplane-659cf8b7c6-9zc7p"
		new1, new2 = "zeroray-dataplane-664f745c86-pwt4j", "zeroray-dataplane-664f745c86-rvkbg"
		revoked    = "zeroray-dataplane-659cf8b7c6-x4k2n"
	)
	rows := []lateRow{
		{old1, -30 * time.Minute, 25 * time.Second},
		{old2, -30 * time.Minute, 33 * time.Second}, // the old control plane goes away at +33 s
		{new1, 7 * time.Second, time.Hour},          // linked by the old control plane in time
		{new2, 65 * time.Second, time.Hour},         // first report through the new control plane, 03:24:53
	}
	withRevoked := append([]lateRow{{revoked, -2 * time.Minute, -110 * time.Second}}, rows...)

	for now := time.Duration(0); now <= 3*time.Minute; now += 2 * time.Second {
		got := lateStates(s, base, rows, now)
		for _, k := range []string{old1, old2} {
			if got[k] == adminapi.Down {
				t.Fatalf("+%s: replaced replica %s shown down (%v)", now, k, got)
			}
		}
		other := lateStates(s, base, withRevoked, now)
		for _, k := range []string{old1, old2} {
			if other[k] == adminapi.Down || got[k] == "" && other[k] != "" {
				t.Fatalf("+%s: with the earlier revoked replica in the registry %s is %q, without it %q", now, k, other[k], got[k])
			}
		}
	}
	if st := lateStates(s, base, rows, 64*time.Second)[old2]; st != adminapi.Degraded {
		t.Errorf("before its successor reports, %s is %q, want degraded", old2, st)
	}
	if st := lateStates(s, base, rows, 2*time.Minute)[old2]; st != "" {
		t.Errorf("after its successor reported, %s is %q, want hidden", old2, st)
	}
}

// TestLostReplicaShownDownAfterGrace covers FR-ADM-04 and #198: a data
// plane replica stopped without a replacement is degraded once it has not
// reported for ReportStale and down after ReplacementGrace more.
func TestLostReplicaShownDownAfterGrace(t *testing.T) {
	s := &Service{th: Thresholds{}.withDefaults()}
	base := time.Date(2026, 12, 5, 3, 25, 0, 0, time.UTC)
	rows := []lateRow{
		{"zeroray-dataplane-664f745c86-pwt4j", -time.Hour, time.Hour},
		{"zeroray-dataplane-664f745c86-q8m2z", -time.Minute, 0},
	}
	const lost = "zeroray-dataplane-664f745c86-q8m2z"
	for _, tc := range []struct {
		now  time.Duration
		want adminapi.ComponentState
	}{
		{s.th.ReportStale, adminapi.Healthy},
		{s.th.ReportStale + time.Second, adminapi.Degraded},
		{s.th.ReportStale + s.th.ReplacementGrace, adminapi.Degraded},
		{s.th.ReportStale + s.th.ReplacementGrace + time.Second, adminapi.Down},
	} {
		if got := lateStates(s, base, rows, tc.now)[lost]; got != tc.want {
			t.Errorf("+%s: %s, want %s", tc.now, got, tc.want)
		}
	}
}

// TestSilenceCountsFromControlPlaneStart covers FR-ADM-04 and #198: k3d
// runs one control plane replica, so while it restarts no data plane
// replica can report, and the successor of a replaced data plane replica
// reports only after the new control plane replica has started and dialed
// it. Run 47496513672 showed the old replica down with a 10 s grace: its
// successor reported more than ReportStale plus ReplacementGrace after the
// old replica's last report. The silence now counts from the new control
// plane replica's first report, so the old replica is never shown down; a
// data plane replica lost while the control plane runs is still down after
// ReportStale plus ReplacementGrace.
func TestSilenceCountsFromControlPlaneStart(t *testing.T) {
	s := &Service{th: Thresholds{}.withDefaults()}
	base := time.Date(2026, 12, 5, 8, 30, 0, 0, time.UTC)
	const (
		old  = "zeroray-dataplane-776bbb78bd-5x4sr"
		succ = "zeroray-dataplane-5d9c7b8f6d-k2v8q"
		cpA  = "zeroray-controlplane-6c9f8d7b5-aaaaa"
		cpB  = "zeroray-controlplane-7d8e9f6a4-bbbbb"
	)
	// The old control plane replica stops at 0, together with the old data
	// plane replica's reports; the new one first reports at +20 s and dials
	// the successor, which first reports at +55 s (35 s after the control
	// plane start, 55 s after the old replica's last report).
	type row struct {
		kind, key   string
		first, last time.Duration
	}
	rows := []row{
		{kindControlPlane, cpA, -time.Hour, 0},
		{kindControlPlane, cpB, 20 * time.Second, time.Hour},
		{kindDataPlane, old, -time.Hour, 0},
		{kindDataPlane, succ, 55 * time.Second, time.Hour},
	}
	states := func(now time.Duration) map[string]adminapi.ComponentState {
		var crs []componentRow
		for _, r := range rows {
			if r.first > now {
				continue
			}
			crs = append(crs, componentRow{id: uuid.New(), kind: r.kind, key: r.key, name: r.key, status: "ready",
				firstSeen: base.Add(r.first), lastSeen: base.Add(min(r.last, now))})
		}
		at := base.Add(now)
		s.setWatchedSince(crs, at)
		out := map[string]adminapi.ComponentState{old: ""}
		for _, c := range s.visible(crs, at) {
			out[c.key] = s.apiState(c, at)
		}
		return out
	}
	for now := time.Duration(0); now <= 2*time.Minute; now += time.Second {
		if st := states(now)[old]; st == adminapi.Down {
			t.Fatalf("+%s: replaced replica %s shown down", now, old)
		}
	}
	if st := states(2 * time.Minute)[old]; st != "" {
		t.Errorf("after its successor reported, %s is %q, want hidden", old, st)
	}

	// Without a successor the old replica is down once the new control
	// plane replica has run for ReportStale plus ReplacementGrace.
	rows = rows[:3]
	limit := 20*time.Second + s.th.ReportStale + s.th.ReplacementGrace
	if st := states(limit)[old]; st != adminapi.Degraded {
		t.Errorf("+%s: lost replica is %q, want degraded", limit, st)
	}
	if st := states(limit + time.Second)[old]; st != adminapi.Down {
		t.Errorf("+%s: lost replica is %q, want down", limit+time.Second, st)
	}
}
