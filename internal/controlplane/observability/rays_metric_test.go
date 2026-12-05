package observability

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

const groupB = "0193a6f0-0000-7000-8000-00000000c002"

// raySeries returns the zeroray_controlplane_rays series of e's replica as
// "<ray_group> <outcome>" -> value.
func (e *env) raySeries() map[string]float64 {
	e.t.Helper()
	mfs, err := e.reg.Gather()
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]float64{}
	for _, mf := range mfs {
		if mf.GetName() != "zeroray_controlplane_rays" {
			continue
		}
		for _, m := range mf.GetMetric() {
			var g, o string
			for _, lp := range m.GetLabel() {
				switch lp.GetName() {
				case "ray_group":
					g = lp.GetValue()
				case "outcome":
					o = lp.GetValue()
				}
			}
			out[g+" "+o] = m.GetGauge().GetValue()
		}
	}
	return out
}

func (e *env) publish() error {
	e.t.Helper()
	return e.svc.PublishOnce(e.t.Context())
}

// TestRaysGauge covers zeroray_controlplane_rays (FR-MON-02, FR-MON-05,
// #189): a replica that cannot read the store for ReportStale stops
// exporting it, a shorter failure keeps the last values, a group
// that loses its last ray loses its series, and online rays cost no ray
// lookup.
func TestRaysGauge(t *testing.T) {
	c := startCluster(t)

	// FR-MON-02: when the ray lookup keeps failing for ReportStale, the
	// replica deletes its series instead of keeping the last counts, so
	// max by (ray_group) over the replicas cannot hide an outage. Failed
	// runs within ReportStale keep the last values, so one failure does not
	// reset an alert's for: timer. The next good run restores the series.
	t.Run("ray lookup error deletes the series after ReportStale FR-MON-02", func(t *testing.T) {
		e := c.newEnv(t)
		e.conns.put(conA, "ray-a-01", false)
		e.report(replica, 0, tunnel{id: "t1", ray: conA, group: groupA})
		if err := e.publish(); err != nil {
			t.Fatal(err)
		}
		if got := e.raySeries(); got[groupA+" success"] != 1 || got[groupA+" failure"] != 0 || len(got) != 2 {
			t.Fatalf("series = %v, want %s online 1, offline 0", got, groupA)
		}
		e.report(replica, 0) // the tunnel closes: the ray is offline and must be read
		e.conns.fail(errors.New("store unavailable"))
		stale := e.svc.th.ReportStale
		for _, step := range []time.Duration{stale / 3, stale / 3} {
			e.clock.Advance(step)
			if err := e.publish(); err == nil {
				t.Fatal("PublishOnce succeeded with a failing ray lookup")
			}
			if got := e.raySeries(); got[groupA+" success"] != 1 || len(got) != 2 {
				t.Fatalf("series within ReportStale of the last good run = %v, want the last values", got)
			}
		}
		e.clock.Advance(stale / 3)
		if err := e.publish(); err == nil {
			t.Fatal("PublishOnce succeeded with a failing ray lookup")
		}
		if n := testutil.CollectAndCount(e.m.Rays); n != 0 {
			t.Fatalf("%d series exported after failing for ReportStale (%v), want none", n, e.raySeries())
		}
		e.conns.fail(nil)
		if err := e.publish(); err != nil {
			t.Fatal(err)
		}
		if got := e.raySeries(); got[groupA+" success"] != 0 || got[groupA+" failure"] != 1 || len(got) != 2 {
			t.Errorf("series after recovery = %v, want %s online 0, offline 1", got, groupA)
		}
	})

	// FR-MON-02: a failure to read the registry itself (here a cancelled
	// context) also deletes the series once it lasts ReportStale.
	t.Run("registry error deletes the series after ReportStale FR-MON-02", func(t *testing.T) {
		e := c.newEnv(t)
		e.conns.put(conA, "ray-a-01", false)
		e.report(replica, 0, tunnel{id: "t1", ray: conA, group: groupA})
		if err := e.publish(); err != nil {
			t.Fatal(err)
		}
		if n := testutil.CollectAndCount(e.m.Rays); n != 2 {
			t.Fatalf("%d series, want 2", n)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := e.svc.PublishOnce(ctx); err == nil {
			t.Fatal("PublishOnce succeeded with a cancelled context")
		}
		if n := testutil.CollectAndCount(e.m.Rays); n != 2 {
			t.Errorf("%d series right after the failed run, want the last 2", n)
		}
		e.clock.Advance(e.svc.th.ReportStale)
		if err := e.svc.PublishOnce(ctx); err == nil {
			t.Fatal("PublishOnce succeeded with a cancelled context")
		}
		if n := testutil.CollectAndCount(e.m.Rays); n != 0 {
			t.Errorf("%d series exported after failing for ReportStale, want none", n)
		}
	})

	// FR-MON-05: a group whose last ray is deleted loses both series; the
	// other group keeps its own.
	t.Run("group loses its last ray FR-MON-05", func(t *testing.T) {
		e := c.newEnv(t)
		e.conns.put(conA, "ray-a-01", false)
		e.conns.put(conB, "ray-b-01", false)
		e.report(replica, 0, tunnel{id: "t1", ray: conA, group: groupA}, tunnel{id: "t2", ray: conB, group: groupB})
		if err := e.publish(); err != nil {
			t.Fatal(err)
		}
		if got := e.raySeries(); got[groupB+" success"] != 1 || len(got) != 4 {
			t.Fatalf("series = %v, want both groups online", got)
		}
		// ray-b-01 is deleted: its tunnel closes and the lookup finds
		// nothing.
		e.conns.remove(conB)
		e.report(replica, 0, tunnel{id: "t1", ray: conA, group: groupA})
		if err := e.publish(); err != nil {
			t.Fatal(err)
		}
		got := e.raySeries()
		if _, ok := got[groupB+" success"]; ok {
			t.Errorf("series = %v, want none for %s", got, groupB)
		}
		if _, ok := got[groupB+" failure"]; ok {
			t.Errorf("series = %v, want none for %s", got, groupB)
		}
		if got[groupA+" success"] != 1 || len(got) != 2 {
			t.Errorf("series = %v, want %s online 1 only", got, groupA)
		}
	})

	// FR-MON-02 (#189): online rays are counted from the registry alone;
	// an offline ray is read on every run until it is found deleted or
	// revoked, which is kept, so it is read once.
	t.Run("ray lookups FR-MON-02", func(t *testing.T) {
		e := c.newEnv(t)
		e.conns.put(conA, "ray-a-01", false)
		e.conns.put(conB, "ray-b-01", false)
		e.report(replica, 0, tunnel{id: "t1", ray: conA, group: groupA}, tunnel{id: "t2", ray: conB, group: groupA})
		for range 3 {
			if err := e.publish(); err != nil {
				t.Fatal(err)
			}
		}
		if n := e.conns.lookups(); n != 0 {
			t.Errorf("%d ray lookups for online rays, want 0", n)
		}
		e.conns.put(conB, "ray-b-01", true) // revoked: its tunnel goes away
		e.report(replica, 0, tunnel{id: "t1", ray: conA, group: groupA})
		for range 3 {
			if err := e.publish(); err != nil {
				t.Fatal(err)
			}
		}
		if n := e.conns.lookups(); n != 1 {
			t.Errorf("%d ray lookups for a revoked ray over 3 runs, want 1", n)
		}
		if got := e.raySeries(); got[groupA+" success"] != 1 || got[groupA+" failure"] != 0 {
			t.Errorf("series = %v, want %s online 1, offline 0 (revoked counts as neither)", got, groupA)
		}
	})
}
