package observability

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// replacedReplicaScenarios covers #171 (FR-ADM-04, FR-MON-03): replicas
// replaced by a restart, a reboot or a rolling update are hidden from the
// dashboard, /status.json and issue detection at once, and leave the
// registry only after ReplicaRetention; replicas lost without a
// replacement, a scale-down and replicas that started together still show
// down. Each scenario runs in its own database.
func replacedReplicaScenarios(t *testing.T, c *cluster) {
	type rt struct {
		*env
		t *testing.T
	}
	setup := func(t *testing.T) rt { return rt{c.newEnv(t), t} }

	// run advances the clock in 5 s steps for d, calling each, publishing
	// and running detection like the control plane does.
	run := func(e rt, d time.Duration, replicas ...string) {
		e.t.Helper()
		from := e.clock.Now()
		e.until(d+time.Minute, report(e.env, replicas...), func() bool { return e.clock.Now().Sub(from) >= d })
	}
	// quick advances n steps of 5 s without a detection run, so only the
	// filtering of the dashboard applies.
	quick := func(e rt, n int, replicas ...string) {
		e.t.Helper()
		for range n {
			e.clock.Advance(5 * time.Second)
			report(e.env, replicas...)()
			if err := e.svc.PublishOnce(e.t.Context()); err != nil {
				e.t.Fatal(err)
			}
		}
	}
	dashboard := func(e rt) map[string]adminapi.ComponentState {
		e.t.Helper()
		resp, err := e.svc.GetDashboard(e.t.Context(), adminapi.GetDashboardRequestObject{})
		if err != nil {
			e.t.Fatal(err)
		}
		out := map[string]adminapi.ComponentState{}
		for _, comp := range adminapi.Dashboard(resp.(adminapi.GetDashboard200JSONResponse)).Components {
			out[*comp.Name] = comp.State
		}
		return out
	}
	registered := func(e rt, kind, key string) bool {
		e.t.Helper()
		var n int
		if err := e.owner.QueryRow(e.t.Context(), `SELECT count(*) FROM components WHERE kind = $1 AND external_key = $2`, kind, key).Scan(&n); err != nil {
			e.t.Fatal(err)
		}
		return n == 1
	}
	// expect checks the dashboard: want maps a replica name to its state, ""
	// meaning not listed.
	expect := func(e rt, what string, want map[string]adminapi.ComponentState) {
		e.t.Helper()
		d := dashboard(e)
		for name, st := range want {
			if d[name] != st {
				e.t.Errorf("%s: %s is %q, want %q (dashboard %v)", what, name, d[name], st, d)
			}
		}
	}
	downIssue := func(e rt, key string) string { return CategoryComponentDown + ":" + e.componentID(kindDataPlane, key) }
	const retention = 15 * time.Minute

	t.Run("control plane restart", func(t *testing.T) {
		e := setup(t)
		// A replica from before the restart; this Service's replica
		// (controlplane-0) took its place.
		const oldCP = "controlplane-before-restart"
		if _, err := e.owner.Exec(t.Context(), `INSERT INTO components (id, kind, external_key, name, status, first_seen_at, last_seen_at)
VALUES ($1, 'controlplane', $2, $2, 'ready', $3, $4)`, uuid.Must(uuid.NewV7()), oldCP, start.Add(-time.Hour), start); err != nil {
			t.Fatal(err)
		}
		quick(e, 8, "dp-a")
		expect(e, "after a restart", map[string]adminapi.ComponentState{oldCP: "", "controlplane-0": adminapi.Healthy})
		run(e, 2*time.Minute, "dp-a")
		if !registered(e, kindControlPlane, oldCP) {
			t.Error("the replaced replica left the registry before ReplicaRetention")
		}
		run(e, retention, "dp-a")
		if registered(e, kindControlPlane, oldCP) {
			t.Error("the replaced replica is still registered after ReplicaRetention")
		}
	})

	t.Run("data plane pod restart", func(t *testing.T) {
		e := setup(t)
		run(e, 10*time.Minute, "dp-a")
		quick(e, 8, "dp-b")
		expect(e, "after a pod restart", map[string]adminapi.ComponentState{"dp-a": "", "dp-b": adminapi.Healthy})
		rec := httptest.NewRecorder()
		e.svc.StatusHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status.json", nil))
		var st Status
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if len(st.Dataplanes) != 1 || st.Dataplanes[0].Name != "dp-b" || st.Dataplanes[0].State != "online" {
			t.Errorf("status.json data planes = %+v, want only dp-b online", st.Dataplanes)
		}
		run(e, time.Minute, "dp-b")
		for k := range e.openIssues() {
			t.Errorf("open issue after a pod restart: %s", k)
		}
		if !registered(e, kindDataPlane, "dp-a") {
			t.Error("the replaced replica left the registry before ReplicaRetention")
		}
	})

	// The case of the review of #181: three replicas rolled out four minutes
	// ago, then two of the new ones die without a replacement.
	t.Run("rollout then losses", func(t *testing.T) {
		e := setup(t)
		run(e, 10*time.Minute, "a1", "a2", "a3")
		run(e, 20*time.Second, "a1", "a2", "a3", "b1")
		run(e, 20*time.Second, "a2", "a3", "b1", "b2")
		run(e, 20*time.Second, "a3", "b1", "b2", "b3")
		run(e, 4*time.Minute, "b1", "b2", "b3")
		expect(e, "after the rollout", map[string]adminapi.ComponentState{"a1": "", "a2": "", "a3": "", "b1": adminapi.Healthy, "b2": adminapi.Healthy, "b3": adminapi.Healthy})
		if n := len(e.openIssues()); n != 0 {
			t.Errorf("%d open issues after the rollout", n)
		}
		b1, b2 := downIssue(e, "b1"), downIssue(e, "b2")
		e.until(detectionLimit, report(e.env, "b3"), func() bool { return e.hasOpen(b1)() && e.hasOpen(b2)() })
		expect(e, "after losing two", map[string]adminapi.ComponentState{"a1": "", "a2": "", "a3": "", "b1": adminapi.Down, "b2": adminapi.Down, "b3": adminapi.Healthy})
		if !registered(e, kindDataPlane, "b1") || !registered(e, kindDataPlane, "b2") {
			t.Error("lost replicas left the registry before ReplicaRetention")
		}
	})

	// One new replica replaces one of two lost ones, not both.
	t.Run("one replacement for two losses", func(t *testing.T) {
		e := setup(t)
		run(e, 10*time.Minute, "c1", "c2", "c3")
		run(e, 90*time.Second, "c3", "c4")
		d := dashboard(e)
		oneDown := (d["c1"] == adminapi.Down) != (d["c2"] == adminapi.Down)
		oneHidden := (d["c1"] == "") != (d["c2"] == "")
		if !oneDown || !oneHidden {
			t.Errorf("c1/c2 = %q/%q, want one down and one hidden (%v)", d["c1"], d["c2"], d)
		}
		open := 0
		for k := range e.openIssues() {
			if k == downIssue(e, "c1") || k == downIssue(e, "c2") {
				open++
			}
		}
		if open != 1 {
			t.Errorf("%d component_down issues for c1 and c2, want 1", open)
		}
	})

	t.Run("staggered losses", func(t *testing.T) {
		e := setup(t)
		run(e, 10*time.Minute, "d1", "d2", "d3")
		run(e, 40*time.Second, "d2", "d3")
		run(e, 90*time.Second, "d3")
		expect(e, "after two staggered losses", map[string]adminapi.ComponentState{"d1": adminapi.Down, "d2": adminapi.Down, "d3": adminapi.Healthy})
	})

	t.Run("short link outage keeps the ID", func(t *testing.T) {
		e := setup(t)
		run(e, 10*time.Minute, "e1", "e2")
		id := e.componentID(kindDataPlane, "e1")
		run(e, 70*time.Second, "e2")
		expect(e, "during the outage", map[string]adminapi.ComponentState{"e1": adminapi.Down})
		e.until(detectionLimit, report(e.env, "e1", "e2"), e.notOpen(CategoryComponentDown+":"+id))
		if got := e.componentID(kindDataPlane, "e1"); got != id {
			t.Errorf("e1 came back as %s, want %s", got, id)
		}
		expect(e, "after the outage", map[string]adminapi.ComponentState{"e1": adminapi.Healthy})
	})

	t.Run("reboot with replicas back one by one", func(t *testing.T) {
		e := setup(t)
		run(e, 10*time.Minute, "f1", "f2")
		e.clock.Advance(2 * time.Minute)
		quick(e, 8, "g1")
		d := dashboard(e)
		if (d["f1"] == adminapi.Down) == (d["f2"] == adminapi.Down) {
			t.Errorf("with one of two replicas back f1/f2 = %q/%q, want exactly one down", d["f1"], d["f2"])
		}
		quick(e, 2, "g1", "g2")
		expect(e, "with both back", map[string]adminapi.ComponentState{"f1": "", "f2": "", "g1": adminapi.Healthy, "g2": adminapi.Healthy})
	})

	// Replicas of one install or one rollout are not each other's
	// replacement.
	t.Run("replicas started together", func(t *testing.T) {
		e := setup(t)
		run(e, 3*time.Minute, "h1", "h2")
		run(e, 90*time.Second, "h2")
		expect(e, "after losing one", map[string]adminapi.ComponentState{"h1": adminapi.Down, "h2": adminapi.Healthy})
	})

	// Kubernetes pod names: <deployment>-<pod-template-hash>-<suffix>.
	const (
		ga = "zeroray-dataplane-aaa-"
		gb = "zeroray-dataplane-bbb-"
		gc = "zeroray-dataplane-ccc-"
	)
	noneDown := func(e rt, what string) {
		e.t.Helper()
		for name, st := range dashboard(e) {
			if st == adminapi.Down {
				e.t.Errorf("%s: %s is down", what, name)
			}
		}
		for k := range e.openIssues() {
			e.t.Errorf("%s: open issue %s", what, k)
		}
	}

	// The install flow of the k3d tour (review of #181): a rollout, then
	// another one two minutes later, so the replicas of the first rollout
	// are replaced well within ReplacementWindow of their start.
	t.Run("rollout then another rollout two minutes later", func(t *testing.T) {
		e := setup(t)
		run(e, 10*time.Minute, ga+"x1", ga+"x2")
		run(e, 20*time.Second, ga+"x1", ga+"x2", gb+"y1")
		run(e, 20*time.Second, ga+"x2", gb+"y1", gb+"y2")
		run(e, 2*time.Minute, gb+"y1", gb+"y2")
		run(e, 20*time.Second, gb+"y1", gb+"y2", gc+"z1")
		run(e, 20*time.Second, gb+"y2", gc+"z1", gc+"z2")
		run(e, 2*time.Minute, gc+"z1", gc+"z2")
		noneDown(e, "after two rollouts")
		expect(e, "after two rollouts", map[string]adminapi.ComponentState{
			ga + "x1": "", ga + "x2": "", gb + "y1": "", gb + "y2": "",
			gc + "z1": adminapi.Healthy, gc + "z2": adminapi.Healthy,
		})
	})

	// A backup taken in the middle of a rolling restart and restored a
	// minute later: the old replica and both new ones stop together, and
	// the same ReplicaSet starts its pods again after the restore.
	t.Run("restore right after a restart", func(t *testing.T) {
		e := setup(t)
		run(e, 10*time.Minute, ga+"x1", ga+"x2")
		run(e, 10*time.Second, ga+"x1", ga+"x2", gb+"y1")
		run(e, 10*time.Second, ga+"x2", gb+"y1", gb+"y2")
		e.clock.Advance(70 * time.Second)
		run(e, 3*time.Minute, gb+"y3", gb+"y4")
		noneDown(e, "after the restore")
		expect(e, "after the restore", map[string]adminapi.ComponentState{
			ga + "x1": "", ga + "x2": "", gb + "y1": "", gb + "y2": "",
			gb + "y3": adminapi.Healthy, gb + "y4": adminapi.Healthy,
		})
	})

	t.Run("scale-down shows down until retention", func(t *testing.T) {
		e := setup(t)
		run(e, 10*time.Minute, "i1", "i2", "i3")
		run(e, 90*time.Second, "i1", "i2")
		expect(e, "after the scale-down", map[string]adminapi.ComponentState{"i3": adminapi.Down})
		run(e, retention, "i1", "i2")
		if registered(e, kindDataPlane, "i3") {
			t.Error("i3 still registered after ReplicaRetention")
		}
		expect(e, "after ReplicaRetention", map[string]adminapi.ComponentState{"i3": ""})
	})
}

// report returns a function that sends an empty full tunnel report for each
// replica.
func report(e *env, replicas ...string) func() {
	return func() {
		for _, r := range replicas {
			e.report(r, 0)
		}
	}
}
