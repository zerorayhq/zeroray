package metrics

import (
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// TestPoolCollector_NFR_PERF_03 covers #409: the database pool statistics
// are read at scrape time, and a control plane without a database exposes
// no pool series.
func TestPoolCollector_NFR_PERF_03(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewControlPlane(reg)
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if strings.Contains(mf.GetName(), "_db_pool_") {
			t.Fatalf("%s exposed without a pool", mf.GetName())
		}
	}
	stats := PoolStats{
		AcquireCount: 1400, AcquireDuration: 1500 * time.Millisecond,
		EmptyAcquireCount: 90, EmptyAcquireWaitTime: 1200 * time.Millisecond, CanceledAcquireCount: 2,
		AcquiredConns: 16, IdleConns: 0, ConstructingConns: 1, TotalConns: 16, MaxConns: 16,
	}
	m.DBPool.SetSource(func() PoolStats { return stats })
	want := `
# HELP zeroray_controlplane_db_pool_acquire_seconds_total Total time of successful connection acquires.
# TYPE zeroray_controlplane_db_pool_acquire_seconds_total counter
zeroray_controlplane_db_pool_acquire_seconds_total 1.5
# HELP zeroray_controlplane_db_pool_acquired_connections Connections in use.
# TYPE zeroray_controlplane_db_pool_acquired_connections gauge
zeroray_controlplane_db_pool_acquired_connections 16
# HELP zeroray_controlplane_db_pool_acquires_total Successful connection acquires from the database pool.
# TYPE zeroray_controlplane_db_pool_acquires_total counter
zeroray_controlplane_db_pool_acquires_total 1400
# HELP zeroray_controlplane_db_pool_canceled_acquires_total Acquires that ended with their context before getting a connection.
# TYPE zeroray_controlplane_db_pool_canceled_acquires_total counter
zeroray_controlplane_db_pool_canceled_acquires_total 2
# HELP zeroray_controlplane_db_pool_connections Open connections: acquired, idle and constructing.
# TYPE zeroray_controlplane_db_pool_connections gauge
zeroray_controlplane_db_pool_connections 16
# HELP zeroray_controlplane_db_pool_constructing_connections Connections being opened.
# TYPE zeroray_controlplane_db_pool_constructing_connections gauge
zeroray_controlplane_db_pool_constructing_connections 1
# HELP zeroray_controlplane_db_pool_empty_acquire_wait_seconds_total Total time acquires waited because no connection was idle.
# TYPE zeroray_controlplane_db_pool_empty_acquire_wait_seconds_total counter
zeroray_controlplane_db_pool_empty_acquire_wait_seconds_total 1.2
# HELP zeroray_controlplane_db_pool_empty_acquires_total Successful acquires that waited because no connection was idle.
# TYPE zeroray_controlplane_db_pool_empty_acquires_total counter
zeroray_controlplane_db_pool_empty_acquires_total 90
# HELP zeroray_controlplane_db_pool_idle_connections Idle connections.
# TYPE zeroray_controlplane_db_pool_idle_connections gauge
zeroray_controlplane_db_pool_idle_connections 0
# HELP zeroray_controlplane_db_pool_max_connections Largest number of connections the pool opens.
# TYPE zeroray_controlplane_db_pool_max_connections gauge
zeroray_controlplane_db_pool_max_connections 16
`
	if err := testutil.CollectAndCompare(m.DBPool, strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
	stats.AcquireCount = 1500
	again := `
# HELP zeroray_controlplane_db_pool_acquires_total Successful connection acquires from the database pool.
# TYPE zeroray_controlplane_db_pool_acquires_total counter
zeroray_controlplane_db_pool_acquires_total 1500
`
	if err := testutil.CollectAndCompare(m.DBPool, strings.NewReader(again), "zeroray_controlplane_db_pool_acquires_total"); err != nil {
		t.Fatalf("not read at scrape time: %v", err)
	}
}

// TestCountBuckets_NFR_PERF_03: a histogram without a unit, such as the
// audit group size, uses the count buckets of observability.md section 3.3,
// and other buckets fail the check.
func TestCountBuckets_NFR_PERF_03(t *testing.T) {
	spec := loadSpec(t)
	body := func(le string) string {
		return `# TYPE zeroray_controlplane_audit_group_commit_events histogram
zeroray_controlplane_audit_group_commit_events_bucket{le="` + le + `"} 1
zeroray_controlplane_audit_group_commit_events_bucket{le="+Inf"} 1
zeroray_controlplane_audit_group_commit_events_sum 3
zeroray_controlplane_audit_group_commit_events_count 1
`
	}
	for le, wantErr := range map[string]bool{"7": true, "1": true} {
		mfs, err := ParseExposition(strings.NewReader(body(le)))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, e := range CheckExposition(spec, ComponentControlPlane, mfs) {
			found = found || strings.Contains(e.Error(), "buckets are not a fixed set")
		}
		if found != wantErr {
			t.Errorf("buckets [%s]: bucket error %v, want %v", le, found, wantErr)
		}
	}
	reg := prometheus.NewRegistry()
	m := NewControlPlane(reg)
	m.AuditGroupEvents.Observe(3)
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "zeroray_controlplane_audit_group_commit_events" {
			continue
		}
		if err := checkBuckets(mf.GetName(), mf.GetMetric()[0].GetHistogram()); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatal("audit_group_commit_events not exposed")
}
