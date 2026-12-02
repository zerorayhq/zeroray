package recordings

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
)

// TestMetricsFromWS10 covers ADR-0030: with WS10's collectors passed in, the
// store registers nothing itself (no duplicate registration in the control
// plane binary) and updates the collectors it was given.
func TestMetricsFromWS10(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://unused@127.0.0.1:1/unused")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	sink, err := audit.New(pool, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	deps := func() Deps {
		return Deps{Pool: pool, Objects: NewMemoryObjects(), Keys: newTestKeys(),
			Sessions: &fakeSessions{}, Applications: &fakeApps{}, Audit: sink}
	}

	reg := prometheus.NewRegistry()
	active := prometheus.NewGauge(prometheus.GaugeOpts{Name: "zeroray_controlplane_recordings_active"})
	bytes := prometheus.NewCounter(prometheus.CounterOpts{Name: "zeroray_controlplane_recording_bytes_total"})
	integrity := prometheus.NewCounter(prometheus.CounterOpts{Name: "zeroray_controlplane_recording_integrity_failures_total"})
	d := deps()
	d.Active, d.Bytes, d.IntegrityFailures, d.Metrics = active, bytes, integrity, reg
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	if fams, _ := reg.Gather(); len(fams) != 0 {
		t.Fatalf("registered %d families despite WS10 collectors", len(fams))
	}
	if s.active != active || s.bytes != bytes || s.integrity != integrity {
		t.Fatal("given collectors not used")
	}

	own := prometheus.NewRegistry()
	d = deps()
	d.Metrics = own
	if _, err := New(d); err != nil {
		t.Fatal(err)
	}
	if fams, _ := own.Gather(); len(fams) != 3 {
		t.Fatalf("registered %d families, want 3", len(fams))
	}
}
