package audit

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// TestMetricsFromWS10 covers ADR-0030: with WS10's audit_events counter
// passed in, the store registers nothing itself and counts into it.
func TestMetricsFromWS10(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://unused@127.0.0.1:1/unused")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	reg := prometheus.NewRegistry()
	vec := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "zeroray_controlplane_audit_events_total"}, []string{"outcome"})
	s, err := New(pool, Options{AuditEvents: vec, Metrics: reg})
	if err != nil {
		t.Fatal(err)
	}
	if fams, _ := reg.Gather(); len(fams) != 0 {
		t.Fatalf("registered %d families despite the WS10 counter", len(fams))
	}
	s.appended.Inc()
	if n := testCounter(t, vec.WithLabelValues(OutcomeSuccess)); n != 1 {
		t.Fatalf("success count %v", n)
	}

	own := prometheus.NewRegistry()
	if _, err := New(pool, Options{Metrics: own}); err != nil {
		t.Fatal(err)
	}
	if fams, _ := own.Gather(); len(fams) != 1 {
		t.Fatalf("registered %d families, want 1", len(fams))
	}
}

func testCounter(t *testing.T, c prometheus.Counter) float64 {
	t.Helper()
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}
