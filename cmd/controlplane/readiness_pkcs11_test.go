//go:build pkcs11

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
)

// checkControlPlaneReadiness scrapes a running control plane with the
// PKCS#11 key provider and an edge link: zeroray_controlplane_ready
// exposes every check of api/spec/observability.md section 2.2 (database,
// pkcs11, jobs) and all pass, and
// zeroray_controlplane_certificate_expiry_timestamp_seconds holds the
// expiry of the edge link certificate, after start (section 3.4;
// FR-MON-02, NFR-OPS-01).
func checkControlPlaneReadiness(t *testing.T, p *apptest.Process, start time.Time) {
	t.Helper()
	checks, err := metrics.LoadChecks()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	deadline := time.Now().Add(15 * time.Second)
	for {
		_, body = p.Get(t, "observability", "/metrics")
		if strings.Contains(body, "zeroray_controlplane_certificate_expiry_timestamp_seconds ") &&
			!strings.Contains(body, "zeroray_controlplane_certificate_expiry_timestamp_seconds 0\n") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("certificate expiry not set:\n%.4000s", body)
		}
		time.Sleep(100 * time.Millisecond)
	}
	mfs, err := metrics.ParseExposition(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range metrics.CheckReadiness(checks, metrics.ComponentControlPlane, mfs) {
		t.Error(err)
	}
	for _, mf := range mfs {
		switch mf.GetName() {
		case "zeroray_controlplane_ready":
			for _, m := range mf.GetMetric() {
				if m.GetGauge().GetValue() != 1 {
					t.Errorf("readiness check %v fails", m.GetLabel())
				}
			}
		case "zeroray_controlplane_certificate_expiry_timestamp_seconds":
			exp := time.Unix(int64(mf.GetMetric()[0].GetGauge().GetValue()), 0)
			if !exp.After(start.Add(time.Hour)) {
				t.Errorf("certificate expiry %v is not a fresh certificate's", exp)
			}
		}
	}
}
