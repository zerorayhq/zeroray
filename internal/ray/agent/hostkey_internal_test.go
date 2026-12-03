package agent

import (
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"testing"
	"time"
)

// TestReportCertificate_FR_ACC_03 checks which certificate signs an
// SshHostKeyReport: the tunnel's own while it is the ray's current
// one; none while the tunnel still runs on a certificate superseded by a
// renewal (the control plane accepts that only briefly, ADR-0050 decision
// 5; the tunnel is rotated); the current one when the tunnel's is unknown.
func TestReportCertificate_FR_ACC_03(t *testing.T) {
	cert := func(serial int64) *tls.Certificate {
		return &tls.Certificate{Leaf: &x509.Certificate{SerialNumber: big.NewInt(serial)}}
	}
	cur, old := cert(2), cert(1)
	sameAsCur := cert(2)
	if got, ok := reportCertificate(sameAsCur, cur); !ok || got != sameAsCur {
		t.Fatalf("current tunnel certificate: %v %v", got, ok)
	}
	if got, ok := reportCertificate(old, cur); ok || got != nil {
		t.Fatalf("superseded tunnel certificate used: %v %v", got, ok)
	}
	if got, ok := reportCertificate(nil, cur); !ok || got != cur {
		t.Fatalf("unknown tunnel certificate: %v %v", got, ok)
	}
	if _, ok := reportCertificate(old, nil); ok {
		t.Fatal("report signed without a current certificate")
	}
}

// TestSupersededLogThrottle_FR_ACC_03 checks that "host key report
// skipped, tunnel superseded" is let through at most once per interval
// and that the next line carries the count of suppressed ones, so a
// long-lived superseded tunnel shows at the default level without
// flooding the log (FR-CON-02).
func TestSupersededLogThrottle_FR_ACC_03(t *testing.T) {
	var l logThrottle
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if ok, n := l.allow(t0); !ok || n != 0 {
		t.Fatalf("first line: %v %d", ok, n)
	}
	for i := range 3 {
		if ok, _ := l.allow(t0.Add(time.Duration(i+1) * time.Second)); ok {
			t.Fatalf("line %d within the interval let through", i)
		}
	}
	if ok, n := l.allow(t0.Add(supersededLogInterval)); !ok || n != 3 {
		t.Fatalf("line after the interval: %v, suppressed %d, want true 3", ok, n)
	}
	if ok, _ := l.allow(t0.Add(supersededLogInterval + time.Second)); ok {
		t.Fatal("interval not restarted")
	}
}
