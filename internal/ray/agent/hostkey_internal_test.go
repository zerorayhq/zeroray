package agent

import (
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"testing"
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
