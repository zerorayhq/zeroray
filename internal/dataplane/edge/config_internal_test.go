package edge

import (
	"crypto/x509"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

func testServerCert(t *testing.T, id string, life time.Duration, names ...string) *edgev1.ServerCertificate {
	t.Helper()
	c, err := selfSignedCertificate(names[0], life, names...)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return &edgev1.ServerCertificate{CertificateId: id, DnsNames: names, CertificateChain: c.Certificate, PrivateKey: der}
}

// TestCertificateChoiceIsDeterministic covers FR-CRT-01: with several
// certificates for a name every replica picks the same one (exact name
// first, then the one that expires last), so the sealing key of ADR-0022 is
// the same on every replica. A certificate that cannot be parsed is skipped
// instead of rejecting the snapshot.
func TestCertificateChoiceIsDeterministic(t *testing.T) {
	snap := &edgev1.ConfigSnapshot{
		Settings: &edgev1.EdgeSettings{BaseDomain: "example.test", PortalHostname: "Portal.Example.Test"},
		ServerCertificates: []*edgev1.ServerCertificate{
			testServerCert(t, "a-wild", 90*24*time.Hour, "*.example.test"),
			testServerCert(t, "b-old", 10*24*time.Hour, "portal.example.test"),
			testServerCert(t, "c-new", 60*24*time.Hour, "portal.example.test"),
			{CertificateId: "d-broken", DnsNames: []string{"portal.example.test"}, CertificateChain: [][]byte{{1, 2, 3}}},
		},
	}
	for i := 0; i < 20; i++ {
		cfg, err := buildConfig(1, snap)
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Skipped) != 1 {
			t.Fatalf("skipped = %v, want the broken certificate", cfg.Skipped)
		}
		if got := cfg.certificateFor(cfg.PortalHost()); got == nil || got.id != "c-new" {
			t.Fatalf("portal certificate = %v, want c-new", got)
		}
		if got := cfg.certificateFor("crm.example.test"); got == nil || got.id != "a-wild" {
			t.Fatalf("crm certificate = %v, want a-wild", got)
		}
	}
}
