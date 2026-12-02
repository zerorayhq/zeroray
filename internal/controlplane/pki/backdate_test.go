package pki

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

// TestLeafBackdate_NFR_SEC_01 covers the backdate of component
// certificates for the mutually authenticated links between components
// (section 8.2, NFR-SEC-01): one minute by default, configurable so that
// end-to-end tests can renew certificates of a few seconds in real time
// (issue #130), and rejected when negative or so large that a certificate
// would be due for renewal when it is issued.
func TestLeafBackdate_NFR_SEC_01(t *testing.T) {
	for _, tc := range []struct {
		life, backdate, want time.Duration
	}{{10 * time.Minute, 0, time.Minute}, {6 * time.Second, time.Second, time.Second}} {
		e := newEnv(t, func(c *Config, _ *Deps) { c.ComponentCertLifetime = tc.life; c.LeafBackdate = tc.backdate })
		_, secret := mustToken(t, e, TokenKindDataPlane, nil, time.Hour)
		joined, err := e.s.Join(e.ctx, joinRequest(secret, "dataplane-0", newRayKeys(t)), "198.51.100.7")
		if err != nil {
			t.Fatal(err)
		}
		c := parsePEMCert(t, joined.CertificatePem)
		if got := c.NotAfter.Sub(c.NotBefore); got != tc.life+tc.want {
			t.Fatalf("backdate %s: NotAfter - NotBefore = %s, want %s", tc.backdate, got, tc.life+tc.want)
		}
		if got := renewAfter(c).Sub(c.NotBefore); got != (tc.life+tc.want)*2/3 {
			t.Fatalf("backdate %s: renew after %s", tc.backdate, got)
		}
	}

	deps := Deps{DB: testDB(t), Keys: NewMemoryKeyStore(), Audit: newAuditRecorder(t), Logger: slog.New(slog.DiscardHandler)}
	for _, tc := range []struct {
		name string
		cfg  Config
		want string
	}{
		{"negative", Config{LeafBackdate: -time.Second}, "must not be negative"},
		{"half the component lifetime", Config{ComponentCertLifetime: 6 * time.Second, LeafBackdate: 3 * time.Second}, "less than half"},
		{"half the ray lifetime", Config{RayCertLifetime: 4 * time.Second, LeafBackdate: 2 * time.Second}, "less than half"},
		{"default backdate, short lifetime", Config{ComponentCertLifetime: 90 * time.Second}, "less than half"},
	} {
		tc.cfg.AllowSoftwareKeys = true
		if _, err := New(tc.cfg, deps); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error with %q", tc.name, err, tc.want)
		}
	}
}
