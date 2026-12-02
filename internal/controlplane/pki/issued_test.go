package pki

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/contracts/hostkey"
)

// TestLookupIssuedCertificate covers FR-ACC-06 and ADR-0050: the lookup
// that verifies SSH host key reports returns ray and data plane
// certificates by their hostkey.SerialHex serial, keeps returning a
// certificate after a renewal superseded it (with SupersededAt set to the
// renewal time) and after its subject was revoked (with RevokedAt), and
// reports unknown or non-canonical serials as ErrCertificateNotFound.
func TestLookupIssuedCertificate(t *testing.T) {
	e := newEnv(t)
	var lookup contracts.IssuedCertificateLookup = e.s

	enrolled, k1 := enrollRay(t, e)
	cert1 := parsePEMCert(t, enrolled.GetCertificatePem())
	serial1 := hostkey.SerialHex(cert1.SerialNumber)
	got, err := lookup.LookupIssuedCertificate(e.ctx, serial1)
	if err != nil {
		t.Fatal(err)
	}
	if got.Serial != serial1 || got.Role != "ray" || got.SubjectID != enrolled.GetRayId() ||
		!got.Certificate.Equal(cert1) || got.RevokedAt != nil || got.SupersededAt != nil {
		t.Fatalf("current ray certificate: %+v", got)
	}

	// A renewal supersedes the first certificate; it is still returned.
	e.clock.Add(21 * 24 * time.Hour)
	renewedAt := e.clock.Now()
	renewed, err := e.s.EnrollmentServer().RenewCertificate(e.ctx, renewRequest(t, cert1, k1, newRayKeys(t)))
	if err != nil {
		t.Fatal(err)
	}
	cert2 := parsePEMCert(t, renewed.GetCertificatePem())
	got, err = lookup.LookupIssuedCertificate(e.ctx, serial1)
	if err != nil {
		t.Fatal(err)
	}
	if got.SupersededAt == nil || !got.SupersededAt.Equal(renewedAt) || got.RevokedAt != nil || !got.Certificate.Equal(cert1) {
		t.Fatalf("superseded certificate: %+v, want SupersededAt %v", got, renewedAt)
	}
	got, err = lookup.LookupIssuedCertificate(e.ctx, hostkey.SerialHex(cert2.SerialNumber))
	if err != nil || got.SupersededAt != nil || !got.Certificate.Equal(cert2) {
		t.Fatalf("renewed certificate: %+v %v", got, err)
	}

	// Revoking the ray marks both certificates revoked.
	revokedAt := e.clock.Now()
	if err := e.s.RevokeRay(e.ctx, enrolled.GetRayId(), "test"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"superseded", serial1}, {"current", hostkey.SerialHex(cert2.SerialNumber)}} {
		got, err = lookup.LookupIssuedCertificate(e.ctx, c[1])
		if err != nil || got.RevokedAt == nil || !got.RevokedAt.Equal(revokedAt) {
			t.Fatalf("%s certificate after revocation: %+v %v", c[0], got, err)
		}
	}

	// Data plane certificates are found by the replica name.
	_, secret := mustToken(t, e, TokenKindDataPlane, nil, time.Hour)
	joined, err := e.s.Join(e.ctx, joinRequest(secret, "dataplane-0", newRayKeys(t)), "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	dp := parsePEMCert(t, joined.CertificatePem)
	got, err = lookup.LookupIssuedCertificate(e.ctx, hostkey.SerialHex(dp.SerialNumber))
	if err != nil || got.Role != "dataplane" || got.SubjectID != "dataplane-0" || !got.Certificate.Equal(dp) {
		t.Fatalf("data plane certificate: %+v %v", got, err)
	}

	for _, s := range []string{"", "ab12", strings.ToUpper(serial1), "0" + serial1[1:] + "0", "00" + serial1, serial1[1:], "zz" + serial1[2:], strings.Repeat("a", 42)} {
		if _, err := lookup.LookupIssuedCertificate(e.ctx, s); !errors.Is(err, contracts.ErrCertificateNotFound) {
			t.Fatalf("serial %q: %v, want ErrCertificateNotFound", s, err)
		}
	}
}

// TestLookupIssuedCertificateAsRuntimeRole covers ADR-0050: the lookup
// works with the runtime role's privileges.
func TestLookupIssuedCertificateAsRuntimeRole(t *testing.T) {
	e := newEnv(t, func(_ *Config, d *Deps) { d.DB = appPool(t, d.DB) })
	enrolled, _ := enrollRay(t, e)
	cert := parsePEMCert(t, enrolled.GetCertificatePem())
	if _, err := e.s.LookupIssuedCertificate(e.ctx, hostkey.SerialHex(cert.SerialNumber)); err != nil {
		t.Fatal(err)
	}
}
