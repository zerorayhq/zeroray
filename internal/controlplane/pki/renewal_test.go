package pki

import (
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// TestDataPlaneRenewalChain covers automatic rotation of data plane replica
// certificates (section 8.2: 7 days for cluster components, automatic
// rotation; issue #130) on the control plane side, with a shortened
// lifetime: each renewal is accepted from the newest certificate at two
// thirds of its lifetime and keeps the replica identity, renew_after is two
// thirds into the new lifetime, and a certificate that already expired can
// no longer renew (the replica must join again).
func TestDataPlaneRenewalChain(t *testing.T) {
	const life = time.Hour
	e := newEnv(t, func(c *Config, _ *Deps) { c.ComponentCertLifetime = life })
	_, secret := mustToken(t, e, TokenKindDataPlane, nil, 24*time.Hour)
	joined, err := e.s.Join(e.ctx, joinRequest(secret, "dataplane-0", newRayKeys(t)), "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	cert := parsePEMCert(t, joined.CertificatePem)
	srv := e.s.EnrollmentServer()
	pool, err := e.s.ComponentCAPool(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(c *x509.Certificate, at time.Time) error {
		_, err := c.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, CurrentTime: at})
		return err
	}
	for i := range 3 {
		renewAt := cert.NotBefore.Add(cert.NotAfter.Sub(cert.NotBefore) * 2 / 3)
		e.clock.Add(renewAt.Sub(e.clock.Now()) + time.Second)
		resp, err := srv.RenewDataplaneCertificate(peerContext(e.ctx, cert), &edgev1.RenewDataplaneCertificateRequest{CsrPem: newRayKeys(t).csrPEM})
		if err != nil {
			t.Fatalf("renewal %d: %v", i+1, err)
		}
		next := parsePEMCert(t, resp.GetCertificatePem())
		if err := verify(next, e.clock.Now()); err != nil {
			t.Fatalf("renewal %d does not chain to the component CA: %v", i+1, err)
		}
		if id, err := mtls.IDFromCert(next); err != nil || id.Name != "dataplane-0" || id.Role != mtls.RoleDataPlane {
			t.Fatalf("renewal %d identity %v %v", i+1, id, err)
		}
		if got := next.NotAfter.Sub(next.NotBefore); got < life || got > life+2*clockSkew {
			t.Fatalf("renewal %d lifetime %s", i+1, got)
		}
		wantRenew := next.NotBefore.Add(next.NotAfter.Sub(next.NotBefore) * 2 / 3)
		if d := resp.GetRenewAfter().AsTime().Sub(wantRenew); d < -time.Second || d > time.Second {
			t.Fatalf("renewal %d renew_after %s, want %s", i+1, resp.GetRenewAfter().AsTime(), wantRenew)
		}
		cert = next
	}
	if n := len(e.audit.find("certificate_renew", "success")); n != 3 {
		t.Fatalf("%d renewals audited, want 3", n)
	}
	// The replica missed its renewal window: the newest certificate, valid
	// against the CA until its NotAfter, is refused for renewal once it has
	// expired, and only expiry makes it invalid.
	if err := verify(cert, cert.NotAfter.Add(-time.Second)); err != nil {
		t.Fatalf("newest certificate invalid before expiry: %v", err)
	}
	e.clock.Add(cert.NotAfter.Sub(e.clock.Now()) + time.Minute)
	var inv x509.CertificateInvalidError
	if err := verify(cert, e.clock.Now()); !errors.As(err, &inv) || inv.Reason != x509.Expired {
		t.Fatalf("certificate after NotAfter: %v, want x509.Expired", err)
	}
	_, err = srv.RenewDataplaneCertificate(peerContext(e.ctx, cert), &edgev1.RenewDataplaneCertificateRequest{CsrPem: newRayKeys(t).csrPEM})
	if st := status.Convert(err); st.Code() != codes.Unauthenticated || !strings.Contains(st.Message(), "not valid") {
		t.Fatalf("expired certificate renewal: %v, want Unauthenticated (certificate not valid)", err)
	}
	if !e.audit.hasReason("certificate_failure", "invalid_peer_certificate") {
		t.Fatal("expired renewal not audited as invalid_peer_certificate")
	}
}
