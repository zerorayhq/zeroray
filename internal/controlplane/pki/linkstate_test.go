package pki

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// TestDataPlaneLinkState covers the edge link side of data plane
// certificate rotation and revocation (section 8.2, section 8.4; issues
// #130 and #128; FR-CON-02 auto-rotated certificates, NFR-SEC-03 a
// compromised data plane is cut off). A link keeps the certificate the
// replica presented when it came up, so after a renewal the link is
// superseded and a second renewal over it is refused: the edge link must
// redial it. A revoked replica's links, including superseded ones, and
// links whose certificate expired or was never issued are closed.
func TestDataPlaneLinkState(t *testing.T) {
	const life = time.Hour
	e := newEnv(t, func(c *Config, _ *Deps) { c.ComponentCertLifetime = life })
	_, secret := mustToken(t, e, TokenKindDataPlane, nil, 24*time.Hour)
	joined, err := e.s.Join(e.ctx, joinRequest(secret, "dataplane-0", newRayKeys(t)), "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	first := parsePEMCert(t, joined.CertificatePem)
	state := func(chain ...[]byte) DataPlaneLinkState {
		t.Helper()
		st, err := e.s.DataPlaneLinkState(e.ctx, chain)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if got := state(first.Raw); got != LinkCurrent {
		t.Fatalf("joined link: %s, want current", got)
	}

	// Renewal over the link at two thirds of the lifetime.
	srv := e.s.EnrollmentServer()
	e.clock.Add(life*2/3 + time.Second)
	renewedBefore := e.notify.count()
	resp, err := srv.RenewDataplaneCertificate(peerContext(e.ctx, first), &edgev1.RenewDataplaneCertificateRequest{CsrPem: newRayKeys(t).csrPEM})
	if err != nil {
		t.Fatal(err)
	}
	second := parsePEMCert(t, resp.GetCertificatePem())
	if e.notify.count() == renewedBefore {
		t.Fatal("renewal did not publish a configuration revision")
	}
	if got := state(first.Raw); got != LinkSuperseded {
		t.Fatalf("link after renewal: %s, want superseded", got)
	}
	if got := state(second.Raw); got != LinkCurrent {
		t.Fatalf("redialed link: %s, want current", got)
	}
	// Why the edge link must redial: the next renewal over the old link
	// is refused while the certificate is still valid, and the old
	// certificate expires before the next renewal is due.
	_, err = srv.RenewDataplaneCertificate(peerContext(e.ctx, first), &edgev1.RenewDataplaneCertificateRequest{CsrPem: newRayKeys(t).csrPEM})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("renewal over the superseded link: %v, want PermissionDenied", err)
	}
	if first.NotAfter.After(second.NotBefore.Add(life * 2 / 3)) {
		t.Fatal("test assumption: the first certificate outlives the second renewal window")
	}
	e.clock.Add(first.NotAfter.Sub(e.clock.Now()) + time.Second)
	if got := state(first.Raw); got != LinkInvalid {
		t.Fatalf("expired link: %s, want invalid", got)
	}
	if got := state(second.Raw); got != LinkCurrent {
		t.Fatalf("current link after the first expired: %s", got)
	}

	// Garbage and empty chains.
	if got := state([]byte("not a certificate")); got != LinkInvalid {
		t.Fatalf("garbage chain: %s", got)
	}
	if got := state(); got != LinkInvalid {
		t.Fatalf("empty chain: %s", got)
	}

	// Revocation closes every link of the replica.
	if err := e.s.RevokeDataPlane(e.ctx, "dataplane-0", "compromised"); err != nil {
		t.Fatal(err)
	}
	if got := state(second.Raw); got != LinkRevoked {
		t.Fatalf("revoked replica: %s, want revoked", got)
	}

	// The database is unreachable: the state is unknown, with the error.
	cancelled, cancel := context.WithCancel(e.ctx)
	cancel()
	if st, err := e.s.DataPlaneLinkState(cancelled, [][]byte{second.Raw}); err == nil || st != LinkUnknown {
		t.Fatalf("cancelled context: %s, %v; want unknown with an error", st, err)
	}
}

// TestDataPlaneLinkStateRejects covers the peers the edge link must close
// (section 8.4, issue #128, NFR-SEC-03): a certificate the CA signed but
// never recorded for the replica, a replica name that never joined, a
// certificate of a foreign component CA, a ray certificate, and a
// superseded link of a replica that is then revoked.
func TestDataPlaneLinkStateRejects(t *testing.T) {
	e := newEnv(t, func(c *Config, _ *Deps) { c.ComponentCertLifetime = time.Hour })
	state := func(chain ...[]byte) DataPlaneLinkState {
		t.Helper()
		st, err := e.s.DataPlaneLinkState(e.ctx, chain)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	_, secret := mustToken(t, e, TokenKindDataPlane, nil, 24*time.Hour)
	joined, err := e.s.Join(e.ctx, joinRequest(secret, "dataplane-0", newRayKeys(t)), "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	first := parsePEMCert(t, joined.CertificatePem)

	ca, err := e.s.ensureCA(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"dataplane-0", "dataplane-never-joined"} {
		unrecorded, err := e.s.issueLeaf(e.ctx, dataPlaneLeaf(mtls.ID{Role: mtls.RoleDataPlane, Name: name}, &newRayKeys(t).key.PublicKey, time.Hour, ca))
		if err != nil {
			t.Fatal(err)
		}
		if got := state(unrecorded.Raw); got != LinkInvalid {
			t.Fatalf("unrecorded certificate for %s: %s, want invalid", name, got)
		}
	}

	other := newEnv(t)
	_, otherSecret := mustToken(t, other, TokenKindDataPlane, nil, 24*time.Hour)
	foreign, err := other.s.Join(other.ctx, joinRequest(otherSecret, "dataplane-0", newRayKeys(t)), "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	if got := state(parsePEMCert(t, foreign.CertificatePem).Raw); got != LinkInvalid {
		t.Fatalf("foreign component CA: %s, want invalid", got)
	}

	enrolled, _ := enrollRay(t, e)
	if got := state(parsePEMCert(t, enrolled.GetCertificatePem()).Raw); got != LinkInvalid {
		t.Fatalf("ray certificate: %s, want invalid", got)
	}

	e.clock.Add(time.Hour*2/3 + time.Second)
	if _, err := e.s.EnrollmentServer().RenewDataplaneCertificate(peerContext(e.ctx, first),
		&edgev1.RenewDataplaneCertificateRequest{CsrPem: newRayKeys(t).csrPEM}); err != nil {
		t.Fatal(err)
	}
	if got := state(first.Raw); got != LinkSuperseded {
		t.Fatalf("after renewal: %s, want superseded", got)
	}
	if err := e.s.RevokeDataPlane(e.ctx, "dataplane-0", "compromised"); err != nil {
		t.Fatal(err)
	}
	if got := state(first.Raw); got != LinkRevoked {
		t.Fatalf("superseded link of a revoked replica: %s, want revoked", got)
	}
}
