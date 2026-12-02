package pki

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	enrollapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/enroll"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

func enrollRequest(t testing.TB, secret string, k rayKeys) *edgev1.EnrollRequest {
	return &edgev1.EnrollRequest{
		Token: secret, CsrPem: k.csrPEM, Hostname: "conn-1.internal.example.com", Version: "1.0.0", ClientIp: "192.0.2.10",
		CredentialPublicKey: k.credKey, CredentialKeyProof: k.proof(t, k.key, proofLabelEnroll, nil), RequestId: "req-test-1",
	}
}

// TestEnrollOncePerToken covers FR-CON-02 and the WS11 acceptance criterion
// "enrollment succeeds once per token; reuse, expiry and wrong group are
// rejected and audited".
func TestEnrollOncePerToken(t *testing.T) {
	e := newEnv(t)
	srv := e.s.EnrollmentServer()
	group := newGroup(t)
	_, secret := mustToken(t, e, TokenKindRay, group, time.Hour)

	k := newRayKeys(t)
	resp, err := srv.Enroll(e.ctx, enrollRequest(t, secret, k))
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetRayGroupId() != group.String() {
		t.Fatalf("group %s, want %s", resp.GetRayGroupId(), group)
	}
	cert := parsePEMCert(t, resp.GetCertificatePem())
	id, err := mtls.VerifyPeer([]*x509.Certificate{cert}, poolFromPEM(t, resp.GetCaBundlePem()), x509.ExtKeyUsageClientAuth)
	if err != nil {
		t.Fatal(err)
	}
	if id != (mtls.ID{Role: mtls.RoleRay, Name: resp.GetRayId()}) {
		t.Fatalf("identity %s", id)
	}
	if got := cert.NotAfter.Sub(cert.NotBefore); got < 30*24*time.Hour || got > 30*24*time.Hour+2*time.Minute {
		t.Fatalf("lifetime %v, want 30 days (section 8.2)", got)
	}
	if !resp.GetRenewAfter().AsTime().Equal(renewAfter(cert)) {
		t.Fatalf("renew_after %v", resp.GetRenewAfter().AsTime())
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("extended key usage %v, want clientAuth only", cert.ExtKeyUsage)
	}
	if len(resp.GetTunnelEndpoints()) != 1 {
		t.Fatalf("tunnel endpoints %v", resp.GetTunnelEndpoints())
	}
	if ev := e.audit.find("ray_enroll", "success"); len(ev) != 1 {
		t.Fatalf("%d ray_enroll success events, want 1", len(ev))
	}

	// Reuse of the same token.
	if _, err := srv.Enroll(e.ctx, enrollRequest(t, secret, newRayKeys(t))); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("reuse: %v, want Unauthenticated", err)
	}
	if !e.audit.hasReason("ray_enroll", "token_used") {
		t.Fatal("reuse not audited")
	}

	// Expired token.
	_, expired := mustToken(t, e, TokenKindRay, group, 5*time.Minute)
	e.clock.Add(6 * time.Minute)
	if _, err := srv.Enroll(e.ctx, enrollRequest(t, expired, newRayKeys(t))); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expired: %v, want Unauthenticated", err)
	}
	if !e.audit.hasReason("ray_enroll", "token_expired") {
		t.Fatal("expiry not audited")
	}

	// Wrong group: the token's group was deleted; and a data plane token
	// cannot enroll a ray.
	gone := newGroup(t)
	_, orphan := mustToken(t, e, TokenKindRay, gone, time.Hour)
	e.groups.delete(gone.String())
	if _, err := srv.Enroll(e.ctx, enrollRequest(t, orphan, newRayKeys(t))); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("deleted group: %v, want Unauthenticated", err)
	}
	if !e.audit.hasReason("ray_enroll", "token_unknown_ray_group") {
		t.Fatal("wrong group not audited")
	}
	_, dpToken := mustToken(t, e, TokenKindDataPlane, nil, time.Hour)
	if _, err := srv.Enroll(e.ctx, enrollRequest(t, dpToken, newRayKeys(t))); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("wrong kind: %v, want Unauthenticated", err)
	}
	if !e.audit.hasReason("ray_enroll", "token_wrong_kind") {
		t.Fatal("wrong kind not audited")
	}
	if _, err := srv.Enroll(e.ctx, enrollRequest(t, "oset_unknown-token-value-000000000000000000", newRayKeys(t))); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unknown: %v, want Unauthenticated", err)
	}
}

// TestEnrollValidatesRequest covers FR-CON-02 and section 8.2: a bad CSR, a
// non-P-256 key, a bad credential key or proof is rejected without
// consuming the token.
func TestEnrollValidatesRequest(t *testing.T) {
	e := newEnv(t)
	srv := e.s.EnrollmentServer()
	_, secret := mustToken(t, e, TokenKindRay, newGroup(t), time.Hour)

	k := newRayKeys(t)
	bad := enrollRequest(t, secret, k)
	bad.CsrPem = "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"
	if _, err := srv.Enroll(e.ctx, bad); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad CSR: %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, rsaKey)
	bad = enrollRequest(t, secret, k)
	bad.CsrPem = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	_, err = e.s.enroll(e.ctx, bad)
	var pe *problem.Error
	if !errors.As(err, &pe) || pe.Code != "unsupported_key" {
		t.Fatalf("RSA CSR: %v, want unsupported_key", err)
	}

	bad = enrollRequest(t, secret, k)
	bad.CredentialPublicKey = append([]byte{0x04}, make([]byte, 64)...)
	if _, err := srv.Enroll(e.ctx, bad); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad credential key: %v", err)
	}

	bad = enrollRequest(t, secret, k)
	other := newRayKeys(t)
	bad.CredentialKeyProof = k.proof(t, other.key, proofLabelEnroll, nil)
	if _, err := srv.Enroll(e.ctx, bad); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("proof by another key: %v", err)
	}
	if !e.audit.hasReason("ray_enroll", "invalid_credential_key_proof") {
		t.Fatal("bad proof not audited")
	}

	// The token is still usable.
	if _, err := srv.Enroll(e.ctx, enrollRequest(t, secret, k)); err != nil {
		t.Fatalf("token consumed by a rejected request: %v", err)
	}
}

func enrollRay(t *testing.T, e *env) (*edgev1.EnrollResponse, rayKeys) {
	t.Helper()
	_, secret := mustToken(t, e, TokenKindRay, newGroup(t), time.Hour)
	k := newRayKeys(t)
	resp, err := e.s.EnrollmentServer().Enroll(e.ctx, enrollRequest(t, secret, k))
	if err != nil {
		t.Fatal(err)
	}
	return resp, k
}

func renewRequest(t testing.TB, current *x509.Certificate, currentKey rayKeys, next rayKeys) *edgev1.RenewCertificateRequest {
	return &edgev1.RenewCertificateRequest{
		CsrPem: next.csrPEM, ClientCertificateChain: [][]byte{current.Raw}, ClientIp: "192.0.2.10", RequestId: "req-renew",
		CredentialPublicKey: next.credKey, CredentialKeyProof: next.proof(t, currentKey.key, proofLabelRenew, current.SerialNumber.Bytes()), Version: "1.0.1",
	}
}

// TestRayRenewal covers FR-CON-02 (auto-rotated client certificate)
// and the acceptance criterion "a ray certificate renews before expiry
// with the credential key proof; a renewal without a valid proof is
// rejected", plus IF-4's newest-certificate rule and revocation (FR-CON-05).
func TestRayRenewal(t *testing.T) {
	e := newEnv(t)
	srv := e.s.EnrollmentServer()
	enrolled, k1 := enrollRay(t, e)
	cert1 := parsePEMCert(t, enrolled.GetCertificatePem())

	// A proof by the new CSR key instead of the certified key fails.
	k2 := newRayKeys(t)
	bad := renewRequest(t, cert1, k1, k2)
	bad.CredentialKeyProof = k2.proof(t, k2.key, proofLabelRenew, cert1.SerialNumber.Bytes())
	if _, err := srv.RenewCertificate(e.ctx, bad); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("proof by the CSR key: %v, want Unauthenticated", err)
	}
	bad = renewRequest(t, cert1, k1, k2)
	bad.CredentialKeyProof = nil
	if _, err := srv.RenewCertificate(e.ctx, bad); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("missing proof: %v, want Unauthenticated", err)
	}

	// Renewal at two thirds of the lifetime.
	e.clock.Add(21 * 24 * time.Hour)
	renewed, err := srv.RenewCertificate(e.ctx, renewRequest(t, cert1, k1, k2))
	if err != nil {
		t.Fatal(err)
	}
	cert2 := parsePEMCert(t, renewed.GetCertificatePem())
	id, err := mtls.IDFromCert(cert2)
	if err != nil || id.Name != enrolled.GetRayId() {
		t.Fatalf("renewed identity %v %v", id, err)
	}
	if !k2.key.PublicKey.Equal(cert2.PublicKey) {
		t.Fatal("renewed certificate does not carry the new key")
	}
	keys, err := e.s.RayCredentialKeys(e.ctx, enrolled.GetRayGroupId())
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || string(keys[0].PublicKey) != string(k2.credKey) || keys[0].KeyID != keyIDOf(k2.credKey) {
		t.Fatalf("credential keys %+v, want the renewed key", keys)
	}

	// The older certificate can no longer renew, even with a valid proof.
	if _, err := srv.RenewCertificate(e.ctx, renewRequest(t, cert1, k1, newRayKeys(t))); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("superseded certificate: %v, want PermissionDenied", err)
	}
	// An expired certificate is not a valid client certificate.
	e.clock.Add(31 * 24 * time.Hour)
	if _, err := srv.RenewCertificate(e.ctx, renewRequest(t, cert2, k2, newRayKeys(t))); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expired certificate: %v, want Unauthenticated", err)
	}
}

// TestRevokedRay covers FR-CON-05: a revoked ray cannot renew,
// its serials enter the trust bundle and its credential key is withdrawn.
func TestRevokedRay(t *testing.T) {
	e := newEnv(t)
	enrolled, k1 := enrollRay(t, e)
	cert := parsePEMCert(t, enrolled.GetCertificatePem())
	before := e.notify.count()
	if err := e.s.RevokeRay(e.ctx, enrolled.GetRayId(), "test"); err != nil {
		t.Fatal(err)
	}
	if e.notify.count() == before {
		t.Fatal("revocation did not publish a configuration revision")
	}
	if _, err := e.s.EnrollmentServer().RenewCertificate(e.ctx, renewRequest(t, cert, k1, newRayKeys(t))); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("revoked: %v, want PermissionDenied", err)
	}
	tb, err := e.s.TrustBundle(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tb.GetRevokedCertificateSerials()) != 1 || tb.GetRevokedCertificateSerials()[0] != serialHex(cert.SerialNumber) {
		t.Fatalf("revoked serials %v", tb.GetRevokedCertificateSerials())
	}
	if len(tb.GetComponentCaCertificates()) != 1 {
		t.Fatalf("%d CA certificates", len(tb.GetComponentCaCertificates()))
	}
	keys, _ := e.s.RayCredentialKeys(e.ctx, enrolled.GetRayGroupId())
	if len(keys) != 0 {
		t.Fatalf("revoked ray still has credential keys %+v", keys)
	}
	if err := e.s.RevokeRay(e.ctx, "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a00", "test"); err == nil {
		t.Fatal("unknown ray revoked")
	}
}

func joinRequest(secret, replica string, k rayKeys) enrollapi.JoinRequest {
	return enrollapi.JoinRequest{Token: secret, CsrPem: k.csrPEM, Replica: replica, Version: "1.0.0"}
}

// peerContext returns a context as the edge link presents it: the data
// plane certificate as the TLS peer (ADR-0003 decision 2).
func peerContext(ctx context.Context, cert *x509.Certificate) context.Context {
	return peer.NewContext(ctx, &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}}})
}

// TestDataPlaneJoin covers section 5.13 and the acceptance criteria "data
// plane join works with a reusable token until it expires or is revoked, and
// the issued certificate carries the data plane identity" (issue #64,
// FR-CON-02, NFR-HA-01), and the 7-day renewal over the edge link (section
// 8.2).
func TestDataPlaneJoin(t *testing.T) {
	e := newEnv(t)
	_, secret := mustToken(t, e, TokenKindDataPlane, nil, time.Hour)
	k := newRayKeys(t)
	resp, err := e.s.Join(e.ctx, joinRequest(secret, "dataplane-0", k), "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	if resp.SpiffeId != "spiffe://zeroray/dataplane/dataplane-0" || resp.ControlplaneIdPrefix != ControlPlaneIDPrefix {
		t.Fatalf("response %+v", resp)
	}
	cert := parsePEMCert(t, resp.CertificatePem)
	pool := poolFromPEM(t, resp.CaBundlePem)
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		id, err := mtls.VerifyPeer([]*x509.Certificate{cert}, pool, usage)
		if err != nil || id != (mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}) {
			t.Fatalf("usage %v: %v %v", usage, id, err)
		}
	}
	if got := cert.NotAfter.Sub(cert.NotBefore); got > 7*24*time.Hour+2*time.Minute || got < 7*24*time.Hour {
		t.Fatalf("lifetime %v, want 7 days", got)
	}
	if len(e.audit.find("dataplane_join", "success")) != 1 {
		t.Fatal("join not audited")
	}
	// A data plane token is reusable until it expires or is revoked, so
	// further replicas of a stateless Deployment join with it (section
	// 5.13, issue #64, NFR-HA-01).
	for _, name := range []string{"dataplane-1", "dataplane-2"} {
		if _, err := e.s.Join(e.ctx, joinRequest(secret, name, newRayKeys(t)), "198.51.100.7"); err != nil {
			t.Fatalf("join %s with the same token: %v", name, err)
		}
	}
	tok, _, err := e.s.listTokens(e.ctx, "", 10)
	if err != nil || len(tok) != 1 || tok[0].UseCount != 3 || tok[0].state(e.clock.Now()) != "active" {
		t.Fatalf("token after three joins: %+v %v", tok, err)
	}
	if len(e.audit.find("dataplane_join", "success")) != 3 {
		t.Fatal("joins not audited")
	}
	// Revoking the token stops new joins; replicas that joined stay.
	if err := e.s.deleteToken(e.ctx, tok[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Join(e.ctx, joinRequest(secret, "dataplane-3", newRayKeys(t)), "198.51.100.7"); problem.KindOf(err) != problem.KindUnauthenticated {
		t.Fatalf("revoked token: %v", err)
	}
	if !e.audit.hasReason("dataplane_join", "token_revoked") {
		t.Fatal("revoked token not audited")
	}
	// An expired data plane token is refused.
	_, short := mustToken(t, e, TokenKindDataPlane, nil, 5*time.Minute)
	e.clock.Add(6 * time.Minute)
	if _, err := e.s.Join(e.ctx, joinRequest(short, "dataplane-3", newRayKeys(t)), "198.51.100.7"); problem.KindOf(err) != problem.KindUnauthenticated {
		t.Fatalf("expired token: %v", err)
	}
	if !e.audit.hasReason("dataplane_join", "token_expired") {
		t.Fatal("expired token not audited")
	}
	// The name of an active replica cannot be taken over.
	_, second := mustToken(t, e, TokenKindDataPlane, nil, time.Hour)
	if _, err := e.s.Join(e.ctx, joinRequest(second, "dataplane-0", newRayKeys(t)), "198.51.100.7"); problem.KindOf(err) != problem.KindConflict {
		t.Fatalf("existing replica: %v, want 409", err)
	}
	// A ray token cannot join a data plane.
	_, connTok := mustToken(t, e, TokenKindRay, newGroup(t), time.Hour)
	if _, err := e.s.Join(e.ctx, joinRequest(connTok, "dataplane-2", newRayKeys(t)), "198.51.100.7"); problem.KindOf(err) != problem.KindUnauthenticated {
		t.Fatalf("ray token: %v", err)
	}

	// Renewal over the edge link takes the identity from the peer.
	srv := e.s.EnrollmentServer()
	next := newRayKeys(t)
	if _, err := srv.RenewDataplaneCertificate(e.ctx, &edgev1.RenewDataplaneCertificateRequest{CsrPem: next.csrPEM}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("no peer: %v", err)
	}
	e.clock.Add(5 * 24 * time.Hour)
	renewed, err := srv.RenewDataplaneCertificate(peerContext(e.ctx, cert), &edgev1.RenewDataplaneCertificateRequest{CsrPem: next.csrPEM, Version: "1.0.1", RequestId: "req-dp"})
	if err != nil {
		t.Fatal(err)
	}
	cert2 := parsePEMCert(t, renewed.GetCertificatePem())
	if id, _ := mtls.IDFromCert(cert2); id.Name != "dataplane-0" {
		t.Fatalf("renewed identity %v", id)
	}
	if _, err := srv.RenewDataplaneCertificate(peerContext(e.ctx, cert), &edgev1.RenewDataplaneCertificateRequest{CsrPem: next.csrPEM}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("superseded peer certificate: %v, want PermissionDenied", err)
	}
	// A ray certificate is not a data plane identity.
	enrolled, _ := enrollRay(t, e)
	if _, err := srv.RenewDataplaneCertificate(peerContext(e.ctx, parsePEMCert(t, enrolled.GetCertificatePem())), &edgev1.RenewDataplaneCertificateRequest{CsrPem: next.csrPEM}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("ray as data plane: %v", err)
	}
	// A revoked replica cannot renew, and its name cannot join again with
	// any token until the record is deleted (ADR-0049 decision 5).
	if err := e.s.RevokeDataPlane(e.ctx, "dataplane-0", "decommissioned"); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.RenewDataplaneCertificate(peerContext(e.ctx, cert2), &edgev1.RenewDataplaneCertificateRequest{CsrPem: next.csrPEM}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("revoked replica: %v", err)
	}
	_, before := mustToken(t, e, TokenKindDataPlane, nil, 24*time.Hour)
	e.clock.Add(time.Second)
	if err := e.s.RevokeDataPlane(e.ctx, "dataplane-1", "compromised"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Join(e.ctx, joinRequest(before, "dataplane-1", newRayKeys(t)), "198.51.100.7"); dataPlaneProblemCode(err) != "replica_revoked" || problem.KindOf(err) != problem.KindPermissionDenied {
		t.Fatalf("revoked replica with an older token: %v", err)
	}
	if !e.audit.hasReason("dataplane_join", "replica_revoked") {
		t.Fatal("revoked replica rejoin not audited")
	}
	e.clock.Add(time.Second)
	_, third := mustToken(t, e, TokenKindDataPlane, nil, time.Hour)
	if _, err := e.s.Join(e.ctx, joinRequest(third, "dataplane-0", newRayKeys(t)), "198.51.100.7"); dataPlaneProblemCode(err) != "replica_revoked" {
		t.Fatalf("revoked replica with a newer token: %v", err)
	}
	dp, err := e.s.getDataPlane(e.ctx, nil, resp.DataplaneId)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.deleteDataPlane(e.ctx, resp.DataplaneId, dp.etag()); err != nil {
		t.Fatal(err)
	}
	again, err := e.s.Join(e.ctx, joinRequest(third, "dataplane-0", newRayKeys(t)), "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	if again.DataplaneId == resp.DataplaneId {
		t.Fatal("a deleted replica record was reused")
	}
}

// TestEnrollRateLimit covers section 8.3: enroll attempts per client IP are
// limited and the excess is audited.
func TestEnrollRateLimit(t *testing.T) {
	e := newEnv(t, func(c *Config, _ *Deps) { c.EnrollBurst = 2; c.EnrollRate = time.Minute })
	srv := e.s.EnrollmentServer()
	req := &edgev1.EnrollRequest{Token: "oset_x", ClientIp: "203.0.113.9"}
	for i := 0; i < 2; i++ {
		if _, err := srv.Enroll(e.ctx, req); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := srv.Enroll(e.ctx, req); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("over the limit: %v, want ResourceExhausted", err)
	}
	if !e.audit.hasReason("ray_enroll", "rate_limited") {
		t.Fatal("rate limit not audited")
	}
	req.ClientIp = "203.0.113.10"
	if _, err := srv.Enroll(e.ctx, req); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("other IP: %v", err)
	}
}

// TestEnrollConcurrentOnce covers FR-CON-02 under concurrency: parallel
// enrollments with one token give exactly one certificate, and every other
// attempt is rejected and audited as a used token.
func TestEnrollConcurrentOnce(t *testing.T) {
	e := newEnv(t)
	srv := e.s.EnrollmentServer()
	_, secret := mustToken(t, e, TokenKindRay, newGroup(t), time.Hour)
	const n = 8
	reqs := make([]*edgev1.EnrollRequest, n)
	for i := range reqs {
		reqs[i] = enrollRequest(t, secret, newRayKeys(t))
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		ok   int
		errs []error
	)
	for _, r := range reqs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := srv.Enroll(e.ctx, r)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				ok++
			} else {
				errs = append(errs, err)
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d enrollments succeeded, want 1 (errors %v)", ok, errs)
	}
	for _, err := range errs {
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("losing enrollment: %v, want invalid token", err)
		}
	}
	used := 0
	for _, ev := range e.audit.find("ray_enroll", "failure") {
		if d, _ := ev["details"].(map[string]any); d["reason"] == "token_used" {
			used++
		}
	}
	if used != n-1 {
		t.Fatalf("%d token_used audit events, want %d", used, n-1)
	}
}

// TestJoinConcurrentReplica covers IF-4 join: parallel joins of one new
// replica name with different tokens give one certificate and 409 for the
// rest, never a server error.
func TestJoinConcurrentReplica(t *testing.T) {
	e := newEnv(t)
	const n = 4
	reqs := make([]enrollapi.JoinRequest, n)
	for i := range reqs {
		_, tok := mustToken(t, e, TokenKindDataPlane, nil, time.Hour)
		reqs[i] = joinRequest(tok, "dataplane-race", newRayKeys(t))
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		ok   int
		errs []error
	)
	for _, r := range reqs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := e.s.Join(e.ctx, r, "198.51.100.7")
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				ok++
			} else {
				errs = append(errs, err)
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d joins succeeded, want 1 (errors %v)", ok, errs)
	}
	for _, err := range errs {
		if problem.KindOf(err) != problem.KindConflict {
			t.Fatalf("losing join: %v, want 409 replica_exists", err)
		}
	}
	if !e.audit.hasReason("dataplane_join", "replica_exists") {
		t.Fatal("losing join not audited")
	}
}

// TestEnrollRequiresClientIP covers section 8.3: without a client IP all
// callers would share one rate limit bucket.
func TestEnrollRequiresClientIP(t *testing.T) {
	e := newEnv(t)
	_, secret := mustToken(t, e, TokenKindRay, newGroup(t), time.Hour)
	req := enrollRequest(t, secret, newRayKeys(t))
	req.ClientIp = ""
	if _, err := e.s.EnrollmentServer().Enroll(e.ctx, req); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("enroll without client IP: %v", err)
	}
	if _, err := e.s.Join(e.ctx, joinRequest(secret, "dataplane-0", newRayKeys(t)), "not-an-ip"); problem.KindOf(err) != problem.KindInvalidArgument {
		t.Fatalf("join without client IP: %v", err)
	}
	if !e.audit.hasReason("ray_enroll", "invalid_client_ip") || !e.audit.hasReason("dataplane_join", "invalid_client_ip") {
		t.Fatal("missing client IP not audited")
	}
}

// TestProofDigestVector checks proofDigest against the IF-4 construction
// written out from enrollment.proto, with the labels as literals rather
// than the package constants (FR-CON-02, section 8.2).
func TestProofDigestVector(t *testing.T) {
	key := append([]byte{0x04}, bytes.Repeat([]byte{0xab}, 64)...)
	csr := []byte("csr-der")
	csrSum := sha256.Sum256(csr)
	serial := []byte{0x7f, 0x01, 0x02}
	for _, c := range []struct {
		label  string
		serial []byte
	}{
		{"zeroray/ray-credential-key/v1", nil},
		{"zeroray/ray-credential-key-renew/v1", serial},
	} {
		var buf []byte
		buf = append(buf, c.label...)
		buf = append(buf, 0x00)
		buf = append(buf, key...)
		buf = append(buf, csrSum[:]...)
		buf = append(buf, c.serial...)
		want := sha256.Sum256(buf)
		if got := proofDigest(c.label, key, csr, c.serial); !bytes.Equal(got, want[:]) {
			t.Fatalf("%s: digest %x, want %x", c.label, got, want)
		}
	}
	if proofLabelEnroll != "zeroray/ray-credential-key/v1" || proofLabelRenew != "zeroray/ray-credential-key-renew/v1" {
		t.Fatal("proof labels differ from IF-4")
	}
}

// TestTokenRevokeAndLifetime covers IF-1 deleteEnrollmentToken and the
// per-kind lifetimes (section 4.5, section 5.13, issue #64): delete revokes,
// a repeat delete succeeds, a used ray token answers 409, and a
// ray token cannot outlive 24 hours.
func TestTokenRevokeAndLifetime(t *testing.T) {
	e := newEnv(t)
	if _, _, err := e.s.createToken(e.ctx, TokenKindRay, newGroup(t), "", 25*time.Hour, "admin@example.com"); problem.KindOf(err) != problem.KindInvalidArgument {
		t.Fatalf("25 h ray token: %v", err)
	}
	if _, _, err := e.s.createToken(e.ctx, TokenKindDataPlane, nil, "", 366*24*time.Hour, "admin@example.com"); problem.KindOf(err) != problem.KindInvalidArgument {
		t.Fatalf("366 d data plane token: %v", err)
	}
	dp, _ := mustToken(t, e, TokenKindDataPlane, nil, DefaultDataPlaneTokenLifetime)
	for i := 0; i < 2; i++ {
		if err := e.s.deleteToken(e.ctx, dp.ID); err != nil {
			t.Fatalf("delete %d: %v", i, err)
		}
	}
	got, err := e.s.getToken(e.ctx, dp.ID)
	if err != nil || got.state(e.clock.Now()) != "revoked" {
		t.Fatalf("revoked token %+v %v", got, err)
	}
	conn, secret := mustToken(t, e, TokenKindRay, newGroup(t), time.Hour)
	if _, err := e.s.EnrollmentServer().Enroll(e.ctx, enrollRequest(t, secret, newRayKeys(t))); err != nil {
		t.Fatal(err)
	}
	if err := e.s.deleteToken(e.ctx, conn.ID); problem.KindOf(err) != problem.KindConflict {
		t.Fatalf("delete used ray token: %v, want 409", err)
	}
	used, _ := e.s.getToken(e.ctx, conn.ID)
	if used.UseCount != 1 || used.state(e.clock.Now()) != "used" {
		t.Fatalf("used ray token %+v", used)
	}
}

// TestJoinConcurrentSameToken covers issue #64: parallel joins of different
// replicas with one reusable token all succeed and are all counted.
func TestJoinConcurrentSameToken(t *testing.T) {
	e := newEnv(t)
	tok, secret := mustToken(t, e, TokenKindDataPlane, nil, time.Hour)
	const n = 6
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	for i := 0; i < n; i++ {
		req := joinRequest(secret, "dataplane-"+string(rune('a'+i)), newRayKeys(t))
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.s.Join(e.ctx, req, "198.51.100.7"); err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(errs) != 0 {
		t.Fatalf("concurrent joins failed: %v", errs)
	}
	got, err := e.s.getToken(e.ctx, tok.ID)
	if err != nil || got.UseCount != n {
		t.Fatalf("use_count %d, want %d (%v)", got.UseCount, n, err)
	}
	if len(e.audit.find("dataplane_join", "success")) != n {
		t.Fatal("joins not audited")
	}
}
