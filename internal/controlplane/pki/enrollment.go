package pki

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/types/known/timestamppb"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// Domain labels of the credential key proofs (IF-4, ADR-0003 decision 9).
const (
	proofLabelEnroll = "zeroray/ray-credential-key/v1"
	proofLabelRenew  = "zeroray/ray-credential-key-renew/v1"
)

// EnrollmentServer implements the Edge API EnrollmentService (IF-2), the
// relay target of IF-4. WS1 registers it on the edge link through
// contracts.EdgeImplementations.Enrollment.
type EnrollmentServer struct {
	edgev1.UnimplementedEnrollmentServiceServer
	s *Service
}

// EnrollmentServer returns the EnrollmentService implementation.
func (s *Service) EnrollmentServer() *EnrollmentServer { return &EnrollmentServer{s: s} }

var _ edgev1.EnrollmentServiceServer = (*EnrollmentServer)(nil)

// Enroll implements flow C steps 3 and 4 (FR-CON-02): it validates the
// single-use token, checks the CSR and the credential key proof, issues a
// 30-day ray certificate and records the ray with its
// credential key. Every outcome is audited.
func (e *EnrollmentServer) Enroll(ctx context.Context, req *edgev1.EnrollRequest) (*edgev1.EnrollResponse, error) {
	resp, err := e.s.enroll(ctx, req)
	return resp, problem.GRPCStatus(err)
}

func (s *Service) enroll(ctx context.Context, req *edgev1.EnrollRequest) (*edgev1.EnrollResponse, error) {
	limitKey := "enroll/" + req.GetClientIp()
	counted := false
	fail := func(reason string, tok *enrollmentToken, err error) error {
		if !counted && reason != "invalid_client_ip" {
			s.limiter.fail(limitKey)
		}
		ev := auditEvent{action: "ray_enroll", outcome: "failure", actor: auditRef{Type: "ray", ID: "unknown", Name: truncate(req.GetHostname(), 256)},
			clientIP: req.GetClientIp(), requestID: req.GetRequestId(), details: map[string]any{"reason": reason}}
		if tok != nil {
			ev.details["enrollment_token_id"] = tok.ID.String()
			if tok.RayGroupID != nil {
				ev.target = &auditRef{Type: "ray_group", ID: tok.RayGroupID.String()}
			}
		}
		s.auditSystem(ctx, ev)
		return err
	}
	// Without a client IP every caller would share one rate limit bucket,
	// so one caller could lock out all others (section 8.3).
	if _, err := netip.ParseAddr(req.GetClientIp()); err != nil {
		return nil, fail("invalid_client_ip", nil, errInvalidClientIP())
	}
	if ok, ref := s.limiter.take(limitKey); !ok {
		counted = true
		if ref.lockStart {
			s.auditLockout(ctx, "enroll", req.GetClientIp(), req.GetRequestId(), ref)
		}
		return nil, fail("rate_limited", nil, errRateLimited())
	}
	if len(s.cfg.TunnelEndpoints) == 0 {
		return nil, problem.New(problem.KindUnavailable, "ray enrollment is not configured")
	}
	// The token is checked first, so a caller without a valid token learns
	// nothing about the rest of its request.
	if _, err := s.checkToken(ctx, nil, req.GetToken(), TokenKindRay); err != nil {
		var rej *tokenRejection
		if errors.As(err, &rej) {
			return nil, fail("token_"+rej.reason, rej.token, errInvalidToken())
		}
		return nil, err
	}
	csr, csrKey, err := parseP256CSR(req.GetCsrPem())
	if err != nil {
		return nil, fail("invalid_csr", nil, err)
	}
	if err := validateCredentialKey(req.GetCredentialPublicKey()); err != nil {
		return nil, fail("invalid_credential_key", nil, err)
	}
	if !verifyProof(csrKey, proofLabelEnroll, req.GetCredentialPublicKey(), csr.Raw, nil, req.GetCredentialKeyProof()) {
		return nil, fail("invalid_credential_key_proof", nil, errBadRequest("invalid_credential_key_proof", "credential_key_proof does not verify with the CSR key."))
	}

	ca, err := s.ensureCA(ctx)
	if err != nil {
		return nil, err
	}
	// The response's trust material is read before the token is consumed,
	// so a failed read cannot leave a used token without a response. The
	// bundle holds ca, which issues the certificate.
	bundle, err := s.caBundlePEM(ctx)
	if err != nil {
		return nil, err
	}
	rotations, err := s.RayRootRotations(ctx)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tok, err := s.checkToken(ctx, tx, req.GetToken(), TokenKindRay)
	if err != nil {
		var rej *tokenRejection
		if errors.As(err, &rej) {
			return nil, fail("token_"+rej.reason, rej.token, errInvalidToken())
		}
		return nil, err
	}
	rayID, err := newID()
	if err != nil {
		return nil, err
	}
	id := mtls.ID{Role: mtls.RoleRay, Name: rayID.String()}
	cert, err := s.issueLeaf(ctx, leafRequest{id: id, pub: csrKey, lifetime: s.cfg.RayCertLifetime, usages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, ca: ca})
	if err != nil {
		return nil, err
	}
	now := s.now()
	if _, err := tx.Exec(ctx, `INSERT INTO ca_subjects (id, role, name, ray_group_id, hostname, version, created_at, updated_at)
		VALUES ($1, 'ray', $2, $3, $4, $5, $6, $6)`,
		rayID, id.Name, tok.RayGroupID, truncate(req.GetHostname(), 253), truncate(req.GetVersion(), 64), now); err != nil {
		return nil, err
	}
	if err := insertIssued(ctx, tx, rayID, cert, req.GetCredentialPublicKey()); err != nil {
		return nil, err
	}
	if err := markTokenUsed(ctx, tx, tok.ID, rayID, now); err != nil {
		return nil, fail("token_used", &tok, errInvalidToken())
	}
	if s.observe != nil {
		c, err := observedRay(ctx, tx, rayID, serialHex(cert.SerialNumber), cert.NotAfter, renewAfter(cert), keyIDOf(req.GetCredentialPublicKey()))
		if err != nil {
			return nil, err
		}
		if err := s.observe.RayEnrolled(ctx, tx, c); err != nil {
			return nil, fmt.Errorf("pki: ray observer: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	s.auditSystem(ctx, auditEvent{
		action: "ray_enroll", outcome: "success",
		actor:    auditRef{Type: "ray", ID: rayID.String(), Name: truncate(req.GetHostname(), 256)},
		target:   &auditRef{Type: "ray_group", ID: tok.RayGroupID.String()},
		clientIP: req.GetClientIp(), requestID: req.GetRequestId(),
		details: map[string]any{
			"certificate_serial": serialHex(cert.SerialNumber), "not_after": cert.NotAfter.UTC().Format(time.RFC3339),
			"version": req.GetVersion(), "enrollment_token_id": tok.ID.String(), "credential_key_id": keyIDOf(req.GetCredentialPublicKey()),
		},
	})
	return &edgev1.EnrollResponse{
		RayId:           rayID.String(),
		CertificatePem:  chainPEM(cert),
		CaBundlePem:     bundle,
		TunnelEndpoints: append([]string(nil), s.cfg.TunnelEndpoints...),
		NotAfter:        timestamppb.New(cert.NotAfter),
		RayGroupId:      tok.RayGroupID.String(),
		RenewAfter:      timestamppb.New(renewAfter(cert)),
		RootRotations:   rotations,
	}, nil
}

// RenewCertificate renews a ray certificate (IF-4 renew). The
// ray is identified only by the relayed client certificate chain, which
// must verify against the component CA, be the newest certificate issued to
// the ray and not be revoked; the proof must be signed by that
// certificate's key and name its serial.
func (e *EnrollmentServer) RenewCertificate(ctx context.Context, req *edgev1.RenewCertificateRequest) (*edgev1.RenewCertificateResponse, error) {
	resp, err := e.s.renewRay(ctx, req)
	return resp, problem.GRPCStatus(err)
}

func (s *Service) renewRay(ctx context.Context, req *edgev1.RenewCertificateRequest) (*edgev1.RenewCertificateResponse, error) {
	var actorID string
	fail := func(reason string, err error) error {
		actor := auditRef{Type: "ray", ID: "unknown"}
		if actorID != "" {
			actor.ID = actorID
		}
		s.auditSystem(ctx, auditEvent{action: "certificate_failure", outcome: "failure", actor: actor,
			clientIP: req.GetClientIp(), requestID: req.GetRequestId(), details: map[string]any{"reason": reason, "operation": "ray_renew"}})
		return err
	}
	leaf, id, err := s.verifyComponentChain(ctx, req.GetClientCertificateChain(), mtls.RoleRay, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return nil, fail("invalid_client_certificate", err)
	}
	actorID = id.Name
	subject, err := s.checkNewest(ctx, nil, mtls.RoleRay, id.Name, leaf)
	if err != nil {
		return nil, fail(reasonOf(err), err)
	}
	csr, csrKey, err := parseP256CSR(req.GetCsrPem())
	if err != nil {
		return nil, fail("invalid_csr", err)
	}
	if err := validateCredentialKey(req.GetCredentialPublicKey()); err != nil {
		return nil, fail("invalid_credential_key", err)
	}
	leafKey, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !verifyProof(leafKey, proofLabelRenew, req.GetCredentialPublicKey(), csr.Raw, leaf.SerialNumber.Bytes(), req.GetCredentialKeyProof()) {
		return nil, fail("invalid_credential_key_proof", errBadProof())
	}

	ca, err := s.ensureCA(ctx)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := s.checkNewest(ctx, tx, mtls.RoleRay, id.Name, leaf); err != nil {
		return nil, fail(reasonOf(err), err)
	}
	cert, err := s.issueLeaf(ctx, leafRequest{id: id, pub: csrKey, lifetime: s.cfg.RayCertLifetime, usages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, ca: ca})
	if err != nil {
		return nil, err
	}
	if err := supersede(ctx, tx, subject, s.now()); err != nil {
		return nil, err
	}
	if err := insertIssued(ctx, tx, subject, cert, req.GetCredentialPublicKey()); err != nil {
		return nil, err
	}
	if req.GetVersion() != "" {
		if _, err := tx.Exec(ctx, `UPDATE ca_subjects SET version = $2, updated_at = $3 WHERE id = $1`, subject, truncate(req.GetVersion(), 64), s.now()); err != nil {
			return nil, err
		}
	}
	if s.observe != nil {
		c, err := observedRay(ctx, tx, subject, serialHex(cert.SerialNumber), cert.NotAfter, renewAfter(cert), keyIDOf(req.GetCredentialPublicKey()))
		if err != nil {
			return nil, err
		}
		if err := s.observe.RayRenewed(ctx, tx, c); err != nil {
			return nil, fmt.Errorf("pki: ray observer: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	bundle, err := s.caBundlePEM(ctx)
	if err != nil {
		return nil, err
	}
	s.auditSystem(ctx, auditEvent{action: "certificate_renew", outcome: "success",
		actor:    auditRef{Type: "ray", ID: id.Name},
		target:   &auditRef{Type: "ray", ID: id.Name},
		clientIP: req.GetClientIp(), requestID: req.GetRequestId(),
		details: map[string]any{
			"certificate_serial": serialHex(cert.SerialNumber), "previous_serial": serialHex(leaf.SerialNumber),
			"not_after": cert.NotAfter.UTC().Format(time.RFC3339), "credential_key_id": keyIDOf(req.GetCredentialPublicKey()),
		}})
	return &edgev1.RenewCertificateResponse{
		CertificatePem: chainPEM(cert),
		CaBundlePem:    bundle,
		NotAfter:       timestamppb.New(cert.NotAfter),
		RenewAfter:     timestamppb.New(renewAfter(cert)),
	}, nil
}

// RenewDataplaneCertificate renews the calling data plane replica's own
// certificate (sections 5.13, 8.2). The identity comes only from the edge
// link peer certificate.
func (e *EnrollmentServer) RenewDataplaneCertificate(ctx context.Context, req *edgev1.RenewDataplaneCertificateRequest) (*edgev1.RenewDataplaneCertificateResponse, error) {
	resp, err := e.s.renewDataPlane(ctx, req)
	return resp, problem.GRPCStatus(err)
}

func (s *Service) renewDataPlane(ctx context.Context, req *edgev1.RenewDataplaneCertificateRequest) (*edgev1.RenewDataplaneCertificateResponse, error) {
	var actorID string
	fail := func(reason string, err error) error {
		actor := auditRef{Type: "dataplane", ID: "unknown"}
		if actorID != "" {
			actor.ID = actorID
		}
		s.auditSystem(ctx, auditEvent{action: "certificate_failure", outcome: "failure", actor: actor,
			requestID: req.GetRequestId(), details: map[string]any{"reason": reason, "operation": "dataplane_renew"}})
		return err
	}
	var chain [][]byte
	if p, ok := peer.FromContext(ctx); ok {
		if info, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			for _, c := range info.State.PeerCertificates {
				chain = append(chain, c.Raw)
			}
		}
	}
	if len(chain) == 0 {
		return nil, fail("no_peer_certificate", errCertificateRequired("The edge link presented no data plane certificate."))
	}
	leaf, id, err := s.verifyComponentChain(ctx, chain, mtls.RoleDataPlane, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, fail("invalid_peer_certificate", err)
	}
	actorID = id.Name
	if _, err := s.checkNewest(ctx, nil, mtls.RoleDataPlane, id.Name, leaf); err != nil {
		return nil, fail(reasonOf(err), err)
	}
	_, csrKey, err := parseP256CSR(req.GetCsrPem())
	if err != nil {
		return nil, fail("invalid_csr", err)
	}
	ca, err := s.ensureCA(ctx)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	subject, err := s.checkNewest(ctx, tx, mtls.RoleDataPlane, id.Name, leaf)
	if err != nil {
		return nil, fail(reasonOf(err), err)
	}
	cert, err := s.issueLeaf(ctx, dataPlaneLeaf(id, csrKey, s.cfg.ComponentCertLifetime, ca))
	if err != nil {
		return nil, err
	}
	if err := supersede(ctx, tx, subject, s.now()); err != nil {
		return nil, err
	}
	if err := insertIssued(ctx, tx, subject, cert, nil); err != nil {
		return nil, err
	}
	if req.GetVersion() != "" {
		if _, err := tx.Exec(ctx, `UPDATE ca_subjects SET version = $2, updated_at = $3 WHERE id = $1`, subject, truncate(req.GetVersion(), 64), s.now()); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	// The edge links of the replica still carry the superseded certificate:
	// a new revision makes the edge link check replace them at once
	// (ADR-0052).
	// The replica may cancel right after the commit; the revision must
	// still be published.
	s.changed(context.WithoutCancel(ctx), "data plane certificate renewed")
	bundle, err := s.caBundlePEM(ctx)
	if err != nil {
		return nil, err
	}
	s.auditSystem(ctx, auditEvent{action: "certificate_renew", outcome: "success",
		actor: auditRef{Type: "dataplane", ID: id.Name}, target: &auditRef{Type: "dataplane", ID: subject.String(), Name: id.Name},
		requestID: req.GetRequestId(),
		details: map[string]any{"certificate_serial": serialHex(cert.SerialNumber), "previous_serial": serialHex(leaf.SerialNumber),
			"not_after": cert.NotAfter.UTC().Format(time.RFC3339)}})
	return &edgev1.RenewDataplaneCertificateResponse{
		CertificatePem: chainPEM(cert),
		CaBundlePem:    bundle,
		NotAfter:       timestamppb.New(cert.NotAfter),
		RenewAfter:     timestamppb.New(renewAfter(cert)),
	}, nil
}

// dataPlaneLeaf is a data plane certificate: TLS server on the edge link
// and the peer relay, TLS client on the peer relay (sections 5.4, 6.2).
func dataPlaneLeaf(id mtls.ID, pub *ecdsa.PublicKey, lifetime time.Duration, ca *authority) leafRequest {
	return leafRequest{id: id, pub: pub, lifetime: lifetime, ca: ca,
		usages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
}

// verifyComponentChain verifies a DER chain (leaf first) against the
// component CA for usage and requires role. Revocation and newest checks
// follow in checkNewest.
func (s *Service) verifyComponentChain(ctx context.Context, ders [][]byte, role mtls.Role, usage x509.ExtKeyUsage) (*x509.Certificate, mtls.ID, error) {
	if len(ders) == 0 || len(ders) > 4 {
		return nil, mtls.ID{}, errCertificateRequired("No valid client certificate was presented.")
	}
	chain := make([]*x509.Certificate, 0, len(ders))
	for _, d := range ders {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			return nil, mtls.ID{}, errCertificateRequired("The client certificate cannot be parsed.")
		}
		chain = append(chain, c)
	}
	pool, err := s.ComponentCAPool(ctx)
	if err != nil {
		return nil, mtls.ID{}, err
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{usage}, CurrentTime: s.now()}); err != nil {
		return nil, mtls.ID{}, errCertificateRequired("The client certificate is not valid.")
	}
	id, err := mtls.IDFromCert(chain[0])
	if err != nil || id.Role != role {
		return nil, mtls.ID{}, errCertificateRequired("The client certificate does not carry the expected identity.")
	}
	return chain[0], id, nil
}

type reasonError struct {
	reason string
	err    error
}

func (r *reasonError) Error() string { return r.err.Error() }
func (r *reasonError) Unwrap() error { return r.err }

func reasonOf(err error) string {
	var r *reasonError
	if errors.As(err, &r) {
		return r.reason
	}
	return "internal"
}

// checkNewest returns the subject ID when leaf is the newest, unrevoked
// certificate of the subject (role, name). With tx it locks the rows.
func (s *Service) checkNewest(ctx context.Context, tx pgx.Tx, role mtls.Role, name string, leaf *x509.Certificate) (uuid.UUID, error) {
	q := `SELECT s.id, s.revoked_at IS NOT NULL, c.serial
		FROM ca_subjects s LEFT JOIN ca_issued_certificates c ON c.subject_id = s.id AND c.superseded_at IS NULL
		WHERE s.role = $1 AND s.name = $2 AND s.deleted_at IS NULL`
	var row pgx.Row
	if tx != nil {
		row = tx.QueryRow(ctx, q+` FOR UPDATE OF s`, string(role), name)
	} else {
		row = s.db.QueryRow(ctx, q, string(role), name)
	}
	var (
		id      uuid.UUID
		revoked bool
		newest  *string
	)
	if err := row.Scan(&id, &revoked, &newest); errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, &reasonError{"unknown_subject", errRevoked()}
	} else if err != nil {
		return uuid.Nil, err
	}
	if revoked {
		return uuid.Nil, &reasonError{"revoked", errRevoked()}
	}
	if newest == nil || *newest != serialHex(leaf.SerialNumber) {
		return uuid.Nil, &reasonError{"certificate_superseded", errNotNewest()}
	}
	return id, nil
}

func supersede(ctx context.Context, tx pgx.Tx, subject uuid.UUID, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE ca_issued_certificates SET superseded_at = $2 WHERE subject_id = $1 AND superseded_at IS NULL`, subject, at)
	return err
}

func insertIssued(ctx context.Context, tx pgx.Tx, subject uuid.UUID, cert *x509.Certificate, credKey []byte) error {
	var keyID *string
	if credKey != nil {
		k := keyIDOf(credKey)
		keyID = &k
	}
	_, err := tx.Exec(ctx, `INSERT INTO ca_issued_certificates (serial, subject_id, certificate, not_before, not_after, credential_public_key, credential_key_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		serialHex(cert.SerialNumber), subject, cert.Raw, cert.NotBefore, cert.NotAfter, credKey, keyID)
	return err
}

// validateCredentialKey checks a 65-byte uncompressed P-256 point.
func validateCredentialKey(b []byte) error {
	if len(b) != 65 || b[0] != 0x04 {
		return errBadCredentialKey("credential_public_key must be a 65-byte uncompressed P-256 point.")
	}
	if _, err := ecdh.P256().NewPublicKey(b); err != nil {
		return errBadCredentialKey("credential_public_key is not a point on P-256.")
	}
	return nil
}

// proofDigest is SHA-256 over label || 0x00 || credential key || SHA-256(CSR
// DER) || serial (renew only) (IF-4 credential_key_proof).
func proofDigest(label string, credKey, csrDER, serial []byte) []byte {
	csrSum := sha256.Sum256(csrDER)
	h := sha256.New()
	h.Write([]byte(label))
	h.Write([]byte{0})
	h.Write(credKey)
	h.Write(csrSum[:])
	h.Write(serial)
	return h.Sum(nil)
}

func verifyProof(pub *ecdsa.PublicKey, label string, credKey, csrDER, serial, sig []byte) bool {
	if pub == nil || len(sig) == 0 || len(sig) > 128 {
		return false
	}
	return ecdsa.VerifyASN1(pub, proofDigest(label, credKey, csrDER, serial), sig)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
