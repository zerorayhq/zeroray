package pki

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	enrollapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/enroll"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

var replicaPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ControlPlaneIDPrefix is the role prefix by which data planes pin control
// plane replicas (IF-4 controlplane_id_prefix).
const ControlPlaneIDPrefix = "spiffe://zeroray/controlplane/"

// Join admits a data plane replica with a reusable token of kind dataplane
// (section 5.13, IF-4 joinDataPlane) and issues its 7-day certificate with
// the identity spiffe://zeroray/dataplane/<replica>. WS1's edge link
// dialer receives the request on the join connection (ADR-0003 decision 3)
// and hands it here (issue #37, gap 3). Errors are problem errors with the
// IF-4 types: 400, 401, 409, 422 and 429.
func (s *Service) Join(ctx context.Context, req enrollapi.JoinRequest, clientIP string) (enrollapi.JoinResponse, error) {
	limitKey := "join/" + clientIP
	counted := false
	fail := func(reason string, tok *enrollmentToken, err error) (enrollapi.JoinResponse, error) {
		if !counted && reason != "invalid_client_ip" {
			s.limiter.fail(limitKey)
		}
		ev := auditEvent{action: "dataplane_join", outcome: "failure", actor: auditRef{Type: "dataplane", ID: "unknown", Name: truncate(req.Replica, 256)},
			clientIP: clientIP, details: map[string]any{"reason": reason}}
		if tok != nil {
			ev.details["enrollment_token_id"] = tok.ID.String()
		}
		s.auditSystem(ctx, ev)
		return enrollapi.JoinResponse{}, err
	}
	if _, err := netip.ParseAddr(clientIP); err != nil {
		return fail("invalid_client_ip", nil, errInvalidClientIP())
	}
	if ok, ref := s.limiter.take(limitKey); !ok {
		counted = true
		if ref.lockStart {
			s.auditLockout(ctx, "join", clientIP, "", ref)
		}
		return fail("rate_limited", nil, errRateLimited())
	}
	if _, err := s.checkToken(ctx, nil, req.Token, TokenKindDataPlane); err != nil {
		var rej *tokenRejection
		if errors.As(err, &rej) {
			return fail("token_"+rej.reason, rej.token, errInvalidToken())
		}
		return enrollapi.JoinResponse{}, err
	}
	if !replicaPattern.MatchString(req.Replica) {
		return fail("invalid_replica", nil, errBadRequest("invalid_replica", "replica must match ^[a-z0-9][a-z0-9-]{0,62}$."))
	}
	_, csrKey, err := parseP256CSR(req.CsrPem)
	if err != nil {
		return fail("invalid_csr", nil, err)
	}

	ca, err := s.ensureCA(ctx)
	if err != nil {
		return enrollapi.JoinResponse{}, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return enrollapi.JoinResponse{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tok, err := s.checkToken(ctx, tx, req.Token, TokenKindDataPlane)
	if err != nil {
		var rej *tokenRejection
		if errors.As(err, &rej) {
			return fail("token_"+rej.reason, rej.token, errInvalidToken())
		}
		return enrollapi.JoinResponse{}, err
	}
	now := s.now()
	var (
		subject   uuid.UUID
		revokedAt *time.Time
		active    bool
	)
	err = tx.QueryRow(ctx, `SELECT s.id, s.revoked_at,
			EXISTS (SELECT 1 FROM ca_issued_certificates c WHERE c.subject_id = s.id AND c.superseded_at IS NULL AND c.not_after > $2)
		FROM ca_subjects s WHERE s.role = 'dataplane' AND s.name = $1 AND s.deleted_at IS NULL FOR UPDATE`, req.Replica, now).Scan(&subject, &revokedAt, &active)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if subject, err = newID(); err != nil {
			return enrollapi.JoinResponse{}, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ca_subjects (id, role, name, version, joined_at, join_token_id, created_at, updated_at)
			VALUES ($1, 'dataplane', $2, $3, $4, $5, $4, $4)`,
			subject, req.Replica, truncate(req.Version, 64), now, tok.ID); err != nil {
			// A concurrent join with another token created the replica
			// first; it holds the active certificate now.
			if pgErr := (*pgconn.PgError)(nil); errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return fail("replica_exists", &tok, errReplicaExists())
			}
			return enrollapi.JoinResponse{}, err
		}
	case err != nil:
		return enrollapi.JoinResponse{}, err
	case active && revokedAt == nil:
		return fail("replica_exists", &tok, errReplicaExists())
	case revokedAt != nil:
		// A revoked replica name joins again only after an administrator
		// deleted its record, whatever the token (ADR-0049 decision 5,
		// replacing ADR-0014 decision 4).
		return fail("replica_revoked", &tok, errReplicaRevoked())
	default:
		// A replica whose certificate expired joins again; its older
		// certificates stay superseded.
		if _, err := tx.Exec(ctx, `UPDATE ca_subjects SET version = $2, joined_at = $3, join_token_id = $4, updated_at = $3 WHERE id = $1`,
			subject, truncate(req.Version, 64), now, tok.ID); err != nil {
			return enrollapi.JoinResponse{}, err
		}
		if err := supersede(ctx, tx, subject, now); err != nil {
			return enrollapi.JoinResponse{}, err
		}
	}
	id := mtls.ID{Role: mtls.RoleDataPlane, Name: req.Replica}
	cert, err := s.issueLeaf(ctx, dataPlaneLeaf(id, csrKey, s.cfg.ComponentCertLifetime, ca))
	if err != nil {
		return enrollapi.JoinResponse{}, err
	}
	if err := insertIssued(ctx, tx, subject, cert, nil); err != nil {
		return enrollapi.JoinResponse{}, err
	}
	if err := recordJoin(ctx, tx, tok.ID, subject, now); err != nil {
		return fail("token_revoked", &tok, errInvalidToken())
	}
	if err := tx.Commit(ctx); err != nil {
		return enrollapi.JoinResponse{}, err
	}
	bundle, err := s.caBundlePEM(ctx)
	if err != nil {
		return enrollapi.JoinResponse{}, err
	}
	s.auditSystem(ctx, auditEvent{action: "dataplane_join", outcome: "success",
		actor:  auditRef{Type: "dataplane", ID: req.Replica},
		target: &auditRef{Type: "dataplane", ID: subject.String(), Name: req.Replica}, clientIP: clientIP,
		details: map[string]any{"certificate_serial": serialHex(cert.SerialNumber), "not_after": cert.NotAfter.UTC().Format(time.RFC3339),
			"version": req.Version, "enrollment_token_id": tok.ID.String()}})
	return enrollapi.JoinResponse{
		DataplaneId:          subject,
		SpiffeId:             id.String(),
		CertificatePem:       chainPEM(cert),
		CaBundlePem:          bundle,
		ControlplaneIdPrefix: ControlPlaneIDPrefix,
		NotAfter:             cert.NotAfter,
		RenewAfter:           renewAfter(cert),
	}, nil
}

// auditLockout records system.lockout (IF-8, audit-cef-mapping.md
// section 3) when the control plane's per-IP limiter starts refusing a
// client of /join or of /enroll (relayed by the data plane): once per
// endpoint, client IP and lockoutWindow, with the client IP as source and
// as the external actor. The replica name or hostname in the request is
// not authenticated, so it does not name the actor. attempts is the failed
// attempts of the client at the endpoint in the window, this refusal
// included.
//
// Each plane audits only its own refusals (ADR-0014): the data plane's
// bucket for /enroll is far looser than this one, so with the defaults a
// lockout of /enroll is recorded here; an attacker fast enough to exhaust
// the data plane's bucket too gets one event from each (component
// dataplane and controlplane) per window.
func (s *Service) auditLockout(ctx context.Context, endpoint, clientIP, requestID string, r refusal) {
	ip := netip.MustParseAddr(clientIP).Unmap().String()
	s.auditSystem(ctx, auditEvent{action: "lockout", outcome: "failure",
		actor: auditRef{Type: "external", ID: ip, Name: "unauthenticated"}, clientIP: clientIP, requestID: requestID,
		details: map[string]any{"endpoint": endpoint, "retry_after_s": r.retryAfter, "attempts": r.failures}})
	s.log.WarnContext(ctx, "rate limit lockout", "endpoint", endpoint, "client_ip", ip, "attempts", r.failures)
}
