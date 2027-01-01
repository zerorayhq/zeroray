package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// TrustBundle implements contracts.TrustBundleSource: the component CA roots
// and the serials of revoked component and ray certificates that have
// not expired yet (section 5.14, FR-CON-05), and the signed root rotations
// for rays (ADR-0094).
func (s *Service) TrustBundle(ctx context.Context) (*edgev1.TrustBundle, error) {
	cas, err := s.caCertificates(ctx)
	if err != nil {
		return nil, err
	}
	tb := &edgev1.TrustBundle{}
	for _, c := range cas {
		tb.ComponentCaCertificates = append(tb.ComponentCaCertificates, c.Raw)
	}
	rows, err := s.db.Query(ctx, `SELECT serial FROM ca_issued_certificates
		WHERE revoked_at IS NOT NULL AND not_after > $1 ORDER BY serial`, s.now())
	if err != nil {
		return nil, err
	}
	if tb.RevokedCertificateSerials, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return nil, err
	}
	if tb.RayRootRotations, err = s.RayRootRotations(ctx); err != nil {
		return nil, err
	}
	return tb, nil
}

// RayCredentialKeys implements contracts.RayKeySource: the
// credential key of the newest valid certificate of every non-revoked
// ray of the group (ADR-0003 decision 9).
func (s *Service) RayCredentialKeys(ctx context.Context, rayGroupID string) ([]contracts.RayCredentialKey, error) {
	gid, err := uuid.Parse(rayGroupID)
	if err != nil {
		return nil, problem.New(problem.KindInvalidArgument, "ray group ID is not a UUID")
	}
	rows, err := s.db.Query(ctx, `SELECT s.name, c.credential_key_id, c.credential_public_key
		FROM ca_subjects s JOIN ca_issued_certificates c ON c.subject_id = s.id AND c.superseded_at IS NULL
		WHERE s.role = 'ray' AND s.ray_group_id = $1 AND s.revoked_at IS NULL
		  AND c.not_after > $2 AND c.credential_public_key IS NOT NULL
		ORDER BY s.name`, gid, s.now())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (contracts.RayCredentialKey, error) {
		var k contracts.RayCredentialKey
		return k, r.Scan(&k.RayID, &k.KeyID, &k.PublicKey)
	})
}

// RevokeRay revokes a ray: its unexpired certificates enter the
// revocation list, renewal is refused and its credential key is no longer
// returned (FR-CON-05; issue #37, gap 2).
func (s *Service) RevokeRay(ctx context.Context, rayID, reason string) error {
	return s.revoke(ctx, mtls.RoleRay, rayID, reason)
}

// RevokeDataPlane revokes a data plane replica by name.
func (s *Service) RevokeDataPlane(ctx context.Context, replica, reason string) error {
	return s.revoke(ctx, mtls.RoleDataPlane, replica, reason)
}

func (s *Service) revoke(ctx context.Context, role mtls.Role, name, reason string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	now := s.now()
	var (
		subject       uuid.UUID
		revokedAt     time.Time
		revokedReason string
	)
	err = tx.QueryRow(ctx, `UPDATE ca_subjects SET revoked_at = coalesce(revoked_at, $3), revoke_reason = coalesce(revoke_reason, $4), updated_at = $3
		WHERE role = $1 AND name = $2 AND deleted_at IS NULL RETURNING id, revoked_at, coalesce(revoke_reason, '')`, string(role), name, now, truncate(reason, 500)).Scan(&subject, &revokedAt, &revokedReason)
	if errors.Is(err, pgx.ErrNoRows) {
		return contracts.ErrNotFound
	}
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE ca_issued_certificates SET revoked_at = $2 WHERE subject_id = $1 AND revoked_at IS NULL AND not_after > $2`, subject, now)
	if err != nil {
		return err
	}
	if role == mtls.RoleRay && s.observe != nil {
		// A repeated revocation reports the first revocation time and reason.
		if err := s.observe.RayRevoked(ctx, tx, subject, revokedReason, revokedAt); err != nil {
			return fmt.Errorf("pki: ray observer: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		s.changed(ctx, "certificate revocation")
	}
	if role == mtls.RoleRay {
		// The signed form for rays (ADR-0094 decision 2), after the
		// revision that enforces the revocation. A failure is logged: the
		// signer job or the first replay on the revocation stream signs it.
		if _, err := s.SignedRayRevocation(ctx, name, revokedAt.UTC().Truncate(time.Second)); err != nil {
			s.log.WarnContext(ctx, "sign ray revocation", "ray_id", name, "error", err)
		}
	}
	return nil
}

// controlPlaneCert caches the control plane replica certificate.
type controlPlaneCert struct {
	mu    sync.Mutex
	certs map[string]*tls.Certificate
}

// reset drops the cached certificates, so the next call issues from the
// current root (after an emergency rotation or a retirement, ADR-0047).
func (c *controlPlaneCert) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.certs = nil
}

// ControlPlaneCertificate returns the TLS certificate of control plane
// replica, spiffe://zeroray/controlplane/<replica>, for the edge link and
// the join connection (issue #37, gap 4). The key is generated in memory
// and never stored: a replica gets a new certificate after a restart, and a
// cached one is replaced at two thirds of its 7-day lifetime.
func (s *Service) ControlPlaneCertificate(ctx context.Context, replica string) (*tls.Certificate, error) {
	id := mtls.ID{Role: mtls.RoleControlPlane, Name: replica}
	if err := id.Validate(); err != nil {
		return nil, err
	}
	s.cpCerts.mu.Lock()
	defer s.cpCerts.mu.Unlock()
	if s.cpCerts.certs == nil {
		s.cpCerts.certs = map[string]*tls.Certificate{}
	}
	if c := s.cpCerts.certs[replica]; c != nil && s.now().Before(renewAfter(c.Leaf)) {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leaf, err := s.issueLeaf(ctx, leafRequest{id: id, pub: &key.PublicKey, lifetime: s.cfg.ComponentCertLifetime,
		usages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}})
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
	s.cpCerts.certs[replica] = c
	return c, nil
}

var (
	_ contracts.TrustBundleSource = (*Service)(nil)
	_ contracts.RayKeySource      = (*Service)(nil)
)
