package pki

import (
	"context"
	"crypto/x509"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// DataPlaneLinkState says what the control plane does with an established
// edge link, judged by the data plane certificate the replica presented when
// the link came up (issues #128 and #130, section 8.2, section 8.4).
type DataPlaneLinkState int

const (
	// LinkCurrent: the peer certificate is the newest unexpired certificate
	// of a replica that is not revoked. Keep the link.
	LinkCurrent DataPlaneLinkState = iota
	// LinkSuperseded: the certificate is still valid, but the replica holds
	// a newer one (it renewed over this or another link). Dial a new link,
	// which presents the newest certificate, then close this one. A renewal
	// over this link would be refused, because only the newest certificate
	// may renew.
	LinkSuperseded
	// LinkRevoked: the replica or this certificate is revoked. Close the
	// link now.
	LinkRevoked
	// LinkInvalid: the certificate has expired, does not chain to a live
	// component CA root, is not a data plane certificate, or names an
	// unknown replica. Close the link now.
	LinkInvalid
	// LinkUnknown: the state could not be determined (for example, the
	// database is down). It always comes with a non-nil error; keep the
	// link and check again later (NFR-HA-02).
	LinkUnknown
)

func (s DataPlaneLinkState) String() string {
	switch s {
	case LinkCurrent:
		return "current"
	case LinkSuperseded:
		return "superseded"
	case LinkRevoked:
		return "revoked"
	case LinkInvalid:
		return "invalid"
	default:
		return "unknown"
	}
}

// DataPlaneLinkState checks the certificate chain a data plane replica
// presented on an edge link (leaf first, DER) against the issued
// certificates. The edge link calls it whenever the configuration revision
// changes and at least once a minute, and acts on the state (ADR-0052). A
// data plane renewal, a revocation and a component CA root retirement each
// publish a revision. On an error the state is LinkUnknown: the caller
// keeps the link and checks again later.
func (s *Service) DataPlaneLinkState(ctx context.Context, chain [][]byte) (DataPlaneLinkState, error) {
	leaf, id, err := s.verifyComponentChain(ctx, chain, mtls.RoleDataPlane, x509.ExtKeyUsageServerAuth)
	if err != nil {
		var pe *problem.Error
		if errors.As(err, &pe) && pe.Code == "certificate_required" {
			return LinkInvalid, nil
		}
		return LinkUnknown, err
	}
	var (
		subjectRevoked bool
		certRevoked    *bool
		newest         *string
	)
	err = s.db.QueryRow(ctx, `SELECT s.revoked_at IS NOT NULL,
			(SELECT c.revoked_at IS NOT NULL FROM ca_issued_certificates c WHERE c.subject_id = s.id AND c.serial = $3),
			(SELECT c.serial FROM ca_issued_certificates c WHERE c.subject_id = s.id AND c.superseded_at IS NULL)
		FROM ca_subjects s WHERE s.role = $1 AND s.name = $2 AND s.deleted_at IS NULL`,
		string(mtls.RoleDataPlane), id.Name, serialHex(leaf.SerialNumber)).Scan(&subjectRevoked, &certRevoked, &newest)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return LinkInvalid, nil
	case err != nil:
		return LinkUnknown, err
	case subjectRevoked || (certRevoked != nil && *certRevoked):
		return LinkRevoked, nil
	case certRevoked == nil:
		// Signed by the component CA but never recorded for this replica.
		return LinkInvalid, nil
	case newest == nil || *newest != serialHex(leaf.SerialNumber):
		return LinkSuperseded, nil
	}
	return LinkCurrent, nil
}
