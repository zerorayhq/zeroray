package pki

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// EnrolledRay describes a ray and its newest certificate after
// enrollment or renewal (issue #93).
type EnrolledRay struct {
	// ID is the ray ID, also the name in its SPIFFE identity
	// spiffe://zeroray/ray/<id> and the ca_subjects row ID.
	ID         uuid.UUID
	RayGroupID uuid.UUID
	// Hostname and Version are what the ray reported, truncated to 253
	// and 64 bytes.
	Hostname string
	Version  string
	// CertificateSerial is the newest certificate's serial in lower-case hex.
	CertificateSerial string
	NotAfter          time.Time
	RenewAfter        time.Time
	// CredentialKeyID identifies the ray credential public key of the
	// newest certificate (IF-4).
	CredentialKeyID string
	// EnrolledAt is when the ray first enrolled.
	EnrolledAt time.Time
}

// RayObserver learns about ray enrollment, renewal and
// revocation inside the PKI transaction, so another workstream can keep its
// own ray records in step (issue #93; WS1 records the rays
// table). Each method runs with the transaction that also writes the PKI
// rows: an error rolls the whole operation back, and the caller gets that
// error. Implementations must use tx for their database work and not take
// another pool connection while tx is open.
type RayObserver interface {
	RayEnrolled(ctx context.Context, tx pgx.Tx, c EnrolledRay) error
	RayRenewed(ctx context.Context, tx pgx.Tx, c EnrolledRay) error
	// RayRevoked runs for every RevokeRay call that finds the
	// ray; a repeated call reports the first revocation time and
	// reason.
	RayRevoked(ctx context.Context, tx pgx.Tx, rayID uuid.UUID, reason string, at time.Time) error
}

// observedRay reads the ray fields of subject inside tx for the
// observer, together with the certificate just issued.
// ray_group_id is always set for ray subjects.
func observedRay(ctx context.Context, tx pgx.Tx, subject uuid.UUID, serial string, notAfter, renewAt time.Time, credKeyID string) (EnrolledRay, error) {
	c := EnrolledRay{ID: subject, CertificateSerial: serial, NotAfter: notAfter, RenewAfter: renewAt, CredentialKeyID: credKeyID}
	err := tx.QueryRow(ctx, `SELECT ray_group_id, coalesce(hostname, ''), coalesce(version, ''), created_at FROM ca_subjects WHERE id = $1`, subject).
		Scan(&c.RayGroupID, &c.Hostname, &c.Version, &c.EnrolledAt)
	return c, err
}
