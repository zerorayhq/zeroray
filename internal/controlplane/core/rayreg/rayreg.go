// Package rayreg records rays in WS1's rays table from
// WS11's enrollment, renewal and revocation transactions (issue #94,
// FR-CON-02, FR-CON-05). WS11 calls it inside its own transaction, so a
// failure here rolls the enrollment back, and an enrolled ray always
// reaches the edge configuration with the revision committed alongside.
package rayreg

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// Certificate is one enrolled or renewed ray certificate.
type Certificate struct {
	RayID      string
	RayGroupID string
	Hostname   string
	Version    string
	Serial     string
	NotAfter   time.Time
	RenewAfter time.Time
	EnrolledAt time.Time
}

// Recorder writes the rays table. Its methods take the caller's
// transaction.
type Recorder struct{}

// maxName is the length limit of rays.name.
const maxName = 100

// Enrolled inserts the ray and bumps the configuration revision, so
// configdist sends it to the data planes (FR-CON-02).
func (Recorder) Enrolled(ctx context.Context, q store.Querier, c Certificate) error {
	if err := insert(ctx, q, c); err != nil {
		return err
	}
	_, err := store.BumpRevision(ctx, q, "ray enrolled")
	return err
}

// Renewed writes the new certificate. The edge configuration carries no
// certificate data, so the revision stays. A ray without a row was
// deleted by an administrator, or enrolled before rays were recorded
// and never reached the edge configuration; its renewal fails, which rolls
// the renewal back, rather than bringing it back as active (FR-CON-05,
// default deny).
func (Recorder) Renewed(ctx context.Context, q store.Querier, c Certificate) error {
	err := store.RenewRayCertificate(ctx, q, c.RayID, c.Serial, c.NotAfter, c.RenewAfter, c.Version)
	if errors.Is(err, store.ErrNotFound) {
		// A client-safe kind, so the ray learns that it must enroll
		// again instead of retrying an internal error.
		return problem.Wrap(fmt.Errorf("rayreg: ray %s is not recorded: %w", c.RayID, err),
			problem.KindPermissionDenied, "The ray is not registered; enroll it again.")
	}
	return err
}

// Revoked marks the ray revoked and bumps the revision when that
// changed it (FR-CON-05). The Admin API revoke action and the delete of a
// ray with a certificate both mark and audit the row in their own
// transaction before they revoke the certificates and grants, so there this
// is a no-op, as for a ray without a row. A revocation that reaches
// WS11 another way changes the row here without an admin audit entry or a
// grant revocation; that path does not exist in M1.
func (Recorder) Revoked(ctx context.Context, q store.Querier, rayID, reason string, at time.Time) error {
	changed, err := store.MarkRayRevoked(ctx, q, rayID, reason, at.UTC())
	if err != nil || !changed {
		return err
	}
	_, err = store.BumpRevision(ctx, q, "ray revoked")
	return err
}

func insert(ctx context.Context, q store.Querier, c Certificate) error {
	enrolled := c.EnrolledAt.UTC()
	if c.EnrolledAt.IsZero() {
		enrolled = time.Now().UTC()
	}
	notAfter, renewAfter := c.NotAfter.UTC(), c.RenewAfter.UTC()
	_, err := store.InsertRay(ctx, q, store.Ray{
		ID: c.RayID, RayGroupID: c.RayGroupID, Name: name(c),
		Hostname: optional(c.Hostname), SoftwareVersion: optional(c.Version), AdminState: store.RayActive,
		CertificateSerial: optional(c.Serial), CertificateNotAfter: &notAfter, CertificateRenewAfter: &renewAfter,
		EnrolledAt: &enrolled,
	})
	return err
}

// name is the initial display name: the reported hostname, or a name
// derived from the ID. Administrators can rename the ray later.
func name(c Certificate) string {
	n := c.Hostname
	if n == "" {
		id := c.RayID
		if len(id) > 8 {
			id = id[:8]
		}
		return "ray-" + id
	}
	if utf8.RuneCountInString(n) > maxName {
		n = string([]rune(n)[:maxName])
	}
	return n
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
