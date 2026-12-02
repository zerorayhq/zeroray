package main

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/rayreg"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
)

// rayObserver records WS11's ray enrollments, renewals and
// revocations in WS1's rays table, inside the PKI transaction
// (issues #93 and #94).
type rayObserver struct{ r rayreg.Recorder }

var _ pki.RayObserver = rayObserver{}

func (o rayObserver) RayEnrolled(ctx context.Context, tx pgx.Tx, c pki.EnrolledRay) error {
	return o.r.Enrolled(ctx, tx, certificate(c))
}

func (o rayObserver) RayRenewed(ctx context.Context, tx pgx.Tx, c pki.EnrolledRay) error {
	return o.r.Renewed(ctx, tx, certificate(c))
}

func (o rayObserver) RayRevoked(ctx context.Context, tx pgx.Tx, id uuid.UUID, reason string, at time.Time) error {
	return o.r.Revoked(ctx, tx, id.String(), reason, at)
}

func certificate(c pki.EnrolledRay) rayreg.Certificate {
	group := ""
	if c.RayGroupID != uuid.Nil {
		group = c.RayGroupID.String()
	}
	return rayreg.Certificate{
		RayID: c.ID.String(), RayGroupID: group, Hostname: c.Hostname, Version: c.Version,
		Serial: c.CertificateSerial, NotAfter: c.NotAfter, RenewAfter: c.RenewAfter, EnrolledAt: c.EnrolledAt,
	}
}
