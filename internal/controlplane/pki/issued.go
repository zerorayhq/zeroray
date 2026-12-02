package pki

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/contracts"
)

var _ contracts.IssuedCertificateLookup = (*Service)(nil)

// LookupIssuedCertificate implements contracts.IssuedCertificateLookup
// (ADR-0050, FR-ACC-06): it returns the ray or data plane certificate
// the internal CA issued with serial, including certificates a renewal
// superseded, revoked and expired ones, so WS1 can verify an SSH host key
// report signed shortly before a renewal and apply its own validity and
// revocation checks. serial is in the contract's form (lower-case hex of the
// big-endian bytes, hostkey.SerialHex); any other spelling, and an unknown
// serial, give contracts.ErrCertificateNotFound.
//
// RevokedAt is the certificate's revocation time or, when the subject was
// revoked after the certificate expired, the subject's. SupersededAt is the
// time the next certificate was issued to the same subject.
func (s *Service) LookupIssuedCertificate(ctx context.Context, serial string) (contracts.IssuedCertificate, error) {
	if !canonicalSerial(serial) {
		return contracts.IssuedCertificate{}, contracts.ErrCertificateNotFound
	}
	var (
		out        contracts.IssuedCertificate
		der        []byte
		revoked    *time.Time
		superseded *time.Time
	)
	err := s.db.QueryRow(ctx, `SELECT c.serial, s.role, s.name, c.certificate,
			coalesce(c.revoked_at, s.revoked_at), c.superseded_at
		FROM ca_issued_certificates c JOIN ca_subjects s ON s.id = c.subject_id
		WHERE c.serial = $1`, serial).Scan(&out.Serial, &out.Role, &out.SubjectID, &der, &revoked, &superseded)
	if errors.Is(err, pgx.ErrNoRows) {
		return contracts.IssuedCertificate{}, contracts.ErrCertificateNotFound
	}
	if err != nil {
		return contracts.IssuedCertificate{}, fmt.Errorf("pki: look up issued certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return contracts.IssuedCertificate{}, fmt.Errorf("pki: parse issued certificate %s: %w", serial, err)
	}
	out.Certificate = cert
	out.RevokedAt = utcPtr(revoked)
	out.SupersededAt = utcPtr(superseded)
	return out, nil
}

// canonicalSerial reports whether s is a serial in the form serialHex
// writes: non-empty lower-case hex, two digits per byte, no leading zero
// byte.
func canonicalSerial(s string) bool {
	if s == "" || len(s)%2 != 0 || len(s) > 40 || s[:2] == "00" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}
