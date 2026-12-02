package pki

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// checkUpload parses an uploaded chain and key and checks them against the
// host names: the key must belong to the leaf (WS11 acceptance criteria),
// the leaf must be a server certificate that has not expired and must cover
// every host name. It returns the chain and the PKCS#8 key.
func (s *Service) checkUpload(certPEM, keyPEM *string, hosts []string) ([]*x509.Certificate, []byte, error) {
	invalid := func(code, detail string) error {
		return &problem.Error{Kind: problem.KindInvalidArgument, Type: "validation-failed", Code: code, Detail: detail}
	}
	if certPEM == nil || keyPEM == nil || *certPEM == "" || *keyPEM == "" {
		return nil, nil, invalid("upload_required", "Source upload needs certificate_pem and private_key_pem.")
	}
	chain, pkcs8, err := parseChainAndKey([]byte(*certPEM), []byte(*keyPEM))
	if err != nil {
		if errors.Is(err, errKeyMismatch) {
			return nil, nil, invalid("key_mismatch", "The private key does not belong to the leaf certificate.")
		}
		return nil, nil, invalid("invalid_pem", "certificate_pem or private_key_pem cannot be parsed.")
	}
	leaf := chain[0]
	ok := len(leaf.ExtKeyUsage) == 0
	for _, u := range leaf.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
			ok = true
		}
	}
	if !ok {
		clear(pkcs8)
		return nil, nil, invalid("not_server_certificate", "The leaf certificate is not valid for TLS server authentication.")
	}
	if !s.now().Before(leaf.NotAfter) {
		clear(pkcs8)
		return nil, nil, invalid("certificate_expired", "The leaf certificate has expired.")
	}
	if err := coversHosts(leaf, hosts); err != nil {
		clear(pkcs8)
		return nil, nil, invalid("hostname_not_covered", "The leaf certificate does not cover every host name: "+err.Error()+".")
	}
	return chain, pkcs8, nil
}

// createUpload stores an uploaded certificate (IF-1 createCertificate with
// source upload, FR-CRT-01).
func (s *Service) createUpload(ctx context.Context, name string, hosts []string, certPEM, keyPEM *string) (serverCert, error) {
	if err := validateHostnames(hosts); err != nil {
		return serverCert{}, err
	}
	chain, pkcs8, err := s.checkUpload(certPEM, keyPEM, hosts)
	if err != nil {
		return serverCert{}, err
	}
	id, err := newID()
	if err != nil {
		clear(pkcs8)
		return serverCert{}, err
	}
	sealed, err := s.seal(ctx, id, pkcs8)
	if err != nil {
		return serverCert{}, err
	}
	now := s.now()
	c, err := scanCert(s.db.QueryRow(ctx, `INSERT INTO certificates
		(id, name, source, hostnames, certificate_pem, private_key_sealed, status, not_before, not_after, last_renewed_at, created_at, updated_at)
		VALUES ($1, $2, 'upload', $3, $4, $5, 'valid', $6, $7, $8, $8, $8) RETURNING `+certColumns,
		id, name, hosts, chainPEM(chain...), sealed, chain[0].NotBefore, chain[0].NotAfter, now))
	if err != nil {
		return serverCert{}, err
	}
	s.auditCertificate(ctx, "certificate_issue", c, chain[0])
	s.changed(ctx, "server certificate uploaded")
	return c, nil
}

// replaceUpload stores a new chain and key for an uploaded certificate
// under optimistic locking (IF-1 updateCertificate with certificate_pem and
// private_key_pem). It returns false when the version changed meanwhile.
func (s *Service) replaceUpload(ctx context.Context, c serverCert, name string, hosts []string, certPEM, keyPEM *string) (serverCert, bool, error) {
	chain, pkcs8, err := s.checkUpload(certPEM, keyPEM, hosts)
	if err != nil {
		return c, true, err
	}
	sealed, err := s.seal(ctx, c.ID, pkcs8)
	if err != nil {
		return c, true, err
	}
	now := s.now()
	tag, err := s.db.Exec(ctx, `UPDATE certificates SET name = $3, hostnames = $4, certificate_pem = $5, private_key_sealed = $6,
		status = 'valid', not_before = $7, not_after = $8, last_renewed_at = $9, last_error = NULL, version = version + 1, updated_at = $9
		WHERE id = $1 AND version = $2`, c.ID, c.Version, name, hosts, chainPEM(chain...), sealed, chain[0].NotBefore, chain[0].NotAfter, now)
	if err != nil {
		return c, true, err
	}
	if tag.RowsAffected() == 0 {
		return c, false, nil
	}
	out, err := s.getCert(ctx, c.ID)
	if err != nil {
		return c, true, err
	}
	s.auditCertificate(ctx, "certificate_renew", out, chain[0])
	s.changed(ctx, "server certificate uploaded")
	return out, true, nil
}

// parseLeaf returns the first certificate of a stored PEM chain.
func parseLeaf(certPEM *string) (*x509.Certificate, error) {
	if certPEM == nil {
		return nil, errors.New("pki: no certificate")
	}
	for rest := []byte(*certPEM); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return nil, errors.New("pki: no certificate in PEM")
		}
		if b.Type == "CERTIFICATE" {
			return x509.ParseCertificate(b.Bytes)
		}
	}
}
