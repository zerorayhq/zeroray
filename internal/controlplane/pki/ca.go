package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// authority is the current component CA: its certificate and the token key
// that signs with it.
type authority struct {
	cert   *x509.Certificate
	signer crypto.Signer
	label  string
}

// ensureCA returns the current component CA, creating it inside the token on
// first use. Creation is serialized across replicas with an advisory lock.
func (s *Service) ensureCA(ctx context.Context) (*authority, error) {
	if ca, err := s.currentCA(ctx); err == nil {
		return ca, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCA); err != nil {
		return nil, err
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM ca_state WHERE kind = 'component_ca' AND destroyed_at IS NULL AND not_after > $1`, s.now()).Scan(&n); err != nil {
		return nil, err
	}
	var created *createdKey
	if n == 0 {
		if created, err = s.createCA(ctx, tx, s.now().UTC().Truncate(time.Second), false, nil, false); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		s.discard(ctx, created)
		return nil, err
	}
	if created != nil {
		s.auditSystem(ctx, created.event)
	}
	return s.currentCA(ctx)
}

// createCA creates a component CA root in the token that signs from
// signFrom: at once for the first root, after the publish window for a
// rotation (ADR-0047). previous is the root that is current when a rotation
// creates this one (nil for the first root), which its RootRotation messages
// name (ADR-0094).
func (s *Service) createCA(ctx context.Context, tx pgx.Tx, signFrom time.Time, rotation bool, previous *uuid.UUID, emergency bool) (*createdKey, error) {
	id, err := newID()
	if err != nil {
		return nil, err
	}
	label := "zeroray-component-ca-" + id.String()
	key, err := s.keys.Generate(ctx, label, AlgECDSAP256)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC().Truncate(time.Second)
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski := subjectKeyID(key.Public())
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"ZeroRay"}, CommonName: "ZeroRay component CA " + id.String()[:8]},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(s.cfg.CALifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		_ = s.keys.Destroy(ctx, label)
		return nil, fmt.Errorf("pki: self-sign component CA: %w", err)
	}
	if signFrom.Before(tmpl.NotBefore) {
		signFrom = tmpl.NotBefore
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ca_state (id, kind, key_label, key_id, certificate, not_before, not_after, sign_from, previous_id, emergency)
		VALUES ($1, 'component_ca', $2, $3, $4, $5, $6, $7, $8, $9)`,
		id, label, hex.EncodeToString(ski), der, tmpl.NotBefore, tmpl.NotAfter, signFrom, previous, emergency); err != nil {
		_ = s.keys.Destroy(ctx, label)
		return nil, err
	}
	s.log.InfoContext(ctx, "created component CA", "key_label", label, "not_after", tmpl.NotAfter, "sign_from", signFrom)
	details := map[string]any{"key": "component_ca", "new_root_certificate": base64.RawURLEncoding.EncodeToString(der)}
	if rotation {
		details["phase"] = "publish"
		details["fingerprint"] = rootFingerprint(der)
		details["sign_from"] = signFrom.UTC().Format(time.RFC3339)
	}
	return &createdKey{label: label, event: auditEvent{action: "key_rotate", outcome: "success", actor: systemActor(), details: details}}, nil
}

// currentCA loads the component CA that signs now, the valid root with the
// latest sign_from that has passed, and its token key. A root published by
// a rotation is trusted before it signs (ADR-0047).
func (s *Service) currentCA(ctx context.Context) (*authority, error) {
	var (
		label string
		der   []byte
	)
	err := s.db.QueryRow(ctx, `SELECT key_label, certificate FROM ca_state
		WHERE kind = 'component_ca' AND destroyed_at IS NULL AND not_after > $1 AND sign_from <= $1
		ORDER BY sign_from DESC, created_at DESC LIMIT 1`, s.now()).Scan(&label, &der)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("pki: stored CA certificate: %w", err)
	}
	signer, err := s.keys.Signer(ctx, label)
	if err != nil {
		return nil, err
	}
	return &authority{cert: cert, signer: signer, label: label}, nil
}

// caCertificates returns every valid component CA root, newest first. A
// root rotation keeps the old root here until it expires, so peers keep
// verifying certificates it issued.
func (s *Service) caCertificates(ctx context.Context) ([]*x509.Certificate, error) {
	rows, err := s.db.Query(ctx, `SELECT certificate FROM ca_state
		WHERE kind = 'component_ca' AND destroyed_at IS NULL AND not_after > $1
		ORDER BY sign_from DESC, created_at DESC`, s.now())
	if err != nil {
		return nil, err
	}
	ders, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return nil, err
	}
	if len(ders) == 0 {
		return nil, errors.New("pki: no component CA; call Bootstrap first")
	}
	out := make([]*x509.Certificate, 0, len(ders))
	for _, d := range ders {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			return nil, fmt.Errorf("pki: stored CA certificate: %w", err)
		}
		out = append(out, c)
	}
	return out, nil
}

// ComponentCAPool returns the component CA roots as a pool, for verifying
// component peers (issue #37, gap 4).
func (s *Service) ComponentCAPool(ctx context.Context) (*x509.CertPool, error) {
	certs, err := s.caCertificates(ctx)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool, nil
}

// caBundlePEM returns the component CA roots as PEM (IF-4 ca_bundle_pem).
func (s *Service) caBundlePEM(ctx context.Context) (string, error) {
	certs, err := s.caCertificates(ctx)
	if err != nil {
		return "", err
	}
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return string(out), nil
}

// leafRequest describes a component certificate to issue.
type leafRequest struct {
	id       mtls.ID
	pub      crypto.PublicKey
	lifetime time.Duration
	usages   []x509.ExtKeyUsage
	// unknownUsages are added as extended key usages by OID (the signer's
	// document signing usage).
	unknownUsages []asn1.ObjectIdentifier
	// ca is the issuing CA when the caller loaded it already. Callers that
	// hold a transaction load it before Begin, so issuing never waits for a
	// second pool connection while the transaction holds one.
	ca *authority
}

// issueLeaf signs a leaf certificate for req with the current CA.
func (s *Service) issueLeaf(ctx context.Context, req leafRequest) (*x509.Certificate, error) {
	ca := req.ca
	if ca == nil {
		var err error
		if ca, err = s.ensureCA(ctx); err != nil {
			return nil, err
		}
	}
	if err := req.id.Validate(); err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := s.now().UTC().Truncate(time.Second)
	notAfter := now.Add(req.lifetime)
	if notAfter.After(ca.cert.NotAfter) {
		// A leaf never outlives its root; the root is rotated well before.
		notAfter = ca.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber:       serial,
		Subject:            pkix.Name{Organization: []string{"ZeroRay"}, CommonName: string(req.id.Role) + "/" + req.id.Name},
		NotBefore:          now.Add(-s.cfg.LeafBackdate),
		NotAfter:           notAfter,
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        req.usages,
		UnknownExtKeyUsage: req.unknownUsages,
		URIs:               []*url.URL{req.id.URL()},
		SubjectKeyId:       subjectKeyID(req.pub),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, req.pub, ca.signer)
	if err != nil {
		return nil, fmt.Errorf("pki: issue certificate for %s: %w", req.id, err)
	}
	return x509.ParseCertificate(der)
}

// randomSerial returns a positive 127-bit serial number, as RFC 5280 and
// the CA/Browser Forum ask (at least 64 bits of entropy, at most 20 octets).
func randomSerial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] &= 0x7f
	b[0] |= 0x40 // fixed length: never a short serial with leading zeros
	return new(big.Int).SetBytes(b), nil
}

// serialHex is the lower-case hex form used in the revocation list
// (TrustBundle.revoked_certificate_serials) and the audit log.
func serialHex(n *big.Int) string { return hex.EncodeToString(n.Bytes()) }

func subjectKeyID(pub crypto.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(der)
	return sum[:20]
}

// keyIDOf is base64url without padding of the first 16 bytes of SHA-256
// over raw public key bytes (IF-5 kid, IF-4 credential key ID).
func keyIDOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// parseP256CSR decodes a PEM CSR, checks its self-signature and that its key
// is ECDSA P-256 (section 8.2). Subject and SANs are ignored.
func parseP256CSR(csrPEM string) (*x509.CertificateRequest, *ecdsa.PublicKey, error) {
	block, rest := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(trimSpace(rest)) != 0 {
		return nil, nil, errBadCSR("csr_pem is not a single PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, nil, errBadCSR("csr_pem cannot be parsed")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, errBadCSR("csr_pem signature is invalid")
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, nil, errUnsupportedKey()
	}
	return csr, pub, nil
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\n' || b[0] == '\r' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}

func chainPEM(certs ...*x509.Certificate) string {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return string(out)
}

// renewAfter is two thirds of the lifetime (IF-4 renew_after).
func renewAfter(c *x509.Certificate) time.Time {
	return c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore) * 2 / 3)
}
