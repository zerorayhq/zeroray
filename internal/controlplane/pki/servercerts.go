package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// Server certificate sources (FR-CRT-01).
const (
	SourceSelfSigned       = "self_signed"
	SourceKubernetesSecret = "kubernetes_secret" // #nosec G101 -- a source name, not a credential.
	SourceUpload           = "upload"
	SourceACME             = "acme"

	// ExpiringWithin marks a certificate as expiring (and raises a dashboard
	// issue through WS10) 14 days before expiry (WS11 acceptance criteria).
	ExpiringWithin = 14 * 24 * time.Hour
	// SelfSignedLifetime is the lifetime of a self-signed server
	// certificate; it is renewed at two thirds.
	SelfSignedLifetime = 90 * 24 * time.Hour
)

// serverCert is a row of certificates.
type serverCert struct {
	ID            uuid.UUID
	Name          string
	Source        string
	Hostnames     []string
	SecretRef     *string
	CertPEM       *string
	KeySealed     []byte
	Status        string
	NotBefore     *time.Time
	NotAfter      *time.Time
	LastRenewedAt *time.Time
	LastError     *string
	Version       int64
	CreatedAt     time.Time
	UpdatedAt     time.Time
	// ACME is the raw acme column (acmeSettings) of source acme.
	ACME []byte
	// ACME scheduling state (migration 0020, ADR-0045).
	ACMERenewRequested *time.Time
	ACMENextAttempt    *time.Time
	ACMELease          *time.Time
	ACMEFailures       int
}

const certColumns = `id, name, source, hostnames, secret_ref, certificate_pem, private_key_sealed, status,
	not_before, not_after, last_renewed_at, last_error, version, created_at, updated_at,
	acme, acme_renew_requested_at, acme_next_attempt_at, acme_lease_until, acme_failures`

func scanCert(row pgx.Row) (serverCert, error) {
	var c serverCert
	err := row.Scan(&c.ID, &c.Name, &c.Source, &c.Hostnames, &c.SecretRef, &c.CertPEM, &c.KeySealed, &c.Status,
		&c.NotBefore, &c.NotAfter, &c.LastRenewedAt, &c.LastError, &c.Version, &c.CreatedAt, &c.UpdatedAt,
		&c.ACME, &c.ACMERenewRequested, &c.ACMENextAttempt, &c.ACMELease, &c.ACMEFailures)
	return c, err
}

func (c serverCert) etag() string { return `"` + strconv.FormatInt(c.Version, 10) + `"` }

// status computes the current status from the stored one and the expiry.
func (c serverCert) status(now time.Time) string {
	if c.Status == "failed" || c.Status == "pending" || c.NotAfter == nil {
		return c.Status
	}
	switch {
	case !now.Before(*c.NotAfter):
		return "expired"
	case c.NotAfter.Sub(now) < ExpiringWithin:
		return "expiring"
	default:
		return "valid"
	}
}

func keyAAD(id uuid.UUID) []byte { return []byte("certificates/" + id.String() + "/private_key") }

// validateHostnames accepts DNS names with an optional leading "*." label.
func validateHostnames(hosts []string) error {
	if len(hosts) == 0 {
		return problem.New(problem.KindInvalidArgument, "hostnames must not be empty")
	}
	for _, h := range hosts {
		name := strings.TrimPrefix(h, "*.")
		if len(h) > 253 || name == "" || strings.Contains(name, "*") {
			return &problem.Error{Kind: problem.KindInvalidArgument, Type: "validation-failed", Code: "invalid_hostname", Detail: "invalid host name " + strconv.Quote(h)}
		}
		for _, label := range strings.Split(name, ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return &problem.Error{Kind: problem.KindInvalidArgument, Type: "validation-failed", Code: "invalid_hostname", Detail: "invalid host name " + strconv.Quote(h)}
			}
			for _, r := range label {
				if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
					return &problem.Error{Kind: problem.KindInvalidArgument, Type: "validation-failed", Code: "invalid_hostname", Detail: "host names are lower-case DNS names: " + strconv.Quote(h)}
				}
			}
		}
	}
	return nil
}

// selfSigned creates a key and a self-signed certificate for hosts. The key
// is a server TLS key, not a CA key: it is generated in the control plane
// and stored sealed under the master key (section 5.14).
func (s *Service) selfSigned(hosts []string) (certPEM string, pkcs8 []byte, leaf *x509.Certificate, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return "", nil, nil, err
	}
	now := s.now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{Organization: []string{"ZeroRay"}, CommonName: hosts[0]},
		DNSNames:     hosts,
		NotBefore:    now.Add(-clockSkew),
		NotAfter:     now.Add(SelfSignedLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SubjectKeyId: subjectKeyID(&key.PublicKey),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", nil, nil, err
	}
	pkcs8, err = x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", nil, nil, err
	}
	leaf, _ = x509.ParseCertificate(der)
	return chainPEM(leaf), pkcs8, leaf, nil
}

func (s *Service) seal(ctx context.Context, id uuid.UUID, pkcs8 []byte) ([]byte, error) {
	if s.env == nil {
		return nil, errors.New("pki: no envelope configured for server certificate keys")
	}
	defer clear(pkcs8)
	return s.env.Seal(ctx, pkcs8, keyAAD(id))
}

// createSelfSigned stores a new self-signed certificate (IF-1
// createCertificate with source self_signed).
func (s *Service) createSelfSigned(ctx context.Context, name string, hosts []string) (serverCert, error) {
	if err := validateHostnames(hosts); err != nil {
		return serverCert{}, err
	}
	id, err := newID()
	if err != nil {
		return serverCert{}, err
	}
	certPEM, pkcs8, leaf, err := s.selfSigned(hosts)
	if err != nil {
		return serverCert{}, err
	}
	sealed, err := s.seal(ctx, id, pkcs8)
	if err != nil {
		return serverCert{}, err
	}
	now := s.now()
	c, err := scanCert(s.db.QueryRow(ctx, `INSERT INTO certificates
		(id, name, source, hostnames, certificate_pem, private_key_sealed, status, not_before, not_after, last_renewed_at, created_at, updated_at)
		VALUES ($1, $2, 'self_signed', $3, $4, $5, 'valid', $6, $7, $8, $8, $8) RETURNING `+certColumns,
		id, name, hosts, certPEM, sealed, leaf.NotBefore, leaf.NotAfter, now))
	if err != nil {
		return serverCert{}, err
	}
	s.auditCertificate(ctx, "certificate_issue", c, leaf)
	s.changed(ctx, "server certificate created")
	return c, nil
}

// renewSelfSigned replaces the key and certificate of a self-signed entry.
func (s *Service) renewSelfSigned(ctx context.Context, c serverCert) (serverCert, error) {
	certPEM, pkcs8, leaf, err := s.selfSigned(c.Hostnames)
	if err != nil {
		return c, err
	}
	sealed, err := s.seal(ctx, c.ID, pkcs8)
	if err != nil {
		return c, err
	}
	out, err := scanCert(s.db.QueryRow(ctx, `UPDATE certificates SET certificate_pem = $2, private_key_sealed = $3, status = 'valid',
		not_before = $4, not_after = $5, last_renewed_at = $6, last_error = NULL, version = version + 1, updated_at = $6
		WHERE id = $1 RETURNING `+certColumns, c.ID, certPEM, sealed, leaf.NotBefore, leaf.NotAfter, s.now()))
	if err != nil {
		return c, err
	}
	s.auditCertificate(ctx, "certificate_renew", out, leaf)
	s.changed(ctx, "server certificate renewed")
	return out, nil
}

// RenewDueCertificates renews self-signed and ACME certificates past two
// thirds of their lifetime and runs pending or requested ACME orders
// (ADR-0045). The control plane runs it periodically.
func (s *Service) RenewDueCertificates(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `SELECT `+certColumns+` FROM certificates WHERE source = 'self_signed'`)
	if err != nil {
		return err
	}
	certs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (serverCert, error) { return scanCert(r) })
	if err != nil {
		return err
	}
	var errs []error
	for _, c := range certs {
		if c.NotBefore == nil || c.NotAfter == nil {
			continue
		}
		due := c.NotBefore.Add(c.NotAfter.Sub(*c.NotBefore) * 2 / 3)
		if s.now().Before(due) {
			continue
		}
		if _, err := s.renewSelfSigned(ctx, c); err != nil {
			errs = append(errs, fmt.Errorf("renew %s: %w", c.ID, err))
		}
	}
	if err := s.renewDueACME(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// parseChainAndKey parses a PEM chain (leaf first) and a PEM private key and
// checks that the key belongs to the leaf. A mismatched key is rejected
// (WS11 acceptance criteria).
func parseChainAndKey(certPEM, keyPEM []byte) ([]*x509.Certificate, []byte, error) {
	var chain []*x509.Certificate
	rest := certPEM
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("pki: parse certificate: %w", err)
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, nil, errors.New("pki: no certificate in PEM")
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, nil, errors.New("pki: no private key in PEM")
	}
	var (
		key crypto.Signer
		err error
	)
	switch kb.Type {
	case "PRIVATE KEY":
		var k any
		if k, err = x509.ParsePKCS8PrivateKey(kb.Bytes); err == nil {
			var ok bool
			if key, ok = k.(crypto.Signer); !ok {
				err = errors.New("unsupported key type")
			}
		}
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(kb.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(kb.Bytes)
	default:
		err = fmt.Errorf("unsupported PEM type %q", kb.Type)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("pki: parse private key: %w", err)
	}
	if !publicKeysEqual(chain[0].PublicKey, key.Public()) {
		return nil, nil, errKeyMismatch
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return chain, pkcs8, nil
}

// errKeyMismatch is returned by parseChainAndKey when the key does not
// belong to the leaf.
var errKeyMismatch = errors.New("pki: private key does not match the certificate")

func publicKeysEqual(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	switch k := a.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey, ed25519.PublicKey:
		return k.(equaler).Equal(b)
	}
	return false
}

// SyncKubernetesSecrets imports the TLS secrets the Helm release manages
// (refs are "<namespace>/<name>") into certificates and keeps them current;
// rows of refs no longer listed are removed. The control plane calls it at
// startup and periodically. A secret that cannot be read or parsed marks its
// row failed and keeps the last good certificate.
func (s *Service) SyncKubernetesSecrets(ctx context.Context, refs []string) error {
	if s.secrets == nil {
		if len(refs) == 0 {
			return nil
		}
		return errors.New("pki: kubernetes_secret certificates configured without a secret reader")
	}
	changed := false
	var errs []error
	for _, ref := range refs {
		ns, name, ok := strings.Cut(ref, "/")
		if !ok || ns == "" || name == "" {
			errs = append(errs, fmt.Errorf("pki: secret reference %q is not <namespace>/<name>", ref))
			continue
		}
		c, err := s.syncSecret(ctx, ref, ns, name)
		if err != nil {
			errs = append(errs, err)
		}
		changed = changed || c
	}
	if refs == nil {
		refs = []string{} // ANY over NULL would delete nothing
	}
	tag, err := s.db.Exec(ctx, `DELETE FROM certificates WHERE source = 'kubernetes_secret' AND NOT (secret_ref = ANY($1::text[]))`, refs)
	if err != nil {
		errs = append(errs, err)
	} else if tag.RowsAffected() > 0 {
		changed = true
	}
	if changed {
		s.changed(ctx, "kubernetes secret certificates")
	}
	return errors.Join(errs...)
}

func (s *Service) syncSecret(ctx context.Context, ref, ns, name string) (bool, error) {
	existing, err := scanCert(s.db.QueryRow(ctx, `SELECT `+certColumns+` FROM certificates WHERE secret_ref = $1`, ref))
	found := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	certPEM, keyPEM, err := s.secrets.ReadTLSSecret(ctx, ns, name)
	var chain []*x509.Certificate
	var pkcs8 []byte
	if err == nil {
		chain, pkcs8, err = parseChainAndKey(certPEM, keyPEM)
	}
	if err != nil {
		msg := truncate(err.Error(), 500)
		if found {
			_, uerr := s.db.Exec(ctx, `UPDATE certificates SET status = 'failed', last_error = $2, version = version + 1, updated_at = $3
				WHERE id = $1 AND last_error IS DISTINCT FROM $2`, existing.ID, msg, s.now())
			return false, errors.Join(fmt.Errorf("pki: secret %s: %w", ref, err), uerr)
		}
		// Nothing to distribute yet; the error is reported to the caller,
		// which logs it, and the next sync retries.
		return false, fmt.Errorf("pki: secret %s: %w", ref, err)
	}
	leafPEM := chainPEM(chain...)
	if found && existing.CertPEM != nil && *existing.CertPEM == leafPEM && existing.Status != "failed" {
		clear(pkcs8)
		return false, nil
	}
	hosts := chain[0].DNSNames
	if len(hosts) == 0 {
		hosts = []string{chain[0].Subject.CommonName}
	}
	id := existing.ID
	if !found {
		if id, err = newID(); err != nil {
			return false, err
		}
	}
	sealed, err := s.seal(ctx, id, pkcs8)
	if err != nil {
		return false, err
	}
	now := s.now()
	var c serverCert
	if found {
		c, err = scanCert(s.db.QueryRow(ctx, `UPDATE certificates SET hostnames = $2, certificate_pem = $3, private_key_sealed = $4, status = 'valid',
			not_before = $5, not_after = $6, last_renewed_at = $7, last_error = NULL, version = version + 1, updated_at = $7
			WHERE id = $1 RETURNING `+certColumns, id, hosts, leafPEM, sealed, chain[0].NotBefore, chain[0].NotAfter, now))
	} else {
		c, err = scanCert(s.db.QueryRow(ctx, `INSERT INTO certificates
			(id, name, source, hostnames, secret_ref, certificate_pem, private_key_sealed, status, not_before, not_after, last_renewed_at, created_at, updated_at)
			VALUES ($1, $2, 'kubernetes_secret', $3, $2, $4, $5, 'valid', $6, $7, $8, $8, $8) RETURNING `+certColumns,
			id, ref, hosts, leafPEM, sealed, chain[0].NotBefore, chain[0].NotAfter, now))
	}
	if err != nil {
		return false, err
	}
	s.auditCertificate(ctx, "certificate_renew", c, chain[0])
	return true, nil
}

func (s *Service) auditCertificate(ctx context.Context, action string, c serverCert, leaf *x509.Certificate) {
	s.auditSystem(ctx, auditEvent{action: action, outcome: "success", actor: systemActor(),
		target: &auditRef{Type: "certificate", ID: c.ID.String(), Name: truncate(c.Name, 256)},
		details: map[string]any{"source": c.Source, "certificate_serial": serialHex(leaf.SerialNumber),
			"not_after": leaf.NotAfter.UTC().Format(time.RFC3339), "hostnames": anySlice(c.Hostnames)}})
}

func anySlice(ss []string) []any {
	out := make([]any, len(ss))
	for i, v := range ss {
		out[i] = v
	}
	return out
}

// ServerCertificates implements contracts.ServerCertificateSource: every
// unexpired certificate with its private key, for the data plane
// configuration snapshot (section 5.14).
func (s *Service) ServerCertificates(ctx context.Context) ([]*edgev1.ServerCertificate, error) {
	rows, err := s.db.Query(ctx, `SELECT `+certColumns+` FROM certificates
		WHERE certificate_pem IS NOT NULL AND private_key_sealed IS NOT NULL AND not_after > $1 ORDER BY id`, s.now())
	if err != nil {
		return nil, err
	}
	certs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (serverCert, error) { return scanCert(r) })
	if err != nil {
		return nil, err
	}
	out := make([]*edgev1.ServerCertificate, 0, len(certs))
	for _, c := range certs {
		key, err := s.env.Open(ctx, c.KeySealed, keyAAD(c.ID))
		if err != nil {
			return nil, fmt.Errorf("pki: open key of certificate %s: %w", c.ID, err)
		}
		var ders [][]byte
		rest := []byte(*c.CertPEM)
		for {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			if b.Type == "CERTIFICATE" {
				ders = append(ders, b.Bytes)
			}
		}
		out = append(out, &edgev1.ServerCertificate{
			CertificateId:    c.ID.String(),
			DnsNames:         append([]string(nil), c.Hostnames...),
			CertificateChain: ders,
			PrivateKey:       key,
			NotAfter:         timestamppb.New(*c.NotAfter),
		})
	}
	return out, nil
}

func (s *Service) getCert(ctx context.Context, id uuid.UUID) (serverCert, error) {
	c, err := scanCert(s.db.QueryRow(ctx, `SELECT `+certColumns+` FROM certificates WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return c, contracts.ErrNotFound
	}
	return c, err
}

func (s *Service) listCerts(ctx context.Context, cursor string, limit int, source, status string) ([]serverCert, string, error) {
	limit = clampLimit(limit)
	after, err := parseCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	var out []serverCert
	for {
		rows, err := s.db.Query(ctx, `SELECT `+certColumns+` FROM certificates
			WHERE ($1::uuid IS NULL OR id > $1) AND ($2 = '' OR source = $2) ORDER BY id LIMIT $3`, after, source, limit+1)
		if err != nil {
			return nil, "", err
		}
		page, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (serverCert, error) { return scanCert(r) })
		if err != nil {
			return nil, "", err
		}
		more := len(page) > limit
		if more {
			page = page[:limit]
		}
		for _, c := range page {
			if status == "" || c.status(s.now()) == status {
				out = append(out, c)
			}
		}
		if len(out) >= limit {
			return out[:limit], out[limit-1].ID.String(), nil
		}
		if !more {
			return out, "", nil
		}
		last := page[len(page)-1].ID
		after = &last
	}
}

// toAPI converts a row to the Admin API representation; the private key is
// never part of it.
func (s *Service) toAPI(c serverCert) adminapi.Certificate {
	id := c.ID
	st := adminapi.CertificateStatus(c.status(s.now()))
	etag := c.etag()
	created, updated := c.CreatedAt, c.UpdatedAt
	out := adminapi.Certificate{
		Id: &id, Name: c.Name, Source: adminapi.CertificateSource(c.Source), Hostnames: append([]string{}, c.Hostnames...),
		CertificatePem: c.CertPEM, SecretRef: c.SecretRef, Status: &st, NotBefore: c.NotBefore, NotAfter: c.NotAfter,
		LastRenewedAt: c.LastRenewedAt, LastError: c.LastError, CreatedAt: &created, UpdatedAt: &updated, Etag: &etag,
	}
	var a acmeSettings
	if c.Source == SourceACME && json.Unmarshal(c.ACME, &a) == nil {
		out.Acme = &struct {
			AccountEmail *openapi_types.Email               `json:"account_email,omitempty"`
			Challenge    *adminapi.CertificateAcmeChallenge `json:"challenge,omitempty"`
			DirectoryUrl string                             `json:"directory_url"`
			DnsProvider  *string                            `json:"dns_provider,omitempty"`
		}{DirectoryUrl: a.DirectoryURL}
		ch := adminapi.CertificateAcmeChallenge(a.Challenge)
		out.Acme.Challenge = &ch
		if a.DNSProvider != "" {
			out.Acme.DnsProvider = &a.DNSProvider
		}
		if a.AccountEmail != "" {
			e := openapi_types.Email(a.AccountEmail)
			out.Acme.AccountEmail = &e
		}
	}
	return out
}

// GetCertificate implements contracts.CertificateReader.
func (s *Service) GetCertificate(ctx context.Context, id string) (adminapi.Certificate, error) {
	uid, err := uuid.Parse(id)
	if err != nil {
		return adminapi.Certificate{}, contracts.ErrNotFound
	}
	c, err := s.getCert(ctx, uid)
	if err != nil {
		return adminapi.Certificate{}, err
	}
	return s.toAPI(c), nil
}

// ListCertificates implements contracts.CertificateReader.
func (s *Service) ListCertificates(ctx context.Context, opts contracts.ListOptions) (contracts.Page[adminapi.Certificate], error) {
	certs, next, err := s.listCerts(ctx, opts.Cursor, opts.Limit, "", "")
	if err != nil {
		return contracts.Page[adminapi.Certificate]{}, err
	}
	page := contracts.Page[adminapi.Certificate]{NextCursor: next}
	for _, c := range certs {
		page.Items = append(page.Items, s.toAPI(c))
	}
	return page, nil
}

// ExpiringCertificates lists server certificates that expire within
// ExpiringWithin or already expired, for WS10's dashboard issue (WS11
// acceptance criteria; the issue itself is raised by WS10 in M2).
func (s *Service) ExpiringCertificates(ctx context.Context) ([]adminapi.Certificate, error) {
	rows, err := s.db.Query(ctx, `SELECT `+certColumns+` FROM certificates WHERE not_after < $1 ORDER BY not_after`, s.now().Add(ExpiringWithin))
	if err != nil {
		return nil, err
	}
	certs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (serverCert, error) { return scanCert(r) })
	if err != nil {
		return nil, err
	}
	out := make([]adminapi.Certificate, 0, len(certs))
	for _, c := range certs {
		out = append(out, s.toAPI(c))
	}
	return out, nil
}

var (
	_ contracts.ServerCertificateSource = (*Service)(nil)
	_ contracts.CertificateReader       = (*Service)(nil)
)
