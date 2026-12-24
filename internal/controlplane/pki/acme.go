package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/acme"

	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// ACME challenge types (IF-1 Certificate.acme.challenge, section 5.11).
const (
	ChallengeDNS01     = "dns-01"
	ChallengeHTTP01    = "http-01"
	ChallengeTLSALPN01 = "tls-alpn-01"
)

// ACME scheduling defaults (ADR-0045).
const (
	// acmeOrderTimeout bounds one complete order: account, authorizations,
	// finalization and download.
	acmeOrderTimeout = 10 * time.Minute
	// acmeCleanupTimeout bounds the removal of all challenge responses of an
	// order, which may start when the order has timed out.
	acmeCleanupTimeout = 2 * time.Minute
	// acmeLease is how long one replica owns a certificate's order. It is
	// longer than acmeOrderTimeout and acmeCleanupTimeout together, so a
	// lease never expires under a running order.
	acmeLease = 15 * time.Minute
	// acmeBackoffBase and acmeBackoffMax bound the retry delay after a
	// failed order: base * 2^(failures-1), at most max.
	acmeBackoffBase = 5 * time.Minute
	acmeBackoffMax  = 6 * time.Hour
)

// DNSProvider publishes the TXT records of DNS-01 challenges (FR-CRT-02).
// The reference deployment uses Google Cloud DNS (NewGoogleCloudDNS); other
// providers plug in by name through Deps.DNSProviders (section 5.14).
type DNSProvider interface {
	// Present creates the TXT record fqdn (with a trailing dot, for example
	// "_acme-challenge.example.com.") with value, adding to any value the
	// record already has (a wildcard and its base name share one record), and
	// returns once the provider's authoritative servers serve it.
	Present(ctx context.Context, fqdn, value string) error
	// CleanUp removes value from the TXT record fqdn.
	CleanUp(ctx context.Context, fqdn, value string) error
}

// Challenge is an HTTP-01 or TLS-ALPN-01 challenge response that the data
// planes must serve for Host while an order is validated (section 5.11).
// It carries no private key: for TLS-ALPN-01 every data plane replica
// builds the RFC 8737 validation certificate and its throwaway key from
// Host and KeyAuthorization itself (ADR-0053 decision 3).
type Challenge struct {
	// Type is ChallengeHTTP01 or ChallengeTLSALPN01.
	Type string
	// Host is the DNS name being validated, lower case, never a wildcard.
	Host string
	// Token is the challenge token. For HTTP-01 the response is served at
	// /.well-known/acme-challenge/<Token>.
	Token string
	// KeyAuthorization is "<token>.<account key thumbprint>" (RFC 8555
	// section 8.1): the HTTP-01 response body, and for TLS-ALPN-01 the
	// value whose SHA-256 digest the validation certificate carries.
	KeyAuthorization string
	// ExpiresAt is the expiry of the authorization; the data planes stop
	// answering the challenge after it even if CleanUp never arrives.
	ExpiresAt time.Time
}

// ChallengePublisher delivers HTTP-01 and TLS-ALPN-01 responses to every
// data plane replica and removes them again. Without one, only DNS-01 is
// available (ADR-0045). The control plane's publisher (ADR-0053, ADR-0076)
// supports TLS-ALPN-01 only; see ChallengeTypes.
type ChallengePublisher interface {
	// Present returns once every data plane replica serves ch.
	Present(ctx context.Context, ch Challenge) error
	// CleanUp stops serving ch.
	CleanUp(ctx context.Context, ch Challenge) error
}

// ChallengeReadiness is implemented by a ChallengePublisher that can tell
// at create time that the data planes cannot answer a challenge type now,
// so createCertificate refuses it with 422 challenge_not_available
// instead of accepting an order that fails (IF-1, ADR-0053 decision 5).
type ChallengeReadiness interface {
	// NotReady returns why challenge type t cannot be answered now, or ""
	// when it can; err reports a failure to find out.
	NotReady(ctx context.Context, t string) (string, error)
}

// ChallengeTypes is implemented by a ChallengePublisher that serves only
// some challenge types; createCertificate refuses the others with 422
// challenge_not_available.
type ChallengeTypes interface {
	// Supports reports whether challenge type t (ChallengeHTTP01 or
	// ChallengeTLSALPN01) is served.
	Supports(t string) bool
}

// acmeSettings is the acme column of certificates and the IF-1
// Certificate.acme object.
type acmeSettings struct {
	DirectoryURL string `json:"directory_url"`
	Challenge    string `json:"challenge"`
	DNSProvider  string `json:"dns_provider,omitempty"`
	AccountEmail string `json:"account_email,omitempty"`
}

// validateACME checks ACME settings for hosts against what this control
// plane can do. It returns a validation problem with a stable code. It does
// not ask whether the data planes can answer the challenge now; acmeReady
// does that (ADR-0076 decision 5).
func (s *Service) validateACME(a *acmeSettings, hosts []string) error {
	invalid := func(code, detail string) error {
		return &problem.Error{Kind: problem.KindInvalidArgument, Type: "validation-failed", Code: code, Detail: detail}
	}
	if a == nil {
		return invalid("acme_required", "Source acme needs the acme settings.")
	}
	u, err := url.Parse(a.DirectoryURL)
	secure := u != nil && (u.Scheme == "https" || u.Scheme == "http" && s.cfg.ACMEAllowInsecureDirectory)
	if err != nil || u.Host == "" || !secure {
		return invalid("invalid_directory_url", "acme.directory_url must be an https URL.")
	}
	if a.Challenge == "" {
		a.Challenge = ChallengeDNS01
	}
	switch a.Challenge {
	case ChallengeDNS01:
		if a.DNSProvider == "" {
			return invalid("dns_provider_required", "Challenge dns-01 needs acme.dns_provider.")
		}
		if _, ok := s.dns[a.DNSProvider]; !ok {
			return invalid("dns_provider_unknown", fmt.Sprintf("DNS provider %q is not configured on the control plane.", a.DNSProvider))
		}
	case ChallengeHTTP01, ChallengeTLSALPN01:
		if a.DNSProvider != "" {
			return invalid("field_not_applicable", "acme.dns_provider applies to challenge dns-01 only.")
		}
		if !s.challengeAvailable(a.Challenge) {
			return invalid("challenge_not_available", "Challenge "+a.Challenge+" is not available on this installation; use "+s.availableChallenges()+".")
		}
		for _, h := range hosts {
			if strings.HasPrefix(h, "*.") {
				return invalid("wildcard_needs_dns01", "Wildcard host names can only be validated with dns-01.")
			}
		}
	default:
		return invalid("invalid_challenge", "acme.challenge must be dns-01, http-01 or tls-alpn-01.")
	}
	if a.AccountEmail != "" && (len(a.AccountEmail) > 254 || !strings.Contains(a.AccountEmail, "@") || strings.ContainsAny(a.AccountEmail, " \t\r\n,")) {
		return invalid("invalid_account_email", "acme.account_email must be an e-mail address.")
	}
	return nil
}

// acmeReady refuses challenge types that the connected data planes cannot
// answer now (ChallengeReadiness), with a validation problem. It is asked on
// create and when the challenge type or host names change, never on a
// rename or another settings change (ADR-0076 decision 5).
func (s *Service) acmeReady(ctx context.Context, challenge string) error {
	if challenge != ChallengeHTTP01 && challenge != ChallengeTLSALPN01 {
		return nil
	}
	r, ok := s.challenges.(ChallengeReadiness)
	if !ok {
		return nil
	}
	reason, err := r.NotReady(ctx, challenge)
	if err != nil {
		return err
	}
	if reason != "" {
		return &problem.Error{Kind: problem.KindInvalidArgument, Type: "validation-failed", Code: "challenge_not_available",
			Detail: "Challenge " + challenge + " is not available now: " + reason + "."}
	}
	return nil
}

// createACME stores a new ACME certificate as pending and starts its first
// order in the background (IF-1 createCertificate with source acme).
func (s *Service) createACME(ctx context.Context, name string, hosts []string, a acmeSettings) (serverCert, error) {
	if err := validateHostnames(hosts); err != nil {
		return serverCert{}, err
	}
	if err := s.validateACME(&a, hosts); err != nil {
		return serverCert{}, err
	}
	if err := s.acmeReady(ctx, a.Challenge); err != nil {
		return serverCert{}, err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return serverCert{}, err
	}
	id, err := newID()
	if err != nil {
		return serverCert{}, err
	}
	now := s.now()
	c, err := scanCert(s.db.QueryRow(ctx, `INSERT INTO certificates
		(id, name, source, hostnames, acme, status, acme_renew_requested_at, created_at, updated_at)
		VALUES ($1, $2, 'acme', $3, $4, 'pending', $5, $5, $5) RETURNING `+certColumns,
		id, name, hosts, raw, now))
	if err != nil {
		return serverCert{}, err
	}
	s.kickACME(c.ID)
	return c, nil
}

// requestACMERenewal marks an ACME certificate for an immediate order and
// starts it in the background (IF-1 renewCertificate, or a change of host
// names or ACME settings). The current certificate stays in service until
// the new one is issued.
func (s *Service) requestACMERenewal(ctx context.Context, id uuid.UUID) (serverCert, error) {
	now := s.now()
	c, err := scanCert(s.db.QueryRow(ctx, `UPDATE certificates SET acme_renew_requested_at = $2, acme_next_attempt_at = NULL,
		version = version + 1, updated_at = $2 WHERE id = $1 AND source = 'acme' RETURNING `+certColumns, id, now))
	if errors.Is(err, pgx.ErrNoRows) {
		return c, problem.New(problem.KindNotFound, "certificate not found")
	}
	if err != nil {
		return c, err
	}
	s.kickACME(c.ID)
	return c, nil
}

// kickACME runs the order of one certificate outside the request. The lease
// keeps it exclusive; if this replica stops, the renewal job picks the
// request up again because acme_renew_requested_at stays set.
func (s *Service) kickACME(id uuid.UUID) {
	if s.acmeKick != nil {
		s.acmeKick(id)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), acmeLease)
		defer cancel()
		if err := s.renewACME(ctx, id, true); err != nil {
			s.log.WarnContext(ctx, "acme order", "certificate_id", id, "error", err)
		}
	}()
}

// acmeDue reports whether an ACME certificate needs an order now: it is
// pending, a renewal was requested, or two thirds of its lifetime passed
// (ADR-0045), and no back-off is running.
func (c serverCert) acmeDue(now time.Time) bool {
	if c.ACMENextAttempt != nil && now.Before(*c.ACMENextAttempt) {
		return false
	}
	if c.ACMERenewRequested != nil || c.CertPEM == nil || c.NotBefore == nil || c.NotAfter == nil {
		return true
	}
	return !now.Before(c.NotBefore.Add(c.NotAfter.Sub(*c.NotBefore) * 2 / 3))
}

// renewACME runs one ACME order for the certificate id when it is due (or
// always, with force) and this replica wins the lease. It returns nil when
// another replica holds the lease or nothing is due.
func (s *Service) renewACME(ctx context.Context, id uuid.UUID, force bool) error {
	now := s.now()
	c, err := scanCert(s.db.QueryRow(ctx, `UPDATE certificates SET acme_lease_until = $2
		WHERE id = $1 AND source = 'acme' AND (acme_lease_until IS NULL OR acme_lease_until < $3)
		RETURNING `+certColumns, id, now.Add(acmeLease), now))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	release := func() {
		// A fresh context: the order context may have expired.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if _, err := s.db.Exec(rctx, `UPDATE certificates SET acme_lease_until = NULL WHERE id = $1`, id); err != nil {
			s.log.WarnContext(rctx, "release acme lease", "certificate_id", id, "error", err)
		}
	}
	if !force && !c.acmeDue(now) {
		release()
		return nil
	}
	var a acmeSettings
	if err := json.Unmarshal(c.ACME, &a); err != nil {
		release()
		return fmt.Errorf("pki: acme settings of %s: %w", id, err)
	}
	octx, cancel := context.WithTimeout(ctx, acmeOrderTimeout)
	defer cancel()
	chain, pkcs8, err := s.orderACME(octx, a, c.Hostnames)
	if err != nil {
		s.acmeFailed(context.WithoutCancel(ctx), c, err)
		return err
	}
	if err := s.storeACME(context.WithoutCancel(ctx), c, chain, pkcs8); err != nil {
		release()
		return err
	}
	return nil
}

// storeACME saves a newly issued chain and key and clears the scheduling
// state, then publishes a configuration revision so the data planes serve
// it (section 5.11).
func (s *Service) storeACME(ctx context.Context, c serverCert, chain []*x509.Certificate, pkcs8 []byte) error {
	sealed, err := s.seal(ctx, c.ID, pkcs8)
	if err != nil {
		return err
	}
	now := s.now()
	out, err := scanCert(s.db.QueryRow(ctx, `UPDATE certificates SET certificate_pem = $2, private_key_sealed = $3, status = 'valid',
		not_before = $4, not_after = $5, last_renewed_at = $6, last_error = NULL, version = version + 1, updated_at = $6,
		acme_renew_requested_at = CASE WHEN acme_renew_requested_at > $7 THEN acme_renew_requested_at END,
		acme_next_attempt_at = NULL, acme_lease_until = NULL, acme_failures = 0
		WHERE id = $1 RETURNING `+certColumns, c.ID, chainPEM(chain...), sealed, chain[0].NotBefore, chain[0].NotAfter, now, c.leaseStart()))
	if err != nil {
		return err
	}
	action := "certificate_renew"
	if c.CertPEM == nil {
		action = "certificate_issue"
	}
	s.auditCertificate(ctx, action, out, chain[0])
	s.changed(ctx, "server certificate issued by acme")
	return nil
}

// leaseStart is when the order that holds the lease started; a renewal
// requested after it (for example a host name change during the order)
// stays requested.
func (c serverCert) leaseStart() time.Time {
	if c.ACMELease == nil {
		return time.Time{}
	}
	return c.ACMELease.Add(-acmeLease)
}

// acmeFailed records a failed order: the error, the back-off and, while no
// certificate was ever issued, status failed. A certificate that is still
// valid keeps serving; its expiry raises the dashboard issue (WS10).
func (s *Service) acmeFailed(ctx context.Context, c serverCert, cause error) {
	failures := c.ACMEFailures + 1
	backoff := acmeBackoffBase << min(failures-1, 16)
	if backoff > acmeBackoffMax || backoff <= 0 {
		backoff = acmeBackoffMax
	}
	now := s.now()
	msg := truncate(cause.Error(), 500)
	_, err := s.db.Exec(ctx, `UPDATE certificates SET last_error = $2, acme_failures = $3, acme_next_attempt_at = $4,
		acme_lease_until = NULL, status = CASE WHEN certificate_pem IS NULL THEN 'failed' ELSE status END,
		version = version + 1, updated_at = $5 WHERE id = $1`, c.ID, msg, failures, now.Add(backoff), now)
	if err != nil {
		s.log.WarnContext(ctx, "record acme failure", "certificate_id", c.ID, "error", err)
	}
	s.auditSystem(ctx, auditEvent{action: "certificate_failure", outcome: "failure", actor: systemActor(),
		target:  &auditRef{Type: "certificate", ID: c.ID.String(), Name: truncate(c.Name, 256)},
		details: map[string]any{"source": c.Source, "error": msg, "hostnames": anySlice(c.Hostnames), "failures": failures}})
	s.changed(ctx, "server certificate acme failure")
}

// renewDueACME runs the orders of all due ACME certificates, one after the
// other.
func (s *Service) renewDueACME(ctx context.Context) error {
	now := s.now()
	rows, err := s.db.Query(ctx, `SELECT `+certColumns+` FROM certificates WHERE source = 'acme'
		AND (acme_lease_until IS NULL OR acme_lease_until < $1) ORDER BY id`, now)
	if err != nil {
		return err
	}
	certs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (serverCert, error) { return scanCert(r) })
	if err != nil {
		return err
	}
	var errs []error
	for _, c := range certs {
		if !c.acmeDue(now) {
			continue
		}
		if err := s.renewACME(ctx, c.ID, false); err != nil {
			errs = append(errs, fmt.Errorf("acme %s: %w", c.ID, err))
		}
	}
	return errors.Join(errs...)
}

// acmeClient returns a client for the directory with the account of email,
// registering the account the first time.
func (s *Service) acmeClient(ctx context.Context, a acmeSettings) (*acme.Client, error) {
	cl := &acme.Client{DirectoryURL: a.DirectoryURL, HTTPClient: s.cfg.ACMEHTTPClient, UserAgent: "zeroray-controlplane"}
	var (
		id     uuid.UUID
		accURL string
		sealed []byte
	)
	err := s.db.QueryRow(ctx, `SELECT id, account_url, key_sealed FROM acme_accounts WHERE directory_url = $1 AND email = $2`,
		a.DirectoryURL, a.AccountEmail).Scan(&id, &accURL, &sealed)
	if err == nil {
		key, err := s.openAccountKey(ctx, id, sealed)
		if err != nil {
			return nil, err
		}
		cl.Key, cl.KID = key, acme.KeyID(accURL)
		return cl, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	cl.Key = key
	acct := &acme.Account{}
	if a.AccountEmail != "" {
		acct.Contact = []string{"mailto:" + a.AccountEmail}
	}
	reg, err := cl.Register(ctx, acct, acme.AcceptTOS)
	if errors.Is(err, acme.ErrAccountAlreadyExists) {
		// Only possible if the CA already knows this key; look the account
		// up instead of storing an empty account URL.
		reg, err = cl.GetReg(ctx, "")
	}
	if err != nil {
		return nil, fmt.Errorf("register acme account: %w", err)
	}
	if reg == nil || reg.URI == "" {
		return nil, errors.New("register acme account: the CA returned no account URL")
	}
	accURL = reg.URI
	if id, err = newID(); err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if s.env == nil {
		return nil, errors.New("pki: no envelope configured for acme account keys")
	}
	sealed, err = s.env.Seal(ctx, der, accountKeyAAD(id))
	clear(der)
	if err != nil {
		return nil, err
	}
	// A concurrent registration by another replica wins; its account is
	// used from then on and this one stays unused at the CA.
	if _, err := s.db.Exec(ctx, `INSERT INTO acme_accounts (id, directory_url, email, account_url, key_sealed, created_at)
		VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (directory_url, email) DO NOTHING`,
		id, a.DirectoryURL, a.AccountEmail, accURL, sealed, s.now()); err != nil {
		return nil, err
	}
	cl.KID = acme.KeyID(accURL)
	return cl, nil
}

func accountKeyAAD(id uuid.UUID) []byte { return []byte("acme_accounts/" + id.String() + "/key") }

func (s *Service) openAccountKey(ctx context.Context, id uuid.UUID, sealed []byte) (*ecdsa.PrivateKey, error) {
	if s.env == nil {
		return nil, errors.New("pki: no envelope configured for acme account keys")
	}
	der, err := s.env.Open(ctx, sealed, accountKeyAAD(id))
	if err != nil {
		return nil, fmt.Errorf("pki: open acme account key: %w", err)
	}
	defer clear(der)
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("pki: acme account key is not ECDSA")
	}
	return ek, nil
}

// orderACME obtains a certificate for hosts: it validates every
// authorization with the configured challenge, finalizes the order with a
// new ECDSA P-256 key and returns the chain (leaf first) and the PKCS#8 key.
func (s *Service) orderACME(ctx context.Context, a acmeSettings, hosts []string) ([]*x509.Certificate, []byte, error) {
	cl, err := s.acmeClient(ctx, a)
	if err != nil {
		return nil, nil, err
	}
	order, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(hosts...))
	if err != nil {
		return nil, nil, fmt.Errorf("new acme order: %w", err)
	}
	if err := s.authorize(ctx, cl, a, order.AuthzURLs, hosts); err != nil {
		return nil, nil, err
	}
	if _, err = cl.WaitOrder(ctx, order.URI); err != nil {
		return nil, nil, fmt.Errorf("acme order: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: strings.TrimPrefix(hosts[0], "*.")}, DNSNames: hosts}, key)
	if err != nil {
		return nil, nil, err
	}
	ders, _, err := cl.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return nil, nil, fmt.Errorf("finalize acme order: %w", err)
	}
	chain := make([]*x509.Certificate, 0, len(ders))
	for _, d := range ders {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			return nil, nil, fmt.Errorf("parse acme certificate: %w", err)
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 || !publicKeysEqual(chain[0].PublicKey, key.Public()) {
		return nil, nil, errors.New("acme: issued certificate does not match the order key")
	}
	if err := coversHosts(chain[0], hosts); err != nil {
		return nil, nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return chain, pkcs8, nil
}

// pendingAuthz is an authorization of an order whose challenge response is
// published and that the CA has not validated yet.
type pendingAuthz struct {
	url, host string
	chal      *acme.Challenge
}

// authorize completes the authorizations of an order with the configured
// challenge type. It publishes the responses to all of them before it asks
// the CA to validate the first, and removes them only after the last: a
// wildcard and its base name share one DNS-01 TXT record, and a resolver of
// the CA that cached the record with only the first value would refuse the
// second (FR-CRT-02).
func (s *Service) authorize(ctx context.Context, cl *acme.Client, a acmeSettings, authzURLs, hosts []string) error {
	var pending []pendingAuthz
	var cleanups []func(context.Context)
	defer func() {
		// The order context may have expired. One deadline covers all
		// responses, so the clean-up ends within the lease.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), acmeCleanupTimeout)
		defer cancel()
		for _, cleanup := range cleanups {
			cleanup(cctx)
		}
	}()
	for _, u := range authzURLs {
		authz, err := cl.GetAuthorization(ctx, u)
		if err != nil {
			return fmt.Errorf("acme authorization: %w", err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		domain, host, err := authorizationHost(authz, hosts)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(authz.Challenges, func(c *acme.Challenge) bool { return c.Type == a.Challenge })
		if i < 0 {
			return fmt.Errorf("acme: the CA offers no %s challenge for %s", a.Challenge, host)
		}
		expires := authz.Expires
		if expires.IsZero() {
			// The CA names no expiry: the challenge is needed at most for the
			// rest of this order.
			expires = s.now().Add(acmeOrderTimeout)
		}
		cleanup, err := s.present(ctx, cl, a, domain, host, authz.Challenges[i], expires)
		if cleanup != nil {
			cleanups = append(cleanups, cleanup)
		}
		if err != nil {
			return err
		}
		pending = append(pending, pendingAuthz{url: u, host: host, chal: authz.Challenges[i]})
	}
	if len(pending) == 0 {
		return nil
	}
	if d := s.cfg.DNSPropagationDelay; d > 0 && a.Challenge == ChallengeDNS01 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for dns-01 propagation: %w", ctx.Err())
		case <-t.C:
		}
	}
	for _, p := range pending {
		if _, err := cl.Accept(ctx, p.chal); err != nil {
			return fmt.Errorf("acme accept %s for %s: %w", a.Challenge, p.host, err)
		}
		if _, err := cl.WaitAuthorization(ctx, p.url); err != nil {
			return fmt.Errorf("acme validation of %s: %w", p.host, err)
		}
	}
	return nil
}

// authorizationHost checks the identifier of an authorization the CA
// returned before anything is published for it: it must be a DNS
// identifier that names one of the certificate's host names (a wildcard
// authorization the "*." name). It returns the lower-case DNS name being
// validated and the host name as the certificate lists it. A CA that
// returns other identifiers can thus never make the data planes answer
// for a name the administrator did not configure (IF-2 AcmeChallenge.host).
func authorizationHost(authz *acme.Authorization, hosts []string) (domain, host string, err error) {
	domain = strings.ToLower(strings.TrimSuffix(authz.Identifier.Value, "."))
	host = domain
	if authz.Wildcard {
		host = "*." + domain
	}
	if authz.Identifier.Type != "dns" || domain == "" || strings.Contains(domain, "*") || !slices.Contains(hosts, host) {
		return "", "", fmt.Errorf("acme: the CA returned an authorization for %s identifier %q, which is not a host name of the certificate",
			authz.Identifier.Type, authz.Identifier.Value)
	}
	return domain, host, nil
}

// present publishes the response to chal and returns the function that
// removes it again. After a failed publication it returns that function
// together with the error, because the response may be out already.
func (s *Service) present(ctx context.Context, cl *acme.Client, a acmeSettings, domain, host string, chal *acme.Challenge, expires time.Time) (func(context.Context), error) {
	switch a.Challenge {
	case ChallengeDNS01:
		p, ok := s.dns[a.DNSProvider]
		if !ok {
			return nil, fmt.Errorf("acme: DNS provider %q is not configured", a.DNSProvider)
		}
		value, err := cl.DNS01ChallengeRecord(chal.Token)
		if err != nil {
			return nil, err
		}
		fqdn := "_acme-challenge." + domain + "."
		cleanup := func(cctx context.Context) {
			if err := p.CleanUp(cctx, fqdn, value); err != nil {
				s.log.WarnContext(cctx, "remove dns-01 record", "fqdn", fqdn, "error", err)
			}
		}
		if err := p.Present(ctx, fqdn, value); err != nil {
			return cleanup, fmt.Errorf("dns-01 record for %s: %w", host, err)
		}
		return cleanup, nil
	case ChallengeHTTP01, ChallengeTLSALPN01:
		if !s.challengeAvailable(a.Challenge) {
			return nil, fmt.Errorf("acme: challenge %s is not available on this installation", a.Challenge)
		}
		// HTTP01ChallengeResponse is the key authorization, which is also
		// the input of the TLS-ALPN-01 digest (RFC 8737 section 3).
		ka, err := cl.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return nil, err
		}
		ch := Challenge{Type: a.Challenge, Host: domain, Token: chal.Token, KeyAuthorization: ka, ExpiresAt: expires}
		cleanup := func(cctx context.Context) {
			if err := s.challenges.CleanUp(cctx, ch); err != nil {
				s.log.WarnContext(cctx, "remove acme challenge", "host", host, "error", err)
			}
		}
		if err := s.challenges.Present(ctx, ch); err != nil {
			return cleanup, fmt.Errorf("%s response for %s: %w", a.Challenge, host, err)
		}
		return cleanup, nil
	}
	return nil, fmt.Errorf("acme: unknown challenge %q", a.Challenge)
}

// challengeAvailable reports whether the data planes can answer challenge
// type t (HTTP-01 or TLS-ALPN-01) through the configured publisher.
func (s *Service) challengeAvailable(t string) bool {
	if s.challenges == nil {
		return false
	}
	if ct, ok := s.challenges.(ChallengeTypes); ok {
		return ct.Supports(t)
	}
	return true
}

// availableChallenges names the challenge types to suggest when one is not
// available.
func (s *Service) availableChallenges() string {
	if s.challengeAvailable(ChallengeTLSALPN01) {
		return "dns-01 or tls-alpn-01"
	}
	return "dns-01"
}

// coversHosts checks that leaf is valid for every host name, wildcards
// included literally.
func coversHosts(leaf *x509.Certificate, hosts []string) error {
	for _, h := range hosts {
		if strings.HasPrefix(h, "*.") {
			found := false
			for _, n := range leaf.DNSNames {
				if strings.EqualFold(n, h) {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("certificate does not cover %s", h)
			}
			continue
		}
		if err := leaf.VerifyHostname(h); err != nil {
			return fmt.Errorf("certificate does not cover %s", h)
		}
	}
	return nil
}
