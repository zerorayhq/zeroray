package edge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// ACME TLS-ALPN-01 on the public listener (RFC 8737, ADR-0053, ADR-0076).
const (
	// ALPNACME is the ALPN protocol of TLS-ALPN-01 validation.
	ALPNACME = "acme-tls/1"
	// CapabilityAcmeChallenges is the WatchConfigRequest.capabilities
	// token of this build: it answers ConfigSnapshot.acme_challenges.
	CapabilityAcmeChallenges = "acme-challenges/1"
	// maxAcmeChallenges bounds the challenges a configuration may hold;
	// the rest are skipped. The control plane keeps far fewer.
	maxAcmeChallenges = 1000
	// maxAcmeCerts bounds the validation certificates kept in memory.
	maxAcmeCerts = 64
)

// idPeAcmeIdentifier is the id-pe-acmeIdentifier extension (RFC 8737
// section 6.1).
var idPeAcmeIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

// acmeChallenge is the challenge a host answers.
type acmeChallenge struct {
	host             string
	token            string
	keyAuthorization string
	expiresAt        time.Time
}

// buildAcmeChallenges selects, per host, the TLS-ALPN-01 challenge to
// answer: the one with the latest expires_at, then the greatest token, so
// every replica picks the same one (IF-2 AcmeChallenge). Challenges of
// another type, without expires_at or with an unusable host are ignored.
func buildAcmeChallenges(list []*edgev1.AcmeChallenge) (map[string]*acmeChallenge, []error) {
	var skipped []error
	out := map[string]*acmeChallenge{}
	for i, c := range list {
		if i >= maxAcmeChallenges {
			skipped = append(skipped, fmt.Errorf("acme challenges: %d beyond the limit of %d skipped", len(list)-i, maxAcmeChallenges))
			break
		}
		if c.GetType() != edgev1.AcmeChallengeType_ACME_CHALLENGE_TYPE_TLS_ALPN_01 || c.GetExpiresAt() == nil {
			continue
		}
		host := strings.ToLower(c.GetHost())
		if host == "" || len(host) > 253 || strings.ContainsAny(host, "* ") || c.GetToken() == "" || c.GetKeyAuthorization() == "" {
			skipped = append(skipped, fmt.Errorf("acme challenge for %q: incomplete", c.GetHost()))
			continue
		}
		cand := &acmeChallenge{host: host, token: c.GetToken(), keyAuthorization: c.GetKeyAuthorization(), expiresAt: c.GetExpiresAt().AsTime()}
		cur := out[host]
		if cur == nil || cand.expiresAt.After(cur.expiresAt) || (cand.expiresAt.Equal(cur.expiresAt) && cand.token > cur.token) {
			out[host] = cand
		}
	}
	return out, skipped
}

// acmeChallengeFor returns the challenge to answer for a ClientHello: SNI
// equal to a host with an unexpired challenge (exact, case-insensitive)
// and acme-tls/1 as the only ALPN protocol. Anything else is routed as
// usual.
func (c *Config) acmeChallengeFor(hello *tls.ClientHelloInfo, now time.Time) *acmeChallenge {
	if c == nil || len(c.acme) == 0 || len(hello.SupportedProtos) != 1 || hello.SupportedProtos[0] != ALPNACME {
		return nil
	}
	ch := c.acme[strings.ToLower(hello.ServerName)]
	if ch == nil || !now.Before(ch.expiresAt) {
		return nil
	}
	return ch
}

// acmeCerts keeps the validation certificates built for challenges: one
// per host (a new key authorization replaces the host's entry), at most
// maxAcmeCerts, evicting the least recently used host.
type acmeCerts struct {
	mu   sync.Mutex
	m    map[string]*acmeCert // by host
	tick uint64
}

type acmeCert struct {
	keyAuthorization string
	cert             *tls.Certificate
	used             uint64
}

// get returns the validation certificate of ch, building it on first use.
// The key is generated outside the lock, so handshakes for other hosts do
// not wait for it.
func (a *acmeCerts) get(ch *acmeChallenge, now time.Time) (*tls.Certificate, error) {
	if c := a.lookup(ch); c != nil {
		return c, nil
	}
	c, err := tlsALPN01Certificate(ch.host, ch.keyAuthorization, now, ch.expiresAt)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.m[ch.host]; e != nil && e.keyAuthorization == ch.keyAuthorization {
		// A concurrent handshake built one first; serve the same one.
		a.tick++
		e.used = a.tick
		return e.cert, nil
	}
	if a.m == nil {
		a.m = map[string]*acmeCert{}
	}
	if _, ok := a.m[ch.host]; !ok && len(a.m) >= maxAcmeCerts {
		var oldest string
		for h, e := range a.m {
			if oldest == "" || e.used < a.m[oldest].used {
				oldest = h
			}
		}
		delete(a.m, oldest)
	}
	a.tick++
	a.m[ch.host] = &acmeCert{keyAuthorization: ch.keyAuthorization, cert: c, used: a.tick}
	return c, nil
}

func (a *acmeCerts) lookup(ch *acmeChallenge) *tls.Certificate {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.m[ch.host]; e != nil && e.keyAuthorization == ch.keyAuthorization {
		a.tick++
		e.used = a.tick
		return e.cert
	}
	return nil
}

// tlsALPN01Certificate builds the RFC 8737 validation certificate for host
// with a new throwaway key that stays in memory: self-signed, exactly one
// dNSName, and the critical id-pe-acmeIdentifier extension whose value is
// the DER OCTET STRING of the SHA-256 digest of the key authorization.
func tlsALPN01Certificate(host, keyAuthorization string, now, expires time.Time) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(keyAuthorization))
	value, err := asn1.Marshal(sum[:])
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:    serial,
		Subject:         pkix.Name{CommonName: host},
		DNSNames:        []string{host},
		NotBefore:       now.Add(-time.Hour),
		NotAfter:        expires.Add(time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{{Id: idPeAcmeIdentifier, Critical: true, Value: value}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// acmeTLSConfig answers one TLS-ALPN-01 validation handshake: TLS 1.2 or
// later, acme-tls/1 selected, the validation certificate of ch. The
// connection is closed after the handshake (handlePublic).
func (e *Edge) acmeTLSConfig(ch *acmeChallenge) (*tls.Config, error) {
	cert, err := e.acmeCerts.get(ch, e.clock())
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{ALPNACME},
		Certificates: []tls.Certificate{*cert},
		// Nothing is served on the connection; no session to resume.
		SessionTicketsDisabled: true,
	}, nil
}
