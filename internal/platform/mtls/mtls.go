// Package mtls builds the TLS configurations used between ZeroRay
// components and toward users (specification section 8.2, NFR-SEC-01).
//
// Every configuration produced here negotiates TLS 1.3 only, except
// LegacyTargetClientConfig, which rays use toward legacy targets and
// which allows TLS 1.2 with AEAD suites.
//
// Component identity is a SPIFFE-style URI SAN in the X.509 certificate issued
// by the internal CA: spiffe://zeroray/<role>/<name>. Mutual TLS peers are
// verified against the configured CA pool and then authorized by identity; DNS
// names are not used for component authentication, because the control plane
// dials data plane replicas by address (section 5.13).
//
// Control plane replicas are spiffe://zeroray/controlplane/<replica> and
// are pinned by role. The grant and configuration signing key has its own
// role, spiffe://zeroray/signer/grant (ADR-0003): its certificate carries
// only the ZeroRay signing extended key usage, never serverAuth or
// clientAuth, and the TLS configurations here refuse the signer role as a
// peer even if an authorizer would allow it.
package mtls

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// TrustDomain is the SPIFFE trust domain of all component identities.
const TrustDomain = "zeroray"

// Role is the kind of component an identity belongs to.
type Role string

// Component roles.
const (
	RoleControlPlane Role = "controlplane"
	RoleDataPlane    Role = "dataplane"
	RoleRay          Role = "ray"
	// RoleSigner is the identity of the control plane signing key for access
	// grants and SignedMessage envelopes. It is not a TLS identity.
	RoleSigner Role = "signer"
)

// Valid reports whether r is a known role.
func (r Role) Valid() bool {
	return r == RoleControlPlane || r == RoleDataPlane || r == RoleRay || r == RoleSigner
}

// TLSPeer reports whether identities of role r may authenticate a TLS
// connection. The signer role may not.
func (r Role) TLSPeer() bool {
	return r == RoleControlPlane || r == RoleDataPlane || r == RoleRay
}

// SignerID is the identity in the signer certificate that certifies the
// current grant and configuration signing key (ADR-0003, decision 5).
var SignerID = ID{Role: RoleSigner, Name: "grant"}

// RootEndorsementID is the identity of an endorsement signer certificate: a
// certificate that the previous component CA root issues for the current
// signing key during a root rotation (ADR-0094). It verifies only
// zeroray.tunnel.v1.RootRotation messages; VerifySigner and VerifySignerAt
// refuse it, so it cannot sign configurations, grants or anything else.
var RootEndorsementID = ID{Role: RoleSigner, Name: "root-endorsement"}

// OIDExtKeyUsageSigning is the only extended key usage of the signer
// certificate: id-kp-documentSigning (RFC 9336, 1.3.6.1.5.5.7.3.36). Access
// grants and SignedMessage envelopes are signed documents. A certificate with
// this usage and no other cannot pass TLS client or server verification,
// which requires clientAuth or serverAuth.
var OIDExtKeyUsageSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}

// ID is a component identity.
type ID struct {
	Role Role
	Name string
}

// String returns spiffe://zeroray/<role>/<name>.
func (id ID) String() string {
	return "spiffe://" + TrustDomain + "/" + string(id.Role) + "/" + id.Name
}

// URL returns the identity as a URL for x509.Certificate.URIs.
func (id ID) URL() *url.URL {
	return &url.URL{Scheme: "spiffe", Host: TrustDomain, Path: "/" + string(id.Role) + "/" + id.Name}
}

// Validate checks role and name. A name is 1 to 128 characters from
// [A-Za-z0-9._-] and does not start with '.'.
func (id ID) Validate() error {
	if !id.Role.Valid() {
		return fmt.Errorf("mtls: unknown role %q", id.Role)
	}
	if id.Name == "" || len(id.Name) > 128 || strings.HasPrefix(id.Name, ".") {
		return fmt.Errorf("mtls: invalid name %q", id.Name)
	}
	for _, c := range id.Name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
		default:
			return fmt.Errorf("mtls: invalid character %q in name %q", c, id.Name)
		}
	}
	return nil
}

// ParseID parses spiffe://zeroray/<role>/<name>.
func ParseID(s string) (ID, error) {
	u, err := url.Parse(s)
	if err != nil {
		return ID{}, fmt.Errorf("mtls: parse identity: %w", err)
	}
	return idFromURL(u)
}

func idFromURL(u *url.URL) (ID, error) {
	if u.Scheme != "spiffe" || u.Host != TrustDomain || u.User != nil || u.RawQuery != "" ||
		u.Fragment != "" || u.Opaque != "" || u.Port() != "" {
		return ID{}, fmt.Errorf("mtls: %q is not an %s SPIFFE identity", u.String(), TrustDomain)
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) != 2 {
		return ID{}, fmt.Errorf("mtls: identity %q must have the form spiffe://%s/<role>/<name>", u.String(), TrustDomain)
	}
	id := ID{Role: Role(parts[0]), Name: parts[1]}
	if err := id.Validate(); err != nil {
		return ID{}, err
	}
	return id, nil
}

// IDFromCert returns the identity in cert. The certificate must carry exactly
// one URI SAN, and it must be an zeroray SPIFFE identity.
func IDFromCert(cert *x509.Certificate) (ID, error) {
	if cert == nil {
		return ID{}, errors.New("mtls: no peer certificate")
	}
	if len(cert.URIs) != 1 {
		return ID{}, fmt.Errorf("mtls: certificate has %d URI SANs, want exactly 1", len(cert.URIs))
	}
	return idFromURL(cert.URIs[0])
}

// Authorizer decides whether a verified peer identity may connect.
type Authorizer func(ID) error

// AllowRoles authorizes any identity with one of roles.
func AllowRoles(roles ...Role) Authorizer {
	return func(id ID) error {
		if slices.Contains(roles, id.Role) {
			return nil
		}
		return fmt.Errorf("mtls: role %q is not allowed (want one of %v)", id.Role, roles)
	}
}

// AllowID authorizes exactly one identity.
func AllowID(want ID) Authorizer {
	return func(id ID) error {
		if id == want {
			return nil
		}
		return fmt.Errorf("mtls: identity %s is not allowed (want %s)", id, want)
	}
}

// ServerConfig returns a TLS 1.3 server configuration with certificates from
// getCert. It does not request client certificates; use MutualServerConfig
// for component links.
func ServerConfig(getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: getCert,
	}
}

// MutualServerConfig returns a TLS 1.3 server configuration that requires a
// client certificate issued by clientCAs and authorizes its identity.
func MutualServerConfig(getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error), clientCAs *x509.CertPool, authorize Authorizer) (*tls.Config, error) {
	if clientCAs == nil || authorize == nil {
		return nil, errors.New("mtls: client CA pool and authorizer are required")
	}
	cfg := ServerConfig(getCert)
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.ClientCAs = clientCAs
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("mtls: client presented no certificate")
		}
		id, err := IDFromCert(cs.PeerCertificates[0])
		if err != nil {
			return err
		}
		return authorizeTLSPeer(id, authorize)
	}
	return cfg, nil
}

// MutualClientConfig returns a TLS 1.3 client configuration that presents the
// certificate from getClientCert, verifies the server chain against rootCAs
// and authorizes the server's identity. Hostnames are not checked; identity is
// (see the package documentation).
func MutualClientConfig(getClientCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error), rootCAs *x509.CertPool, authorize Authorizer) (*tls.Config, error) {
	if rootCAs == nil || authorize == nil {
		return nil, errors.New("mtls: root CA pool and authorizer are required")
	}
	return &tls.Config{
		MinVersion:           tls.VersionTLS13,
		GetClientCertificate: getClientCert,
		// The standard hostname check is replaced by chain verification and
		// identity authorization in VerifyConnection, which runs for every
		// handshake including resumed ones.
		InsecureSkipVerify: true, // #nosec G402 -- chain and identity are verified in VerifyConnection.
		VerifyConnection: func(cs tls.ConnectionState) error {
			id, err := VerifyPeer(cs.PeerCertificates, rootCAs, x509.ExtKeyUsageServerAuth)
			if err != nil {
				return err
			}
			return authorizeTLSPeer(id, authorize)
		},
	}, nil
}

// authorizeTLSPeer refuses roles that are not TLS identities before asking
// the authorizer.
func authorizeTLSPeer(id ID, authorize Authorizer) error {
	if !id.Role.TLSPeer() {
		return fmt.Errorf("mtls: role %q is not a TLS identity", id.Role)
	}
	return authorize(id)
}

// VerifyPeer verifies a peer chain (leaf first) against roots for usage and
// returns the leaf identity.
func VerifyPeer(chain []*x509.Certificate, roots *x509.CertPool, usage x509.ExtKeyUsage) (ID, error) {
	if len(chain) == 0 {
		return ID{}, errors.New("mtls: peer presented no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{usage},
	}); err != nil {
		return ID{}, fmt.Errorf("mtls: verify peer certificate: %w", err)
	}
	return IDFromCert(chain[0])
}

// LegacyTargetClientConfig is for rays dialing HTTPS targets that do not
// support TLS 1.3: TLS 1.2 is allowed with ECDHE and AEAD suites only
// (section 8.2). Server names are verified normally against rootCAs, which
// include the private ACME root (FR-CRT-03).
func LegacyTargetClientConfig(serverName string, rootCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: serverName,
		RootCAs:    rootCAs,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}
}

// VerifySigner verifies the signer certificate chain of a SignedMessage or
// grant key (leaf first, ADR-0003 decision 5) against the internal component
// CA roots and returns the leaf's Ed25519 public key. The leaf must carry the
// identity SignerID, the extended key usage OIDExtKeyUsageSigning and no
// other extended key usage, and the digitalSignature key usage.
func VerifySigner(chain []*x509.Certificate, roots *x509.CertPool) (ed25519.PublicKey, error) {
	return VerifySignerAt(chain, roots, time.Time{})
}

// VerifySignerAt is VerifySigner with the certificate validity checked at
// the given time instead of now; the zero time means now. Only payloads whose
// contract names the time to validate at use another time, for example
// zeroray.tunnel.v1.RayRevocation at its issued_at (ADR-0094).
func VerifySignerAt(chain []*x509.Certificate, roots *x509.CertPool, at time.Time) (ed25519.PublicKey, error) {
	return VerifySignerIdentity(chain, roots, at, SignerID)
}

// VerifySignerIdentity is VerifySignerAt with the leaf identity that the
// caller accepts: SignerID, or RootEndorsementID for the RootRotation check
// of ADR-0094 only. It returns the leaf's Ed25519 public key.
func VerifySignerIdentity(chain []*x509.Certificate, roots *x509.CertPool, at time.Time, want ID) (ed25519.PublicKey, error) {
	if len(chain) == 0 {
		return nil, errors.New("mtls: no signer certificate")
	}
	leaf := chain[0]
	if len(leaf.ExtKeyUsage) != 0 || len(leaf.UnknownExtKeyUsage) != 1 || !leaf.UnknownExtKeyUsage[0].Equal(OIDExtKeyUsageSigning) {
		return nil, errors.New("mtls: signer certificate must carry only the document signing extended key usage")
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, errors.New("mtls: signer certificate lacks the digitalSignature key usage")
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("mtls: verify signer certificate: %w", err)
	}
	id, err := IDFromCert(leaf)
	if err != nil {
		return nil, err
	}
	if id != want {
		return nil, fmt.Errorf("mtls: signer certificate identity %s, want %s", id, want)
	}
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("mtls: signer certificate key is not Ed25519")
	}
	return pub, nil
}
