package edge

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// Config is one immutable configuration revision of the data plane, built
// from the WatchConfig snapshot and the deltas after it (section 6.2). It is
// replaced as a whole; readers never see a partly applied delta.
type Config struct {
	Revision uint64
	// Snapshot is the materialized full configuration. Do not modify.
	Snapshot *edgev1.ConfigSnapshot
	// Skipped lists snapshot entries that could not be used.
	Skipped []error

	apps        map[string]*edgev1.Application // by application ID
	routes      map[string]*edgev1.Route       // by hostname
	appHost     map[string]string              // application ID to hostname
	certs       map[string]*serverCert         // by certificate ID
	rays        map[string]*edgev1.Ray         // by ray ID
	revokedCert map[string]bool                // revoked component certificate serials
	trustPool   *x509.CertPool
	grantKeys   []grant.Key               // IF-5 verification keys
	acme        map[string]*acmeChallenge // TLS-ALPN-01 challenge by host (ADR-0053)
	// SkippedChanges counts delta changes of unknown types that were
	// skipped (ADR-0053 decision 6).
	SkippedChanges int
}

type serverCert struct {
	id       string
	cert     *tls.Certificate
	dnsNames []string
}

// Settings returns the edge settings; never nil.
func (c *Config) Settings() *edgev1.EdgeSettings {
	if s := c.Snapshot.GetSettings(); s != nil {
		return s
	}
	return &edgev1.EdgeSettings{}
}

// Application returns the application with id, or nil.
func (c *Config) Application(id string) *edgev1.Application { return c.apps[id] }

// Route returns the route of hostname (lower case, without port), or nil.
func (c *Config) Route(hostname string) *edgev1.Route { return c.routes[hostname] }

// ApplicationHost returns the public hostname of an application from its
// route, or <slug>.<base-domain>.
func (c *Config) ApplicationHost(app *edgev1.Application) string {
	if h, ok := c.appHost[app.GetApplicationId()]; ok {
		return h
	}
	if app.GetSlug() == "" || c.Settings().GetBaseDomain() == "" {
		return ""
	}
	return app.GetSlug() + "." + c.Settings().GetBaseDomain()
}

// PortalHost returns the portal hostname.
func (c *Config) PortalHost() string {
	if h := c.Settings().GetPortalHostname(); h != "" {
		return strings.ToLower(h)
	}
	if b := c.Settings().GetBaseDomain(); b != "" {
		return "portal." + strings.ToLower(b)
	}
	return ""
}

// IsApplicationHost reports whether hostname serves an HTTP application.
func (c *Config) IsApplicationHost(hostname string) bool {
	r := c.routes[hostname]
	return r != nil && r.GetKind() == edgev1.RouteKind_ROUTE_KIND_APPLICATION
}

// Ray returns the ray with id, or nil.
func (c *Config) Ray(id string) *edgev1.Ray { return c.rays[id] }

// CertificateRevoked reports whether a component certificate serial (lower
// case hex) is on the revocation list of the trust bundle.
func (c *Config) CertificateRevoked(serialHex string) bool { return c.revokedCert[serialHex] }

// GrantKeys returns the IF-5 grant verification keys of the snapshot.
func (c *Config) GrantKeys() []grant.Key { return c.grantKeys }

// TrustPool returns the component CA pool of the trust bundle, or nil when
// the bundle is empty.
func (c *Config) TrustPool() *x509.CertPool { return c.trustPool }

// certificateFor returns the server certificate for hostname: the route's
// certificate, else one whose DNS names name it exactly, else a wildcard
// that covers it. Among several candidates it picks the one that expires
// last, then the lowest ID, so every replica picks the same certificate
// (the sealing key of ADR-0022 depends on it).
func (c *Config) certificateFor(hostname string) *serverCert {
	if r := c.routes[hostname]; r != nil {
		if sc := c.certs[r.GetCertificateId()]; sc != nil {
			return sc
		}
	}
	var exact, wildcard *serverCert
	for _, sc := range c.certs {
		for _, n := range sc.dnsNames {
			if n == hostname {
				exact = preferCert(exact, sc)
			} else if strings.HasPrefix(n, "*.") {
				if i := strings.IndexByte(hostname, '.'); i > 0 && hostname[i+1:] == n[2:] {
					wildcard = preferCert(wildcard, sc)
				}
			}
		}
	}
	if exact != nil {
		return exact
	}
	return wildcard
}

func preferCert(cur, cand *serverCert) *serverCert {
	if cur == nil {
		return cand
	}
	a, b := cur.cert.Leaf.NotAfter, cand.cert.Leaf.NotAfter
	if b.After(a) || (b.Equal(a) && cand.id < cur.id) {
		return cand
	}
	return cur
}

// ConfigStore holds the current Config.
type ConfigStore struct {
	cur atomic.Pointer[Config]

	mu        sync.Mutex
	listeners []func(*Config)
}

// Load returns the current configuration, or nil before the first snapshot.
func (s *ConfigStore) Load() *Config { return s.cur.Load() }

// Revision returns the current revision, or 0.
func (s *ConfigStore) Revision() uint64 {
	if c := s.cur.Load(); c != nil {
		return c.Revision
	}
	return 0
}

// OnChange registers fn, called after every applied revision.
func (s *ConfigStore) OnChange(fn func(*Config)) {
	s.mu.Lock()
	s.listeners = append(s.listeners, fn)
	s.mu.Unlock()
}

// Apply applies one WatchConfig message. first is true for the first
// message of a stream, which must be a snapshot. A message that cannot be
// applied leaves the configuration unchanged; the caller reconnects and
// receives a new snapshot (section 6.2).
func (s *ConfigStore) Apply(resp *edgev1.WatchConfigResponse, first bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var snap *edgev1.ConfigSnapshot
	skipped := 0
	switch u := resp.GetUpdate().(type) {
	case *edgev1.WatchConfigResponse_Snapshot:
		snap = proto.Clone(u.Snapshot).(*edgev1.ConfigSnapshot)
	case *edgev1.WatchConfigResponse_Delta:
		prev := s.cur.Load()
		if first || prev == nil {
			return errors.New("edge: configuration delta without a snapshot")
		}
		snap = proto.Clone(prev.Snapshot).(*edgev1.ConfigSnapshot)
		skipped = applyDelta(snap, u.Delta)
	default:
		return errors.New("edge: empty configuration message")
	}
	cfg, err := buildConfig(resp.GetRevision(), snap)
	if err != nil {
		return err
	}
	cfg.SkippedChanges = skipped
	s.cur.Store(cfg)
	for _, fn := range s.listeners {
		fn(cfg)
	}
	return nil
}

// applyDelta applies the changes of d to snap and returns how many it
// skipped: a change whose type this build does not know (a newer control
// plane) is skipped and the rest applied (ADR-0053 decision 6). Snapshots
// already ignore unknown fields the same way.
func applyDelta(snap *edgev1.ConfigSnapshot, d *edgev1.ConfigDelta) int {
	skipped := 0
	for _, ch := range d.GetChanges() {
		switch c := ch.GetChange().(type) {
		case *edgev1.ConfigChange_UpsertApplication:
			snap.Applications = upsert(snap.Applications, c.UpsertApplication, (*edgev1.Application).GetApplicationId)
		case *edgev1.ConfigChange_DeleteApplicationId:
			snap.Applications = remove(snap.Applications, c.DeleteApplicationId, (*edgev1.Application).GetApplicationId)
		case *edgev1.ConfigChange_UpsertRoute:
			snap.Routes = upsert(snap.Routes, c.UpsertRoute, (*edgev1.Route).GetHostname)
		case *edgev1.ConfigChange_DeleteRouteHostname:
			snap.Routes = remove(snap.Routes, c.DeleteRouteHostname, (*edgev1.Route).GetHostname)
		case *edgev1.ConfigChange_UpsertRayGroup:
			snap.RayGroups = upsert(snap.RayGroups, c.UpsertRayGroup, (*edgev1.RayGroup).GetRayGroupId)
		case *edgev1.ConfigChange_DeleteRayGroupId:
			snap.RayGroups = remove(snap.RayGroups, c.DeleteRayGroupId, (*edgev1.RayGroup).GetRayGroupId)
		case *edgev1.ConfigChange_UpsertServerCertificate:
			snap.ServerCertificates = upsert(snap.ServerCertificates, c.UpsertServerCertificate, (*edgev1.ServerCertificate).GetCertificateId)
		case *edgev1.ConfigChange_DeleteServerCertificateId:
			snap.ServerCertificates = remove(snap.ServerCertificates, c.DeleteServerCertificateId, (*edgev1.ServerCertificate).GetCertificateId)
		case *edgev1.ConfigChange_UpsertIdentityProvider:
			snap.IdentityProviders = upsert(snap.IdentityProviders, c.UpsertIdentityProvider, (*edgev1.IdentityProvider).GetIdpId)
		case *edgev1.ConfigChange_DeleteIdentityProviderId:
			snap.IdentityProviders = remove(snap.IdentityProviders, c.DeleteIdentityProviderId, (*edgev1.IdentityProvider).GetIdpId)
		case *edgev1.ConfigChange_ReplaceSettings:
			snap.Settings = c.ReplaceSettings
		case *edgev1.ConfigChange_ReplaceTrustBundle:
			snap.TrustBundle = c.ReplaceTrustBundle
		case *edgev1.ConfigChange_ReplaceGrantKeys:
			snap.GrantKeys = c.ReplaceGrantKeys
		case *edgev1.ConfigChange_ReplaceTunnelMap:
			snap.TunnelMap = c.ReplaceTunnelMap
		case *edgev1.ConfigChange_UpsertAcmeChallenge:
			snap.AcmeChallenges = upsert(snap.AcmeChallenges, c.UpsertAcmeChallenge, acmeKey)
		case *edgev1.ConfigChange_DeleteAcmeChallenge:
			snap.AcmeChallenges = remove(snap.AcmeChallenges, c.DeleteAcmeChallenge.GetHost()+"/"+c.DeleteAcmeChallenge.GetToken(), acmeKey)
		default:
			skipped++
		}
	}
	return skipped
}

// acmeKey is the key of an ACME challenge: host and token.
func acmeKey(c *edgev1.AcmeChallenge) string { return c.GetHost() + "/" + c.GetToken() }

func upsert[T any](list []T, v T, key func(T) string) []T {
	k := key(v)
	for i, x := range list {
		if key(x) == k {
			list[i] = v
			return list
		}
	}
	return append(list, v)
}

func remove[T any](list []T, k string, key func(T) string) []T {
	out := list[:0]
	for _, x := range list {
		if key(x) != k {
			out = append(out, x)
		}
	}
	return out
}

func buildConfig(revision uint64, snap *edgev1.ConfigSnapshot) (*Config, error) {
	c := &Config{
		Revision:    revision,
		Snapshot:    snap,
		apps:        map[string]*edgev1.Application{},
		routes:      map[string]*edgev1.Route{},
		appHost:     map[string]string{},
		certs:       map[string]*serverCert{},
		rays:        map[string]*edgev1.Ray{},
		revokedCert: map[string]bool{},
	}
	for _, a := range snap.GetApplications() {
		c.apps[a.GetApplicationId()] = a
	}
	for _, r := range snap.GetRoutes() {
		h := strings.ToLower(r.GetHostname())
		c.routes[h] = r
		if r.GetKind() == edgev1.RouteKind_ROUTE_KIND_APPLICATION && r.GetApplicationId() != "" {
			c.appHost[r.GetApplicationId()] = h
		}
	}
	for _, sc := range snap.GetServerCertificates() {
		parsed, err := parseServerCertificate(sc)
		if err != nil {
			// One bad certificate must not stop every other configuration
			// update (ray state, revoked serials).
			c.Skipped = append(c.Skipped, fmt.Errorf("server certificate %s: %w", sc.GetCertificateId(), err))
			continue
		}
		c.certs[sc.GetCertificateId()] = parsed
	}
	for _, g := range snap.GetRayGroups() {
		for _, k := range g.GetRays() {
			c.rays[k.GetRayId()] = k
		}
	}
	for _, k := range snap.GetGrantKeys().GetKeys() {
		if len(k.GetPublicKey()) != ed25519.PublicKeySize || k.GetKeyId() == "" {
			c.Skipped = append(c.Skipped, fmt.Errorf("grant key %q: not an Ed25519 public key", k.GetKeyId()))
			continue
		}
		c.grantKeys = append(c.grantKeys, grant.Key{KID: k.GetKeyId(), Public: ed25519.PublicKey(k.GetPublicKey()),
			NotBefore: k.GetNotBefore().AsTime(), NotAfter: k.GetNotAfter().AsTime()})
	}
	var skippedACME []error
	c.acme, skippedACME = buildAcmeChallenges(snap.GetAcmeChallenges())
	c.Skipped = append(c.Skipped, skippedACME...)
	tb := snap.GetTrustBundle()
	for _, s := range tb.GetRevokedCertificateSerials() {
		c.revokedCert[strings.ToLower(s)] = true
	}
	if len(tb.GetComponentCaCertificates()) > 0 {
		c.trustPool = x509.NewCertPool()
		for _, der := range tb.GetComponentCaCertificates() {
			ca, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("edge: trust bundle: %w", err)
			}
			c.trustPool.AddCert(ca)
		}
	}
	return c, nil
}

func parseServerCertificate(sc *edgev1.ServerCertificate) (*serverCert, error) {
	if len(sc.GetCertificateChain()) == 0 {
		return nil, errors.New("empty chain")
	}
	leaf, err := x509.ParseCertificate(sc.GetCertificateChain()[0])
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(sc.GetPrivateKey())
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	cert := &tls.Certificate{Certificate: sc.GetCertificateChain(), PrivateKey: key, Leaf: leaf}
	names := sc.GetDnsNames()
	if len(names) == 0 {
		names = leaf.DNSNames
	}
	lower := make([]string, len(names))
	for i, n := range names {
		lower[i] = strings.ToLower(n)
	}
	return &serverCert{id: sc.GetCertificateId(), cert: cert, dnsNames: lower}, nil
}
