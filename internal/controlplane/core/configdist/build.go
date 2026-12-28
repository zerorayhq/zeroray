// Package configdist builds the data plane configuration and distributes
// it over the WatchConfig stream of the Edge API (IF-2 ConfigService,
// sections 5.1, 5.4 and 6.2).
//
// Configuration is versioned by the revision in config_revisions. Every
// change that affects distributed configuration bumps the revision in its
// own transaction and announces it with NOTIFY; every control plane replica
// listens, rebuilds the snapshot and pushes the difference to each
// connected data plane as a delta. The tunnel map changes independently
// (ADR-0017) and travels as a delta that keeps the revision.
//
// When no change has bumped the revision for ResignAfter, the distributor
// takes one itself (reason "periodic re-sign"), so every ray group's
// configuration is signed again with a fresh issued_at at least once a
// minute; rays use it to tell that the control plane is up and stop
// honoring the degraded grace of expired grants (ADR-0042).
// The issued_at is the later of the replica's clock and the latest
// issued_at recorded in config_revisions, so it never decreases as the
// revision grows, even behind a replica whose clock lags.
package configdist

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// DegradedModeMax is how long data planes extend cached grants while the
// control plane is unreachable (section 5.4, NFR-HA-02).
const DegradedModeMax = 5 * time.Minute

// DrainTimeout is how long ray streams continue after a drain
// starts (section 5.5).
const DrainTimeout = 30 * time.Second

// RayConfigType is the payload type of the signed ray
// configuration (ADR-0003 decision 5).
const RayConfigType = "zeroray.tunnel.v1.RayConfig"

// Sources are the providers of configuration owned by other workstreams.
// A nil source contributes nothing; a nil Policies reader makes every
// application unreachable (FR-POL-01, fail closed).
type Sources struct {
	Policies     contracts.PolicyReader            // WS3
	GrantKeys    contracts.GrantKeySource          // WS3
	Certificates contracts.ServerCertificateSource // WS11
	TrustBundle  contracts.TrustBundleSource       // WS11
	Signer       contracts.ConfigSigner            // WS11
	Identity     contracts.IdentityReader          // WS2
}

// Builder assembles configuration snapshots.
type Builder struct {
	Store      *store.Store
	Sources    Sources
	BaseDomain string
	// Settings returns the current system settings.
	Settings func(ctx context.Context) (adminapi.Settings, error)
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// PrivateRoots are the DER certificates of the private ACME root
	// (FR-CRT-03). They head every trust bundle sent to rays: the
	// group-wide upstream_ca_certificates and every per-application
	// ca_certificates (FR-ACC-07).
	PrivateRoots [][]byte
}

func (b *Builder) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// Build returns the configuration at the current revision, without the
// tunnel map.
func (b *Builder) Build(ctx context.Context) (*edgev1.ConfigSnapshot, uint64, error) {
	// One read-only snapshot, so the revision and the data agree.
	q, err := b.Store.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = q.Rollback(context.WithoutCancel(ctx)) }()
	rev, err := store.CurrentRevision(ctx, q)
	if err != nil {
		return nil, 0, err
	}
	settings, err := b.Settings(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("configdist: settings: %w", err)
	}
	apps, err := store.AllApplications(ctx, q)
	if err != nil {
		return nil, 0, err
	}
	groups, err := store.AllRayGroups(ctx, q)
	if err != nil {
		return nil, 0, err
	}
	rays, err := store.AllRays(ctx, q)
	if err != nil {
		return nil, 0, err
	}
	snap := &edgev1.ConfigSnapshot{
		GeneratedAt: timestamppb.New(b.now()),
		Settings:    b.edgeSettings(settings),
		TrustBundle: &edgev1.TrustBundle{},
		GrantKeys:   &edgev1.GrantKeySet{},
	}
	if s := b.Sources.Certificates; s != nil {
		if snap.ServerCertificates, err = s.ServerCertificates(ctx); err != nil {
			return nil, 0, fmt.Errorf("configdist: server certificates: %w", err)
		}
	}
	if s := b.Sources.TrustBundle; s != nil {
		if snap.TrustBundle, err = s.TrustBundle(ctx); err != nil {
			return nil, 0, fmt.Errorf("configdist: trust bundle: %w", err)
		}
	}
	if s := b.Sources.GrantKeys; s != nil {
		if snap.GrantKeys, err = s.GrantKeys(ctx); err != nil {
			return nil, 0, fmt.Errorf("configdist: grant keys: %w", err)
		}
	}
	if snap.IdentityProviders, err = b.identityProviders(ctx); err != nil {
		return nil, 0, err
	}
	if snap.AcmeChallenges, err = acmeChallenges(ctx, q, b.now()); err != nil {
		return nil, 0, err
	}

	reachable := map[string]bool{}
	for _, a := range apps {
		ok, err := b.reachable(ctx, a)
		if err != nil {
			return nil, 0, err
		}
		reachable[a.ID] = ok
		ea, err := edgeApplication(a, ok)
		if err != nil {
			return nil, 0, err
		}
		snap.Applications = append(snap.Applications, ea)
	}
	snap.Routes = b.routes(snap.Settings, apps, snap.ServerCertificates)

	var settingsBundle string
	if t := settings.UpstreamTrust; t != nil && t.CaBundlePem != nil {
		settingsBundle = *t.CaBundlePem
	}
	upstreamCAs, err := b.trustBundle(settingsBundle)
	if err != nil {
		return nil, 0, fmt.Errorf("configdist: upstream trust bundle: %w", err)
	}
	// One issued_at for every group, never earlier than that of a previous
	// revision, whichever replica signed it (access-grant.md section 2.3).
	var issuedAt time.Time
	if b.Sources.Signer != nil && len(groups) > 0 {
		if issuedAt, err = store.IssueTime(ctx, b.Store.Pool, rev, b.now()); err != nil {
			return nil, 0, fmt.Errorf("configdist: issued_at: %w", err)
		}
	}
	for _, g := range groups {
		eg := &edgev1.RayGroup{RayGroupId: g.ID, Name: g.Name}
		for _, c := range rays {
			if c.RayGroupID == g.ID {
				eg.Rays = append(eg.Rays, &edgev1.Ray{RayId: c.ID, Name: c.Name, State: rayState(c.AdminState)})
			}
		}
		if b.Sources.Signer != nil {
			cfg := &tunnelv1.RayConfig{
				Revision:               rev,
				RayGroupId:             g.ID,
				IssuedAt:               timestamppb.New(issuedAt),
				GrantKeys:              snap.GrantKeys.GetKeys(),
				UpstreamCaCertificates: upstreamCAs,
				DrainTimeout:           durationpb.New(DrainTimeout),
			}
			for _, a := range apps {
				if a.RayGroupID == g.ID && reachable[a.ID] {
					ca, err := b.rayApplication(a)
					if err != nil {
						return nil, 0, err
					}
					cfg.Applications = append(cfg.Applications, ca)
				}
			}
			payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(cfg)
			if err != nil {
				return nil, 0, err
			}
			if eg.RayConfig, err = b.Sources.Signer.Sign(ctx, RayConfigType, payload); err != nil {
				return nil, 0, fmt.Errorf("configdist: sign ray configuration: %w", err)
			}
		}
		snap.RayGroups = append(snap.RayGroups, eg)
	}
	return snap, rev, nil
}

// reachable reports whether an application may be reported as reachable:
// enabled, with an assigned policy that exists and is enabled and of kind
// policy (FR-POL-01, section 7.4 item 5).
func (b *Builder) reachable(ctx context.Context, a store.Application) (bool, error) {
	if !a.Enabled || a.PolicyID == nil || b.Sources.Policies == nil {
		return false, nil
	}
	p, err := b.Sources.Policies.GetPolicy(ctx, *a.PolicyID)
	if errors.Is(err, contracts.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("configdist: policy of application %s: %w", a.ID, err)
	}
	return p.Enabled && p.Kind == adminapi.PolicyKindPolicy, nil
}

func (b *Builder) edgeSettings(s adminapi.Settings) *edgev1.EdgeSettings {
	es := &edgev1.EdgeSettings{
		BaseDomain:      b.BaseDomain,
		DegradedModeMax: durationpb.New(DegradedModeMax),
	}
	if b.BaseDomain != "" {
		es.PortalHostname = "portal." + b.BaseDomain
		es.TunnelHostname = "tunnel." + b.BaseDomain
	}
	if n := s.Recording.Notice; n != nil {
		es.RecordingNotice = map[string]string{"en": n.En, "de": n.De}
	}
	return es
}

func (b *Builder) identityProviders(ctx context.Context) ([]*edgev1.IdentityProvider, error) {
	if b.Sources.Identity == nil {
		return nil, nil
	}
	var out []*edgev1.IdentityProvider
	opts := contracts.ListOptions{Limit: store.MaxLimit}
	for {
		page, err := b.Sources.Identity.ListIdentityProviders(ctx, opts)
		if err != nil {
			return nil, fmt.Errorf("configdist: identity providers: %w", err)
		}
		for _, p := range page.Items {
			if !p.Enabled || p.Id == nil {
				continue
			}
			ip := &edgev1.IdentityProvider{IdpId: p.Id.String(), DisplayName: p.DisplayName}
			if p.EmailDomains != nil {
				ip.EmailDomains = slices.Clone(*p.EmailDomains)
			}
			out = append(out, ip)
		}
		if page.NextCursor == "" {
			return out, nil
		}
		opts.Cursor = page.NextCursor
	}
}

// routes maps the portal, the tunnel endpoint and every HTTP application
// hostname to its server certificate (section 5.4).
func (b *Builder) routes(es *edgev1.EdgeSettings, apps []store.Application, certs []*edgev1.ServerCertificate) []*edgev1.Route {
	if es.GetBaseDomain() == "" {
		return nil
	}
	routes := []*edgev1.Route{
		{Hostname: es.PortalHostname, Kind: edgev1.RouteKind_ROUTE_KIND_PORTAL},
		{Hostname: es.TunnelHostname, Kind: edgev1.RouteKind_ROUTE_KIND_TUNNEL},
	}
	for _, a := range apps {
		if a.Protocol == "http" || a.Protocol == "https" {
			routes = append(routes, &edgev1.Route{Hostname: a.Slug + "." + es.BaseDomain, Kind: edgev1.RouteKind_ROUTE_KIND_APPLICATION, ApplicationId: a.ID})
		}
	}
	for _, r := range routes {
		r.CertificateId = certificateFor(r.Hostname, certs)
	}
	slices.SortFunc(routes, func(x, y *edgev1.Route) int { return strings.Compare(x.Hostname, y.Hostname) })
	return routes
}

// certificateFor returns the certificate covering host, preferring an exact
// name over a wildcard.
func certificateFor(host string, certs []*edgev1.ServerCertificate) string {
	wildcard := ""
	for _, c := range certs {
		for _, n := range c.DnsNames {
			n = strings.ToLower(n)
			if n == host {
				return c.CertificateId
			}
			if rest, ok := strings.CutPrefix(n, "*."); ok && wildcard == "" {
				if i := strings.IndexByte(host, '.'); i > 0 && host[i+1:] == rest {
					wildcard = c.CertificateId
				}
			}
		}
	}
	return wildcard
}

var protocols = map[string]commonv1.ApplicationProtocol{
	"http":   commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTP,
	"https":  commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTPS,
	"rdp":    commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP,
	"vnc":    commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_VNC,
	"ssh":    commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH,
	"telnet": commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_TELNET,
}

type storedHTTP struct {
	TLSVerify             *bool   `json:"tls_verify"`
	TLSServerName         *string `json:"tls_server_name"`
	CABundlePEM           *string `json:"ca_bundle_pem"`
	RequestTimeoutSeconds *int    `json:"request_timeout_seconds"`
	MaxRequestBodyBytes   *int    `json:"max_request_body_bytes"`
	IdentityHeaders       *bool   `json:"identity_headers"`
	PreserveHost          *bool   `json:"preserve_host"`
}

type storedRemote struct {
	Recording *struct {
		Mode *string `json:"mode"`
	} `json:"recording"`
}

// edgeApplication is the data plane view: no target and no credentials
// (section 8.4). An unreachable application is sent disabled, so the data
// plane denies it (FR-POL-01).
func edgeApplication(a store.Application, reachable bool) (*edgev1.Application, error) {
	ea := &edgev1.Application{
		ApplicationId: a.ID,
		Name:          a.Name,
		Slug:          a.Slug,
		Protocol:      protocols[a.Protocol],
		RayGroupId:    a.RayGroupID,
		Enabled:       reachable,
	}
	if a.HTTPOptions != nil {
		var h storedHTTP
		if err := json.Unmarshal(a.HTTPOptions, &h); err != nil {
			return nil, err
		}
		ho := &edgev1.HttpOptions{}
		if h.MaxRequestBodyBytes != nil {
			ho.MaxRequestBytes = int64(*h.MaxRequestBodyBytes)
		}
		if h.RequestTimeoutSeconds != nil {
			ho.ResponseHeaderTimeout = durationpb.New(time.Duration(*h.RequestTimeoutSeconds) * time.Second)
		}
		ho.InjectIdentityHeaders = h.IdentityHeaders != nil && *h.IdentityHeaders
		if h.PreserveHost == nil || !*h.PreserveHost {
			ho.UpstreamHostHeader = a.TargetHost
		}
		ho.TargetPort = port(a.TargetPort)
		ea.Http = ho
	}
	if a.RemoteOptions != nil {
		var r storedRemote
		if err := json.Unmarshal(a.RemoteOptions, &r); err != nil {
			return nil, err
		}
		ea.RecordingMode = edgev1.RecordingMode_RECORDING_MODE_OFF
		if r.Recording != nil && r.Recording.Mode != nil {
			switch *r.Recording.Mode {
			case "on":
				ea.RecordingMode = edgev1.RecordingMode_RECORDING_MODE_ON
			case "required":
				ea.RecordingMode = edgev1.RecordingMode_RECORDING_MODE_REQUIRED
			}
		}
	}
	return ea, nil
}

// rayApplication is one entry of the ray's target allow-list
// (FR-CON-04).
func (b *Builder) rayApplication(a store.Application) (*tunnelv1.RayApplication, error) {
	ca := &tunnelv1.RayApplication{
		ApplicationId: a.ID,
		Protocol:      protocols[a.Protocol],
		TargetHost:    a.TargetHost,
		TargetPort:    port(a.TargetPort),
	}
	if a.Protocol == "https" {
		ca.TlsVerify = true
		if a.HTTPOptions != nil {
			var h storedHTTP
			if err := json.Unmarshal(a.HTTPOptions, &h); err != nil {
				return nil, err
			}
			if h.TLSVerify != nil {
				ca.TlsVerify = *h.TLSVerify
			}
			if h.TLSServerName != nil {
				ca.TlsServerName = *h.TLSServerName
			}
			// A bundle of its own replaces the settings bundle for this
			// application only; the private root stays in (FR-ACC-07).
			if h.CABundlePEM != nil && strings.TrimSpace(*h.CABundlePEM) != "" {
				certs, err := b.trustBundle(*h.CABundlePEM)
				if err != nil {
					return nil, fmt.Errorf("configdist: trust bundle of application %s: %w", a.ID, err)
				}
				ca.CaCertificates = certs
			}
		}
	}
	return ca, nil
}

func rayState(s string) edgev1.RayState {
	switch s {
	case store.RayActive:
		return edgev1.RayState_RAY_STATE_ACTIVE
	case store.RayDisabled:
		return edgev1.RayState_RAY_STATE_DISABLED
	default:
		return edgev1.RayState_RAY_STATE_REVOKED
	}
}

// trustBundle returns the private roots followed by the certificates of a
// PEM bundle, each certificate once.
func (b *Builder) trustBundle(bundle string) ([][]byte, error) {
	certs, err := ParseCertificates(bundle)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, c := range slices.Concat(b.PrivateRoots, certs) {
		if !slices.ContainsFunc(out, func(o []byte) bool { return bytes.Equal(o, c) }) {
			out = append(out, c)
		}
	}
	return out, nil
}

// ParseCertificates decodes the CERTIFICATE blocks of a PEM bundle to DER,
// skipping other blocks; an empty bundle yields none.
func ParseCertificates(bundle string) ([][]byte, error) {
	var out [][]byte
	rest := []byte(bundle)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return out, nil
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
			return nil, err
		}
		out = append(out, blk.Bytes)
	}
}

// port converts a stored target port (1 to 65535 by table constraint).
func port(p int) uint32 {
	if p < 0 || p > 65535 {
		return 0
	}
	return uint32(p)
}

// acmeChallenges returns the pending ACME challenges that have not expired
// (ADR-0053); WatchConfig sends them only to data planes with
// CapabilityAcmeChallenges.
func acmeChallenges(ctx context.Context, q store.Querier, now time.Time) ([]*edgev1.AcmeChallenge, error) {
	rows, err := store.ActiveAcmeChallenges(ctx, q, now)
	if err != nil {
		return nil, fmt.Errorf("configdist: acme challenges: %w", err)
	}
	out := make([]*edgev1.AcmeChallenge, 0, len(rows))
	for _, c := range rows {
		out = append(out, &edgev1.AcmeChallenge{Host: c.Host, Token: c.Token, Type: edgev1.AcmeChallengeType(c.Type),
			KeyAuthorization: c.KeyAuthorization, ExpiresAt: timestamppb.New(c.ExpiresAt)})
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}
