package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
)

// googleCloudDNS is the name certificates select the Cloud DNS provider
// by (acme.dns_provider, ADR-0045 decision 7).
const googleCloudDNS = "google-cloud-dns"

// acmeTimeout bounds one ACME HTTP request.
const acmeTimeout = 30 * time.Second

// acmeHTTPClient returns the HTTP client of WS11's ACME client: it trusts
// the system roots and the private ACME root of upstream_trust
// (FR-CRT-03, ADR-0045 decision 8, ADR-0056), so certificates can come
// from the deployment's step-ca as well as from a public CA.
func acmeHTTPClient(cfg *Config) (*http.Client, error) {
	roots, err := cfg.UpstreamTrust.privateRoots()
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, der := range roots {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("upstream_trust.private_ca_file: %w", err)
		}
		pool.AddCert(c)
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: t, Timeout: acmeTimeout}, nil
}

// dnsProviders returns the DNS-01 providers of pki.acme.dns_providers
// by name (ADR-0045 decision 7).
func dnsProviders(ctx context.Context, c ACMEConfig) (map[string]pki.DNSProvider, error) {
	out := map[string]pki.DNSProvider{}
	for name, p := range c.DNSProviders {
		if name != googleCloudDNS {
			return nil, fmt.Errorf("pki.acme.dns_providers: unknown provider %q (built in: %s)", name, googleCloudDNS)
		}
		if p.Project == "" || p.ManagedZone == "" {
			return nil, fmt.Errorf("pki.acme.dns_providers.%s: project and managed_zone are both required", name)
		}
		dp, err := pki.NewGoogleCloudDNS(ctx, pki.GoogleCloudDNSConfig{Project: p.Project, ManagedZone: p.ManagedZone, CredentialsFile: p.CredentialsFile})
		if err != nil {
			return nil, fmt.Errorf("pki.acme.dns_providers.%s: %w", name, err)
		}
		out[name] = dp
	}
	return out, nil
}

// dataPlaneChallenges is WS11's pki.ChallengePublisher over WS1's
// challenge distribution (ADR-0053 decision 7, ADR-0076): TLS-ALPN-01
// challenges travel in the IF-2 configuration to every data plane replica,
// which answers them on port 443. HTTP-01 is not offered (ADR-0053
// decision 1).
type dataPlaneChallenges struct{ a *configdist.AcmeChallenges }

var (
	_ pki.ChallengePublisher = dataPlaneChallenges{}
	_ pki.ChallengeTypes     = dataPlaneChallenges{}
	_ pki.ChallengeReadiness = dataPlaneChallenges{}
)

// NotReady reports a connected data plane replica without the capability,
// so createCertificate refuses tls-alpn-01 at once (IF-1, ADR-0053
// decision 5).
func (p dataPlaneChallenges) NotReady(ctx context.Context, t string) (string, error) {
	if t != pki.ChallengeTLSALPN01 {
		return "", nil
	}
	return p.a.NotReady(ctx)
}

// Supports reports TLS-ALPN-01 only.
func (dataPlaneChallenges) Supports(t string) bool { return t == pki.ChallengeTLSALPN01 }

// Present publishes the challenge and returns once every connected data
// plane replica serves it.
func (p dataPlaneChallenges) Present(ctx context.Context, ch pki.Challenge) error {
	if ch.Type != pki.ChallengeTLSALPN01 {
		return fmt.Errorf("acme: the data planes do not answer %s challenges", ch.Type)
	}
	return p.a.Publish(ctx, &edgev1.AcmeChallenge{
		Host: ch.Host, Token: ch.Token, Type: edgev1.AcmeChallengeType_ACME_CHALLENGE_TYPE_TLS_ALPN_01,
		KeyAuthorization: ch.KeyAuthorization, ExpiresAt: timestamppb.New(ch.ExpiresAt),
	})
}

// CleanUp withdraws the challenge.
func (p dataPlaneChallenges) CleanUp(ctx context.Context, ch pki.Challenge) error {
	return p.a.Withdraw(ctx, ch.Host, ch.Token)
}
