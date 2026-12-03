package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// oidcClient is the OIDC view of one identity provider version: discovered
// endpoints and the ID token verifier. The client secret is not kept here;
// it is opened from the database for each token request.
type oidcClient struct {
	version    int64
	provider   *oidc.Provider
	endSession string
	revocation string
	fetchedAt  time.Time
	issuer     string
}

// discoveryTTL bounds how long discovered metadata is reused. Signing keys
// are refreshed by the key set itself when an unknown key ID appears.
const discoveryTTL = time.Hour

// providerCache keeps one oidcClient per identity provider and reloads it
// when the provider row changes (version) or the metadata is stale.
type providerCache struct {
	s  *Service
	mu sync.Mutex
	m  map[string]*oidcClient
}

func newProviderCache(s *Service) *providerCache {
	return &providerCache{s: s, m: map[string]*oidcClient{}}
}

// get returns the OIDC client for p, discovering it when needed.
func (c *providerCache) get(ctx context.Context, p *idpRow) (*oidcClient, error) {
	c.mu.Lock()
	cl, ok := c.m[p.ID]
	c.mu.Unlock()
	if ok && cl.version == p.Version && cl.issuer == p.Issuer && c.s.now().Sub(cl.fetchedAt) < discoveryTTL {
		return cl, nil
	}
	if err := c.s.checkIssuer(p.Issuer); err != nil {
		return nil, err
	}
	dctx := oidc.ClientContext(ctx, c.s.http)
	prov, err := oidc.NewProvider(dctx, p.Issuer)
	if err != nil {
		return nil, fmt.Errorf("identity: discovery for provider %s: %w", p.ID, err)
	}
	var extra struct {
		EndSession string `json:"end_session_endpoint"`
		Revocation string `json:"revocation_endpoint"`
	}
	_ = prov.Claims(&extra)
	cl = &oidcClient{
		version:    p.Version,
		provider:   prov,
		endSession: extra.EndSession,
		revocation: extra.Revocation,
		fetchedAt:  c.s.now(),
		issuer:     p.Issuer,
	}
	c.mu.Lock()
	c.m[p.ID] = cl
	c.mu.Unlock()
	return cl, nil
}

// forget drops the cached client of a provider (after an update or delete).
func (c *providerCache) forget(id string) {
	c.mu.Lock()
	delete(c.m, id)
	c.mu.Unlock()
}

// checkIssuer enforces https issuers unless development mode allows http.
func (s *Service) checkIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return fmt.Errorf("identity: issuer %q is not an absolute URL", issuer)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if s.cfg.AllowInsecureIssuers {
			return nil
		}
	}
	return fmt.Errorf("identity: issuer %q must use https", issuer)
}

// oauthConfig builds the OAuth 2.0 client configuration for a login.
func (s *Service) oauthConfig(ctx context.Context, p *idpRow, cl *oidcClient, admin bool, redirectURI string) (*oauth2.Config, error) {
	secret, err := s.clientSecret(ctx, p, admin)
	if err != nil {
		return nil, err
	}
	clientID := p.ClientID
	if admin {
		if p.AdminClientID == nil {
			return nil, errors.New("identity: provider has no admin client")
		}
		clientID = *p.AdminClientID
	}
	scopes := p.Scopes
	if len(scopes) == 0 {
		scopes = defaultScopes
	}
	return &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: secret,
		Endpoint:     cl.provider.Endpoint(),
		RedirectURL:  redirectURI,
		Scopes:       scopes,
	}, nil
}

// verifier returns the ID token verifier for a client ID.
func (cl *oidcClient) verifier(clientID string, now func() time.Time) *oidc.IDTokenVerifier {
	return cl.provider.Verifier(&oidc.Config{ClientID: clientID, Now: now})
}

// idClaims are the claims read from a verified ID token or the userinfo
// response, according to the provider's claim mapping.
type idClaims struct {
	Subject     string
	Username    string
	Email       string
	DisplayName string
	Groups      []string
	AMR         []string
	ACR         string
	// TenantID is the Entra ID tid claim.
	TenantID string
	// LoginHint is the Entra ID optional login_hint claim, an opaque value
	// that logout passes as logout_hint (ADR-0062).
	LoginHint string
	// GroupsPresent is false when the groups claim is missing, which differs
	// from an empty list only for diagnostics.
	GroupsPresent bool
	// Overage is true when Entra ID reports more groups than fit into the
	// token (_claim_names.groups).
	Overage bool
	// PersonKey is the stable person identifier (ADR-0069 decision 5), ""
	// when the claims lack it; set with personKeyFrom.
	PersonKey string
}

// parseClaims maps raw claims to idClaims.
func parseClaims(raw map[string]json.RawMessage, m claimMapping) idClaims {
	var c idClaims
	str := func(name string) string {
		if name == "" {
			return ""
		}
		var v string
		if b, ok := raw[name]; ok {
			_ = json.Unmarshal(b, &v)
		}
		return v
	}
	strs := func(name string) ([]string, bool) {
		b, ok := raw[name]
		if !ok || name == "" {
			return nil, false
		}
		var list []string
		if json.Unmarshal(b, &list) == nil {
			return list, true
		}
		var one string
		if json.Unmarshal(b, &one) == nil && one != "" {
			return []string{one}, true
		}
		return nil, true
	}
	c.Subject = str("sub")
	c.Username = str(m.Username)
	c.Email = str(m.Email)
	c.DisplayName = str(m.DisplayName)
	c.Groups, c.GroupsPresent = strs(m.Groups)
	c.AMR, _ = strs("amr")
	c.ACR = str("acr")
	c.TenantID = str("tid")
	c.LoginHint = str("login_hint")
	if b, ok := raw["_claim_names"]; ok {
		var names map[string]string
		if json.Unmarshal(b, &names) == nil {
			_, c.Overage = names["groups"]
		}
	}
	return c
}
