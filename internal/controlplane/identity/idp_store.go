package identity

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/contracts"
)

// Provider types (section 5.2).
const (
	providerKeycloak = "keycloak"
	providerEntra    = "entra"
)

// claimMapping names the ID token claims ZeroRay reads (IF-1
// IdentityProvider.claims).
type claimMapping struct {
	Username    string `json:"username"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Groups      string `json:"groups"`
}

func defaultClaims() claimMapping {
	return claimMapping{Username: "preferred_username", Email: "email", DisplayName: "name", Groups: "groups"}
}

// entraSettings are the Entra ID settings of a provider.
type entraSettings struct {
	TenantID            string `json:"tenant_id"`
	ResolveGroupOverage bool   `json:"resolve_group_overage"`
}

var defaultScopes = []string{"openid", "profile", "email"}

// idpRow is one row of identity_providers.
type idpRow struct {
	ID                      string
	DisplayName             string
	Type                    string
	Issuer                  string
	ClientID                string
	ClientSecretSealed      []byte
	Scopes                  []string
	Claims                  claimMapping
	Entra                   *entraSettings
	EmailDomains            []string
	AdminClientID           *string
	AdminClientSecretSealed []byte
	// PersonIDClaim names the claim that carries the person identifier of
	// a Keycloak provider (ADR-0069 decision 5); nil means sub. Always nil
	// for Entra ID, which uses tid and oid.
	PersonIDClaim *string
	Enabled       bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
	Version       int64
}

const idpColumns = `id, display_name, type, issuer, client_id, client_secret_sealed, scopes, claims, entra,
	email_domains, admin_client_id, admin_client_secret_sealed, enabled, created_at, updated_at, version, person_id_claim`

func scanIdP(r pgx.Row) (*idpRow, error) {
	var p idpRow
	err := r.Scan(&p.ID, &p.DisplayName, &p.Type, &p.Issuer, &p.ClientID, &p.ClientSecretSealed, &p.Scopes,
		&p.Claims, &p.Entra, &p.EmailDomains, &p.AdminClientID, &p.AdminClientSecretSealed, &p.Enabled,
		&p.CreatedAt, &p.UpdatedAt, &p.Version, &p.PersonIDClaim)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, contracts.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// etag is the entity tag of a versioned row.
func etag(version int64) string { return fmt.Sprintf(`"%x"`, version) }

// matchETag compares an If-Match value with the current version. It accepts
// the value with or without the weak prefix and the wildcard.
func matchETag(ifMatch string, version int64) bool {
	ifMatch = strings.TrimSpace(ifMatch)
	if ifMatch == "*" {
		return true
	}
	for _, v := range strings.Split(ifMatch, ",") {
		v = strings.TrimPrefix(strings.TrimSpace(v), "W/")
		if v == etag(version) {
			return true
		}
	}
	return false
}

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (s *Service) loadIdP(ctx context.Context, q querier, id string) (*idpRow, error) {
	return scanIdP(q.QueryRow(ctx, `SELECT `+idpColumns+` FROM identity_providers WHERE id = $1`, id))
}

// idpByDomain finds the enabled provider that serves an email domain (home
// realm discovery, section 5.2).
func (s *Service) idpByDomain(ctx context.Context, domain string) (*idpRow, error) {
	return scanIdP(s.db.QueryRow(ctx, `SELECT `+idpColumns+` FROM identity_providers
		WHERE enabled AND $1 = ANY(email_domains) ORDER BY created_at, id LIMIT 1`, strings.ToLower(domain)))
}

func secretAAD(table, id, column string) []byte {
	return []byte("zeroray/identity/" + table + "/" + id + "/" + column)
}

// clientSecret opens the provider's client secret (the admin client's when
// admin is true).
func (s *Service) clientSecret(ctx context.Context, p *idpRow, admin bool) (string, error) {
	sealed, col := p.ClientSecretSealed, "client_secret"
	if admin {
		sealed, col = p.AdminClientSecretSealed, "admin_client_secret"
	}
	if len(sealed) == 0 {
		return "", errors.New("identity: no client secret stored")
	}
	b, err := s.env.Open(ctx, sealed, secretAAD("identity_providers", p.ID, col))
	if err != nil {
		return "", fmt.Errorf("identity: open client secret of provider %s: %w", p.ID, err)
	}
	return string(b), nil
}

func (s *Service) sealSecret(ctx context.Context, table, id, column, value string) ([]byte, error) {
	b, err := s.env.Seal(ctx, []byte(value), secretAAD(table, id, column))
	if err != nil {
		return nil, fmt.Errorf("identity: seal %s: %w", column, err)
	}
	return b, nil
}
