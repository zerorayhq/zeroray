package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// defaultGraphURL is the Microsoft Graph endpoint for group overage
// resolution (section 5.2).
const defaultGraphURL = "https://graph.microsoft.com"

// Bounds for one overage resolution: 999 groups per page (the Graph
// maximum for this call) and at most graphMaxPages pages.
const (
	graphPageSize = 999
	graphMaxPages = 50
	graphMaxBody  = 4 << 20
	// graphDeadline bounds one whole resolution, all pages included, so a
	// slow Graph cannot hold a login or a refresh for long.
	graphDeadline = 30 * time.Second
)

// errTenantMismatch rejects an Entra ID token from another tenant than the
// configured one.
var errTenantMismatch = errors.New("identity: token tenant does not match the configured Entra ID tenant")

// checkTenant verifies the tid claim of an Entra ID token against the
// provider's tenant_id. A multi-tenant or misconfigured app registration
// would otherwise let users of any tenant log in.
func checkTenant(p *idpRow, c idClaims) error {
	if p.Type != providerEntra || p.Entra == nil {
		return nil
	}
	if !strings.EqualFold(c.TenantID, p.Entra.TenantID) {
		return errTenantMismatch
	}
	return nil
}

// resolveOverage replaces the groups of an Entra ID token that reports
// group overage (_claim_names.groups: the user is in more groups than fit
// into the token) with the user's transitive group memberships from
// Microsoft Graph (section 5.2, FR-IDN-03). The access token of the same
// token response is used; it needs the delegated permissions User.Read
// and GroupMember.Read.All. Without overage, or for Keycloak, the claim stands.
func (s *Service) resolveOverage(ctx context.Context, p *idpRow, c *idClaims, accessToken string) error {
	if p.Type != providerEntra || !c.Overage {
		return nil
	}
	if p.Entra == nil || !p.Entra.ResolveGroupOverage {
		s.log.Warn("identity: group overage reported and resolution is off; the user has no groups",
			slog.String("idp_id", p.ID))
		c.Groups = nil
		return nil
	}
	if accessToken == "" {
		return errors.New("identity: group overage without an access token")
	}
	groups, err := s.graphGroups(ctx, accessToken)
	if err != nil {
		return err
	}
	c.Groups, c.GroupsPresent = groups, true
	return nil
}

// graphGroups lists the object IDs of the signed-in user's groups,
// including nested ones (GET /v1.0/me/transitiveMemberOf/microsoft.graph.group).
func (s *Service) graphGroups(ctx context.Context, accessToken string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, graphDeadline)
	defer cancel()
	base := strings.TrimSuffix(s.graphURL, "/")
	next := base + "/v1.0/me/transitiveMemberOf/microsoft.graph.group?$select=id&$top=" + fmt.Sprint(graphPageSize)
	var out []string
	for page := 0; next != ""; page++ {
		if page == graphMaxPages {
			return nil, errors.New("identity: Microsoft Graph returned too many group pages")
		}
		// Follow nextLink only to the Graph host, so a tampered response
		// cannot send the access token elsewhere.
		if !graphLinkAllowed(base, next) {
			return nil, errors.New("identity: Microsoft Graph returned an unexpected next link")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+accessToken)
		req.Header.Set("Accept", "application/json")
		resp, err := s.http.Do(req)
		if err != nil {
			return nil, fmt.Errorf("identity: Microsoft Graph unreachable: %w", err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, graphMaxBody))
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			// The body may echo request details; only the status and the
			// error code are kept (#394).
			if code := graphErrorCode(body); code != "" {
				return nil, fmt.Errorf("identity: Microsoft Graph answered %d (error code %s)", resp.StatusCode, code)
			}
			return nil, fmt.Errorf("identity: Microsoft Graph answered %d", resp.StatusCode)
		}
		var res struct {
			Value []struct {
				ID string `json:"id"`
			} `json:"value"`
			NextLink string `json:"@odata.nextLink"`
		}
		if err := json.Unmarshal(body, &res); err != nil {
			return nil, errors.New("identity: Microsoft Graph returned malformed JSON")
		}
		for _, g := range res.Value {
			if g.ID != "" {
				out = append(out, g.ID)
			}
		}
		next = res.NextLink
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

// graphErrorCode returns error.code of a Microsoft Graph error answer (for
// example Authorization_RequestDenied), or "" when the body has none or the
// code is not a plain identifier. The message and the rest of the body are
// never returned: they may echo request details.
func graphErrorCode(body []byte) string {
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil {
		return ""
	}
	c := e.Error.Code
	if c == "" || len(c) > 64 {
		return ""
	}
	for _, r := range c {
		plain := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-'
		if !plain {
			return ""
		}
	}
	return c
}

// graphLinkAllowed reports whether next is a URL below base (the Graph
// endpoint without a trailing slash) without user information, so that
// neither another host nor a host name that merely starts with base's
// receives the access token.
func graphLinkAllowed(base, next string) bool {
	u, err := url.Parse(next)
	return err == nil && strings.HasPrefix(next, base+"/") && u.User == nil
}
