package identity

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	openapi_types "github.com/oapi-codegen/runtime/types"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/mergepatch"
)

// idpHandlers serves the "Identity providers" area of the Admin API
// (FR-IDN-01, FR-IDN-02). Client secrets are sealed at rest and never
// returned (NFR-SEC-04).
type idpHandlers struct{ s *Service }

var _ contracts.IdentityProvidersHandlers = (*idpHandlers)(nil)

// toAPIIdP converts a row to the Admin API representation.
func toAPIIdP(p *idpRow) adminapi.IdentityProvider {
	id := uuid.MustParse(p.ID)
	out := adminapi.IdentityProvider{
		Id:              &id,
		DisplayName:     p.DisplayName,
		Type:            adminapi.IdentityProviderType(p.Type),
		Issuer:          p.Issuer,
		ClientId:        p.ClientID,
		ClientSecretSet: ptr(len(p.ClientSecretSealed) > 0),
		Scopes:          p.Scopes,
		Enabled:         p.Enabled,
		CreatedAt:       ptr(p.CreatedAt.UTC()),
		UpdatedAt:       ptr(p.UpdatedAt.UTC()),
		Etag:            ptr(etag(p.Version)),
		EmailDomains:    ptr(slices.Clone(p.EmailDomains)),
	}
	out.Claims = &struct {
		DisplayName *string `json:"display_name,omitempty"`
		Email       *string `json:"email,omitempty"`
		Groups      *string `json:"groups,omitempty"`
		Username    *string `json:"username,omitempty"`
	}{DisplayName: ptr(p.Claims.DisplayName), Email: ptr(p.Claims.Email), Groups: ptr(p.Claims.Groups), Username: ptr(p.Claims.Username)}
	if p.Entra != nil {
		tid, _ := uuid.Parse(p.Entra.TenantID)
		out.Entra = &struct {
			ResolveGroupOverage *bool              `json:"resolve_group_overage,omitempty"`
			TenantId            openapi_types.UUID `json:"tenant_id"`
		}{ResolveGroupOverage: ptr(p.Entra.ResolveGroupOverage), TenantId: tid}
	}
	if p.AdminClientID != nil {
		out.AdminClient = &struct {
			ClientId        string `json:"client_id"`
			ClientSecretSet *bool  `json:"client_secret_set,omitempty"`
		}{ClientId: *p.AdminClientID, ClientSecretSet: ptr(len(p.AdminClientSecretSealed) > 0)}
	}
	if p.Type == providerKeycloak {
		// The effective claim: a provider without one uses sub.
		out.PersonIdClaim = ptr(personIDClaim(p))
	}
	return out
}

// adminClientReplaced reports whether an update removes the admin client
// of a provider or replaces it with another client ID.
func adminClientReplaced(cur, next *idpRow) bool {
	return cur.AdminClientID != nil && (next.AdminClientID == nil || *next.AdminClientID != *cur.AdminClientID)
}

// endAdminSessionsTx ends every active admin session established through
// provider idpID, revoking their grants and auditing each end as an
// administrator's termination.
func (s *Service) endAdminSessionsTx(ctx context.Context, tx *txn, idpID, note string) error {
	rows, err := tx.Query(ctx, `SELECT `+sessionColumns+` FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.idp_id = $1 AND s.kind = '`+sessionKindAdmin+`' AND s.ended_at IS NULL ORDER BY s.id FOR UPDATE OF s`, idpID)
	if err != nil {
		return err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*sessionRow, error) { return scanSession(r) })
	if err != nil {
		return err
	}
	pr, _ := principalFrom(ctx)
	by := principalActor(pr)
	for _, x := range list {
		if err := s.endSessionTx(ctx, tx, x, endTerminated, endInfo{by: &by, note: note}); err != nil {
			return err
		}
	}
	return nil
}

// setPersonIDClaim stores a requested person_id_claim. The default, sub,
// is stored as NULL, so that "not configured" has one representation
// (ADR-0069 data model: the backfill treats NULL as sub).
func setPersonIDClaim(p *idpRow, v *string) {
	if v == nil {
		return
	}
	if *v == defaultPersonIDClaim && p.Type == providerKeycloak {
		p.PersonIDClaim = nil
		return
	}
	p.PersonIDClaim = ptr(*v)
}

// idpInput is the desired state of a provider after a create or update,
// with plain-text secrets only when they change.
type idpInput struct {
	row               idpRow
	clientSecret      *string
	adminClientSecret *string
}

// validate checks the desired state (422 on failure).
func (h *idpHandlers) validate(ctx context.Context, in *idpInput) *validationError {
	v := &validationError{}
	p := &in.row
	if n := len([]rune(strings.TrimSpace(p.DisplayName))); n < 1 || n > 100 {
		v.add("/display_name", "must have 1 to 100 characters")
	}
	if p.Type != providerKeycloak && p.Type != providerEntra {
		v.add("/type", "must be keycloak or entra")
	}
	if err := h.s.checkIssuer(p.Issuer); err != nil {
		v.add("/issuer", "must be an absolute https URL")
	}
	if strings.TrimSpace(p.ClientID) == "" {
		v.add("/client_id", "must not be empty")
	}
	if in.clientSecret != nil && *in.clientSecret == "" {
		v.add("/client_secret", "must not be empty")
	}
	if len(p.ClientSecretSealed) == 0 && in.clientSecret == nil {
		v.add("/client_secret", "is required")
	}
	if !slices.Contains(p.Scopes, "openid") {
		v.add("/scopes", "must contain openid")
	}
	if p.Type == providerEntra && (p.Entra == nil || p.Entra.TenantID == "") {
		v.add("/entra", "is required when type is entra")
	}
	if p.Type != providerEntra && p.Entra != nil {
		v.add("/entra", "is only allowed when type is entra")
	}
	// ADR-0069 decision 5: Entra ID identifies a person by tid and oid, and
	// the ID token carries oid only with the profile scope.
	if p.Type == providerEntra && p.PersonIDClaim != nil {
		v.add("/person_id_claim", "is not allowed when type is entra, which uses tid and oid")
	}
	if p.Type == providerEntra && !slices.Contains(p.Scopes, "profile") {
		v.add("/scopes", "must contain profile when type is entra, so that the ID token carries oid")
	}
	if p.PersonIDClaim != nil {
		if n := len([]rune(*p.PersonIDClaim)); n < 1 || n > 100 {
			v.add("/person_id_claim", "must have 1 to 100 characters")
		}
	}
	seen := map[string]bool{}
	for i, d := range p.EmailDomains {
		if !validHostname(d) {
			v.add("/email_domains/"+strconv.Itoa(i), "must be a hostname")
		}
		if seen[d] {
			v.add("/email_domains/"+strconv.Itoa(i), "is listed twice")
		}
		seen[d] = true
	}
	if p.AdminClientID != nil {
		if strings.TrimSpace(*p.AdminClientID) == "" {
			v.add("/admin_client/client_id", "must not be empty")
		}
		if len(p.AdminClientSecretSealed) == 0 && (in.adminClientSecret == nil || *in.adminClientSecret == "") {
			v.add("/admin_client/client_secret", "is required")
		}
	}
	return v
}

// validHostname is a light RFC 1123 check for email domains.
func validHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func normalizeDomains(in []string) []string {
	out := make([]string, 0, len(in))
	for _, d := range in {
		out = append(out, strings.ToLower(strings.TrimSpace(d)))
	}
	return out
}

// domainConflict reports an email domain already routed to another provider
// (home realm discovery must be unambiguous).
func (h *idpHandlers) domainConflict(ctx context.Context, tx pgx.Tx, id string, domains []string) (bool, error) {
	if len(domains) == 0 {
		return false, nil
	}
	// Serialize domain changes: the check and the following write must not
	// interleave with another create or update (no constraint covers
	// overlapping arrays).
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('zeroray/identity/email_domains', 0))`); err != nil {
		return false, err
	}
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM identity_providers WHERE id <> $1 AND email_domains && $2`,
		id, domains).Scan(&n)
	return n > 0, err
}

// sealInputs seals changed secrets into the row.
func (h *idpHandlers) sealInputs(ctx context.Context, in *idpInput) error {
	p := &in.row
	if in.clientSecret != nil {
		b, err := h.s.sealSecret(ctx, "identity_providers", p.ID, "client_secret", *in.clientSecret)
		if err != nil {
			return err
		}
		p.ClientSecretSealed = b
	}
	if p.AdminClientID != nil && in.adminClientSecret != nil {
		b, err := h.s.sealSecret(ctx, "identity_providers", p.ID, "admin_client_secret", *in.adminClientSecret)
		if err != nil {
			return err
		}
		p.AdminClientSecretSealed = b
	}
	return nil
}

func (h *idpHandlers) ListIdentityProviders(ctx context.Context, r adminapi.ListIdentityProvidersRequestObject) (adminapi.ListIdentityProvidersResponseObject, error) {
	cur, ok := decodeCursor(r.Params.Cursor)
	if !ok {
		return adminapi.ListIdentityProviders400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(problemBadRequest(ctx, "invalid cursor")),
		}, nil
	}
	items, next, err := h.s.listIdPs(ctx, cur, pageLimit(r.Params.Limit))
	if err != nil {
		return nil, err
	}
	out := adminapi.ListIdentityProviders200JSONResponse{Items: make([]adminapi.IdentityProvider, 0, len(items)), NextCursor: next}
	for _, p := range items {
		out.Items = append(out.Items, toAPIIdP(p))
	}
	return out, nil
}

func (s *Service) listIdPs(ctx context.Context, cur *pageCursor, limit int) ([]*idpRow, *string, error) {
	sql := `SELECT ` + idpColumns + ` FROM identity_providers`
	args := []any{limit + 1}
	if cur != nil {
		sql += ` WHERE (created_at, id) > ($2, $3)`
		args = append(args, cur.T, cur.ID)
	}
	sql += ` ORDER BY created_at, id LIMIT $1`
	rows, err := s.db.Query(ctx, sql, args...)
	if err != nil {
		return nil, nil, err
	}
	items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*idpRow, error) { return scanIdP(r) })
	if err != nil {
		return nil, nil, err
	}
	var next *string
	if len(items) > limit {
		items = items[:limit]
		last := items[limit-1]
		next = encodeCursor(last.CreatedAt, last.ID)
	}
	return items, next, nil
}

func (h *idpHandlers) CreateIdentityProvider(ctx context.Context, r adminapi.CreateIdentityProviderRequestObject) (adminapi.CreateIdentityProviderResponseObject, error) {
	b := r.Body
	if b == nil {
		return adminapi.CreateIdentityProvider400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(problemBadRequest(ctx, "missing body")),
		}, nil
	}
	now := h.s.storedNow()
	in := &idpInput{row: idpRow{
		ID:          newID(),
		DisplayName: b.DisplayName,
		Type:        string(b.Type),
		Issuer:      b.Issuer,
		ClientID:    b.ClientId,
		Scopes:      defaultScopes,
		Claims:      defaultClaims(),
		Enabled:     true,
		CreatedAt:   now,
		UpdatedAt:   now,
		Version:     1,
	}, clientSecret: b.ClientSecret}
	p := &in.row
	if b.Scopes != nil {
		p.Scopes = *b.Scopes
	}
	if b.Claims != nil {
		applyClaims(&p.Claims, b.Claims.Username, b.Claims.Email, b.Claims.DisplayName, b.Claims.Groups)
	}
	if b.Entra != nil {
		p.Entra = &entraSettings{TenantID: b.Entra.TenantId.String(), ResolveGroupOverage: true}
		if b.Entra.ResolveGroupOverage != nil {
			p.Entra.ResolveGroupOverage = *b.Entra.ResolveGroupOverage
		}
	}
	if b.EmailDomains != nil {
		p.EmailDomains = normalizeDomains(*b.EmailDomains)
	} else {
		p.EmailDomains = []string{}
	}
	if b.AdminClient != nil {
		p.AdminClientID = ptr(b.AdminClient.ClientId)
		in.adminClientSecret = b.AdminClient.ClientSecret
	}
	if b.Enabled != nil {
		p.Enabled = *b.Enabled
	}
	setPersonIDClaim(p, b.PersonIdClaim)
	if v := h.validate(ctx, in); !v.empty() {
		return adminapi.CreateIdentityProvider422ApplicationProblemPlusJSONResponse{
			ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(v.problem(ctx)),
		}, nil
	}
	if err := h.sealInputs(ctx, in); err != nil {
		return nil, err
	}
	conflict := false
	err := h.s.inTx(ctx, func(tx *txn) error {
		c, err := h.domainConflict(ctx, tx, p.ID, p.EmailDomains)
		if err != nil || c {
			conflict = c
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO identity_providers (`+idpColumns+`)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
			p.ID, p.DisplayName, p.Type, p.Issuer, p.ClientID, p.ClientSecretSealed, p.Scopes, p.Claims, p.Entra,
			p.EmailDomains, p.AdminClientID, p.AdminClientSecretSealed, p.Enabled, p.CreatedAt, p.UpdatedAt, p.Version,
			p.PersonIDClaim); err != nil {
			return err
		}
		ev := h.s.adminEvent(ctx, "create", "identity_provider", p.ID, p.DisplayName)
		ev.Details["after"] = toAuditMap(toAPIIdP(p))
		return tx.event(ctx, ev)
	})
	if err != nil {
		return nil, err
	}
	if conflict {
		return adminapi.CreateIdentityProvider409ApplicationProblemPlusJSONResponse{
			ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(problemConflict(ctx, "an email domain is already routed to another identity provider")),
		}, nil
	}
	h.s.notifyConfig(ctx, "identity provider created")
	return adminapi.CreateIdentityProvider201JSONResponse{
		Body:    toAPIIdP(p),
		Headers: adminapi.CreateIdentityProvider201ResponseHeaders{ETag: ptr(etag(p.Version)), Location: ptr("/api/admin/v1/identity-providers/" + p.ID)},
	}, nil
}

func applyClaims(c *claimMapping, username, email, display, groups *string) {
	if username != nil {
		c.Username = *username
	}
	if email != nil {
		c.Email = *email
	}
	if display != nil {
		c.DisplayName = *display
	}
	if groups != nil {
		c.Groups = *groups
	}
}

func (h *idpHandlers) GetIdentityProvider(ctx context.Context, r adminapi.GetIdentityProviderRequestObject) (adminapi.GetIdentityProviderResponseObject, error) {
	p, err := h.s.loadIdP(ctx, h.s.db, r.Id.String())
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.GetIdentityProvider404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(problemNotFound(ctx)),
		}, nil
	}
	if err != nil {
		return nil, err
	}
	return adminapi.GetIdentityProvider200JSONResponse{Body: toAPIIdP(p), Headers: adminapi.GetIdentityProvider200ResponseHeaders{ETag: ptr(etag(p.Version))}}, nil
}

func (h *idpHandlers) UpdateIdentityProvider(ctx context.Context, r adminapi.UpdateIdentityProviderRequestObject) (adminapi.UpdateIdentityProviderResponseObject, error) {
	if strings.TrimSpace(r.Params.IfMatch) == "" {
		return adminapi.UpdateIdentityProvider428ApplicationProblemPlusJSONResponse{
			PreconditionRequiredApplicationProblemPlusJSONResponse: adminapi.PreconditionRequiredApplicationProblemPlusJSONResponse(problemPreconditionRequired(ctx)),
		}, nil
	}
	b := r.Body
	if b == nil {
		return adminapi.UpdateIdentityProvider400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(problemBadRequest(ctx, "missing body")),
		}, nil
	}
	var (
		resp   adminapi.UpdateIdentityProviderResponseObject
		result *idpRow
	)
	err := h.s.inTx(ctx, func(tx *txn) error {
		// FOR NO KEY UPDATE, not FOR UPDATE: a claim refresh holds its
		// session row lock while syncing groups, and inserting a group
		// takes a FOR KEY SHARE lock on this provider through the foreign
		// key. FOR UPDATE would conflict with it while this transaction
		// then waits for that session in endAdminSessionsTx, a deadlock.
		// The update never changes the key, so the weaker mode is enough;
		// DeleteIdentityProvider keeps FOR UPDATE.
		cur, err := scanIdP(tx.QueryRow(ctx, `SELECT `+idpColumns+` FROM identity_providers WHERE id = $1 FOR NO KEY UPDATE`, r.Id.String()))
		if errors.Is(err, contracts.ErrNotFound) {
			resp = adminapi.UpdateIdentityProvider404ApplicationProblemPlusJSONResponse{
				NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(problemNotFound(ctx)),
			}
			return nil
		}
		if err != nil {
			return err
		}
		if !matchETag(r.Params.IfMatch, cur.Version) {
			resp = adminapi.UpdateIdentityProvider412ApplicationProblemPlusJSONResponse{
				PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(problemPreconditionFailed(ctx)),
			}
			return nil
		}
		in := &idpInput{row: *cur, clientSecret: b.ClientSecret}
		p := &in.row
		p.Scopes, p.EmailDomains = slices.Clone(cur.Scopes), slices.Clone(cur.EmailDomains)
		if b.DisplayName != nil {
			p.DisplayName = *b.DisplayName
		}
		if b.Issuer != nil {
			p.Issuer = *b.Issuer
		}
		if b.ClientId != nil {
			p.ClientID = *b.ClientId
		}
		if b.Scopes != nil {
			p.Scopes = *b.Scopes
		}
		if b.Claims != nil {
			applyClaims(&p.Claims, b.Claims.Username, b.Claims.Email, b.Claims.DisplayName, b.Claims.Groups)
		}
		if b.Entra != nil {
			e := entraSettings{ResolveGroupOverage: true}
			if cur.Entra != nil {
				e = *cur.Entra
			}
			if b.Entra.TenantId != nil {
				e.TenantID = b.Entra.TenantId.String()
			}
			if b.Entra.ResolveGroupOverage != nil {
				e.ResolveGroupOverage = *b.Entra.ResolveGroupOverage
			}
			p.Entra = &e
		}
		// null clears an optional member (RFC 7396, issue #190).
		if b.EmailDomains.IsSpecified() {
			p.EmailDomains = []string{}
			if d := mergepatch.Get(b.EmailDomains); d != nil {
				p.EmailDomains = normalizeDomains(*d)
			}
		}
		if b.AdminClient.IsSpecified() && b.AdminClient.IsNull() {
			// Admin login through this provider ends with its client.
			p.AdminClientID, p.AdminClientSecretSealed = nil, nil
		}
		if ac := mergepatch.Get(b.AdminClient); ac != nil {
			if ac.ClientId != nil {
				if cur.AdminClientID == nil || *cur.AdminClientID != *ac.ClientId {
					// A new admin client needs its own secret.
					p.AdminClientSecretSealed = nil
				}
				p.AdminClientID = ptr(*ac.ClientId)
			}
			in.adminClientSecret = ac.ClientSecret
		}
		if b.Enabled != nil {
			p.Enabled = *b.Enabled
		}
		if b.PersonIdClaim.IsSpecified() && b.PersonIdClaim.IsNull() {
			p.PersonIDClaim = nil // the default, sub
		}
		setPersonIDClaim(p, mergepatch.Get(b.PersonIdClaim))
		if v := h.validate(ctx, in); !v.empty() {
			resp = adminapi.UpdateIdentityProvider422ApplicationProblemPlusJSONResponse{
				ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(v.problem(ctx)),
			}
			return nil
		}
		if c, err := h.domainConflict(ctx, tx, p.ID, p.EmailDomains); err != nil {
			return err
		} else if c {
			resp = adminapi.UpdateIdentityProvider409ApplicationProblemPlusJSONResponse{
				ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(problemConflict(ctx, "an email domain is already routed to another identity provider")),
			}
			return nil
		}
		if err := h.sealInputs(ctx, in); err != nil {
			return err
		}
		p.UpdatedAt = h.s.storedNow()
		p.Version = cur.Version + 1
		if _, err := tx.Exec(ctx, `UPDATE identity_providers SET display_name = $2, issuer = $3, client_id = $4,
			client_secret_sealed = $5, scopes = $6, claims = $7, entra = $8, email_domains = $9, admin_client_id = $10,
			admin_client_secret_sealed = $11, enabled = $12, updated_at = $13, version = $14, person_id_claim = $15
			WHERE id = $1`,
			p.ID, p.DisplayName, p.Issuer, p.ClientID, p.ClientSecretSealed, p.Scopes, p.Claims, p.Entra, p.EmailDomains,
			p.AdminClientID, p.AdminClientSecretSealed, p.Enabled, p.UpdatedAt, p.Version, p.PersonIDClaim); err != nil {
			return err
		}
		if adminClientReplaced(cur, p) {
			// Admin sessions hold refresh tokens of the old admin client:
			// they end with it instead of lingering until a refresh fails
			// (issue #190, ADR-0075, FR-IDN-06).
			if err := h.s.endAdminSessionsTx(ctx, tx, p.ID, "admin client removed or replaced"); err != nil {
				return err
			}
		}
		if personIDClaim(cur) != personIDClaim(p) {
			// Stored keys were read from the old claim. Fail closed until
			// the next login or claim refresh reads the new one (ADR-0069
			// decision 5): a NULL key neither requests nor decides.
			if _, err := tx.Exec(ctx, `UPDATE users SET person_key = NULL WHERE idp_id = $1`, p.ID); err != nil {
				return err
			}
		}
		ev := h.s.adminEvent(ctx, "update", "identity_provider", p.ID, p.DisplayName)
		before, after := toAuditMap(toAPIIdP(cur)), toAuditMap(toAPIIdP(p))
		if in.clientSecret != nil {
			before["client_secret"], after["client_secret"] = redacted, redacted
		}
		if in.adminClientSecret != nil {
			if m, ok := before["admin_client"].(map[string]any); ok {
				m["client_secret"] = redacted
			}
			if m, ok := after["admin_client"].(map[string]any); ok {
				m["client_secret"] = redacted
			}
		}
		ev.Details["before"], ev.Details["after"] = before, after
		ev.Details["etag_before"], ev.Details["etag_after"] = etag(cur.Version), etag(p.Version)
		if err := tx.event(ctx, ev); err != nil {
			return err
		}
		result = p
		return nil
	})
	if err != nil {
		return nil, err
	}
	if resp != nil {
		return resp, nil
	}
	h.s.providers.forget(result.ID)
	h.s.notifyConfig(ctx, "identity provider updated")
	return adminapi.UpdateIdentityProvider200JSONResponse{Body: toAPIIdP(result), Headers: adminapi.UpdateIdentityProvider200ResponseHeaders{ETag: ptr(etag(result.Version))}}, nil
}

func (h *idpHandlers) DeleteIdentityProvider(ctx context.Context, r adminapi.DeleteIdentityProviderRequestObject) (adminapi.DeleteIdentityProviderResponseObject, error) {
	if strings.TrimSpace(r.Params.IfMatch) == "" {
		return adminapi.DeleteIdentityProvider428ApplicationProblemPlusJSONResponse{
			PreconditionRequiredApplicationProblemPlusJSONResponse: adminapi.PreconditionRequiredApplicationProblemPlusJSONResponse(problemPreconditionRequired(ctx)),
		}, nil
	}
	var resp adminapi.DeleteIdentityProviderResponseObject
	id := r.Id.String()
	// Read before the transaction, which must not wait for a second pool
	// connection (#409).
	approver, approverErr := h.s.isApproverIdP(ctx, id)
	err := h.s.inTx(ctx, func(tx *txn) error {
		cur, err := scanIdP(tx.QueryRow(ctx, `SELECT `+idpColumns+` FROM identity_providers WHERE id = $1 FOR UPDATE`, id))
		if errors.Is(err, contracts.ErrNotFound) {
			resp = adminapi.DeleteIdentityProvider404ApplicationProblemPlusJSONResponse{
				NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(problemNotFound(ctx)),
			}
			return nil
		}
		if err != nil {
			return err
		}
		if !matchETag(r.Params.IfMatch, cur.Version) {
			resp = adminapi.DeleteIdentityProvider412ApplicationProblemPlusJSONResponse{
				PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(problemPreconditionFailed(ctx)),
			}
			return nil
		}
		var refs int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM admin_role_mappings WHERE idp_id = $1)
			+ (SELECT count(*) FROM sessions WHERE idp_id = $1 AND ended_at IS NULL)`, id).Scan(&refs); err != nil {
			return err
		}
		if refs > 0 {
			resp = adminapi.DeleteIdentityProvider409ApplicationProblemPlusJSONResponse{
				ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(problemConflict(ctx, "admin role mappings or active sessions reference the identity provider")),
			}
			return nil
		}
		if approverErr != nil {
			return approverErr
		}
		if approver {
			resp = adminapi.DeleteIdentityProvider409ApplicationProblemPlusJSONResponse{
				ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(apiProblem(ctx, http.StatusConflict, "conflict", "Conflict", "in_use",
					"The identity provider is the approver identity provider of access requests (settings, policy.access_approver_idp_id); choose another approver provider or clear the setting before deleting it.")),
			}
			return nil
		}
		if _, err := tx.Exec(ctx, `DELETE FROM identity_providers WHERE id = $1`, id); err != nil {
			return err
		}
		ev := h.s.adminEvent(ctx, "delete", "identity_provider", id, cur.DisplayName)
		ev.Details["before"] = toAuditMap(toAPIIdP(cur))
		return tx.event(ctx, ev)
	})
	if err != nil {
		return nil, err
	}
	if resp != nil {
		return resp, nil
	}
	h.s.providers.forget(id)
	h.s.notifyConfig(ctx, "identity provider deleted")
	return adminapi.DeleteIdentityProvider204Response{}, nil
}

// isApproverIdP reports whether Settings.policy.access_approver_idp_id
// names the provider id (FR-ADM-05, ADR-0069 decision 5, amendment #147):
// such a provider cannot be deleted until the setting is cleared or
// changed, while disabling it stays allowed. The settings live in WS1's
// table and are read through the SettingsReader, outside this transaction;
// a save that races with the delete can leave an ID that names no
// provider, which fails closed like a deleted provider (ADR-0069). An
// unreadable setting refuses the delete rather than risk it.
func (s *Service) isApproverIdP(ctx context.Context, id string) (bool, error) {
	st, err := s.settings.GetSettings(ctx)
	if err != nil {
		return false, fmt.Errorf("identity: read the approver identity provider setting: %w", err)
	}
	cur := st.Policy.AccessApproverIdpId
	return cur != nil && strings.EqualFold(cur.String(), id), nil
}

// adminEvent builds an IF-8 admin event for the calling principal.
func (s *Service) adminEvent(ctx context.Context, action, targetType, targetID, targetName string) *auditEvent {
	p, ok := principalFrom(ctx)
	// IF-8 requires an admin actor for class admin; without a principal
	// (a wiring error) the caller is recorded as unknown.
	actor := auditActor{Type: actorAdmin, ID: "unknown"}
	if ok {
		actor = principalActor(p)
	}
	ev := s.newEvent(classAdmin, action, outcomeSuccess, actor, adminSource(ctx))
	ev.Target = &auditTarget{Type: targetType, ID: targetID, Name: truncate(targetName, 256)}
	if ok && p.SessionID != "" {
		ev.SessionID = p.SessionID
	}
	return ev
}

// identityReader implements contracts.IdentityReader.
type identityReader struct{ s *Service }

func (r *identityReader) GetIdentityProvider(ctx context.Context, id string) (adminapi.IdentityProvider, error) {
	if !validResourceID(id) {
		return adminapi.IdentityProvider{}, contracts.ErrNotFound
	}
	p, err := r.s.loadIdP(ctx, r.s.db, id)
	if err != nil {
		return adminapi.IdentityProvider{}, err
	}
	return toAPIIdP(p), nil
}

func (r *identityReader) ListIdentityProviders(ctx context.Context, opts contracts.ListOptions) (contracts.Page[adminapi.IdentityProvider], error) {
	var cs *string
	if opts.Cursor != "" {
		cs = &opts.Cursor
	}
	cur, ok := decodeCursor(cs)
	if !ok {
		return contracts.Page[adminapi.IdentityProvider]{}, errors.New("identity: invalid cursor")
	}
	limit := opts.Limit
	items, next, err := r.s.listIdPs(ctx, cur, pageLimit(&limit))
	if err != nil {
		return contracts.Page[adminapi.IdentityProvider]{}, err
	}
	page := contracts.Page[adminapi.IdentityProvider]{Items: make([]adminapi.IdentityProvider, 0, len(items))}
	for _, p := range items {
		page.Items = append(page.Items, toAPIIdP(p))
	}
	if next != nil {
		page.NextCursor = *next
	}
	return page, nil
}
