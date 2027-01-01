package pki

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/platform/mergepatch"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// AdminHandlers serves the WS11 areas of the Admin API (IF-1):
// enrollment tokens, certificates and data planes. WS1 mounts it as
// contracts.AdminHandlers.EnrollmentTokensHandlers, CertificatesHandlers
// and DataPlanesHandlers.
// Errors are returned as problem errors; WS1's strict server error handler
// writes them with problem.Write. Authentication and the role matrix are
// WS1's middleware.
type AdminHandlers struct{ s *Service }

// AdminHandlers returns the Admin API handlers.
func (s *Service) AdminHandlers() *AdminHandlers { return &AdminHandlers{s: s} }

var (
	_ contracts.EnrollmentTokensHandlers = (*AdminHandlers)(nil)
	_ contracts.CertificatesHandlers     = (*AdminHandlers)(nil)
)

func (h *AdminHandlers) tokenToAPI(t enrollmentToken) adminapi.EnrollmentToken {
	id := t.ID
	st := adminapi.EnrollmentTokenState(t.state(h.s.now()))
	desc, created, expires, by, uses := t.Description, t.CreatedAt, t.ExpiresAt, t.CreatedBy, t.UseCount
	out := adminapi.EnrollmentToken{
		Id: &id, Kind: adminapi.EnrollmentTokenKind(t.Kind), RayGroupId: t.RayGroupID, Description: &desc,
		ExpiresAt: &expires, State: &st, UsedAt: t.UsedAt, UsedBy: t.UsedBy, UseCount: &uses, CreatedAt: &created, CreatedBy: &by,
	}
	if len(t.CAFingerprints) > 0 {
		// Absent on tokens created before ADR-0094.
		fps := append([]string(nil), t.CAFingerprints...)
		out.CaFingerprints = &fps
	}
	return out
}

// ListEnrollmentTokens implements GET /enrollment-tokens.
func (h *AdminHandlers) ListEnrollmentTokens(ctx context.Context, req adminapi.ListEnrollmentTokensRequestObject) (adminapi.ListEnrollmentTokensResponseObject, error) {
	p := req.Params
	cursor, limit := deref(p.Cursor), derefInt(p.Limit)
	resp := adminapi.ListEnrollmentTokens200JSONResponse{Items: []adminapi.EnrollmentToken{}}
	// Filters are applied after paging the ID order, so a page may hold
	// fewer items than the limit while next_cursor is set.
	tokens, next, err := h.s.listTokens(ctx, cursor, limit)
	if err != nil {
		return nil, err
	}
	for _, t := range tokens {
		if p.Kind != nil && string(*p.Kind) != t.Kind {
			continue
		}
		if p.State != nil && string(*p.State) != t.state(h.s.now()) {
			continue
		}
		if p.RayGroupId != nil && (t.RayGroupID == nil || *t.RayGroupID != *p.RayGroupId) {
			continue
		}
		resp.Items = append(resp.Items, h.tokenToAPI(t))
	}
	if next != "" {
		resp.NextCursor = &next
	}
	return resp, nil
}

// CreateEnrollmentToken implements POST /enrollment-tokens. The token value
// is returned only here.
func (h *AdminHandlers) CreateEnrollmentToken(ctx context.Context, req adminapi.CreateEnrollmentTokenRequestObject) (adminapi.CreateEnrollmentTokenResponseObject, error) {
	body := adminapi.EnrollmentTokenCreate{}
	if req.Body != nil {
		body = *req.Body
	}
	kind := TokenKindRay
	if body.Kind != nil {
		kind = string(*body.Kind)
	}
	lifetime := MaxRayTokenLifetime
	if kind == TokenKindDataPlane {
		lifetime = DefaultDataPlaneTokenLifetime
	}
	if body.ExpiresInSeconds != nil {
		if *body.ExpiresInSeconds < 300 || *body.ExpiresInSeconds > int(MaxDataPlaneTokenLifetime/time.Second) {
			return nil, problem.New(problem.KindInvalidArgument, "expires_in_seconds must be between 300 and 31536000")
		}
		lifetime = time.Duration(*body.ExpiresInSeconds) * time.Second
		if kind == TokenKindRay && lifetime > MaxRayTokenLifetime {
			return adminapi.CreateEnrollmentToken422ApplicationProblemPlusJSONResponse{ValidationFailedApplicationProblemPlusJSONResponse: validationFailed(ctx,
				"invalid_lifetime", "A ray token lives at most 86400 seconds.")}, nil
		}
	}
	t, secret, err := h.s.createToken(ctx, kind, body.RayGroupId, deref(body.Description), lifetime, h.s.actor(ctx))
	if err != nil {
		return nil, err
	}
	api := h.tokenToAPI(t)
	loc := "/api/admin/v1/enrollment-tokens/" + t.ID.String()
	return adminapi.CreateEnrollmentToken201JSONResponse{
		Body: adminapi.EnrollmentTokenIssued{
			Id: api.Id, Kind: adminapi.EnrollmentTokenIssuedKind(api.Kind), RayGroupId: api.RayGroupId,
			Description: api.Description, ExpiresAt: api.ExpiresAt, State: (*adminapi.EnrollmentTokenIssuedState)(api.State),
			UsedAt: api.UsedAt, UsedBy: api.UsedBy, UseCount: api.UseCount, CreatedAt: api.CreatedAt, CreatedBy: api.CreatedBy, CaFingerprints: api.CaFingerprints, Token: secret,
		},
		Headers: adminapi.CreateEnrollmentToken201ResponseHeaders{Location: &loc},
	}, nil
}

// GetEnrollmentToken implements GET /enrollment-tokens/{id}.
func (h *AdminHandlers) GetEnrollmentToken(ctx context.Context, req adminapi.GetEnrollmentTokenRequestObject) (adminapi.GetEnrollmentTokenResponseObject, error) {
	t, err := h.s.getToken(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.GetEnrollmentToken200JSONResponse(h.tokenToAPI(t)), nil
}

// DeleteEnrollmentToken implements DELETE /enrollment-tokens/{id}.
func (h *AdminHandlers) DeleteEnrollmentToken(ctx context.Context, req adminapi.DeleteEnrollmentTokenRequestObject) (adminapi.DeleteEnrollmentTokenResponseObject, error) {
	if err := h.s.deleteToken(ctx, req.Id); err != nil {
		return nil, err
	}
	return adminapi.DeleteEnrollmentToken204Response{}, nil
}

// ListCertificates implements GET /certificates.
func (h *AdminHandlers) ListCertificates(ctx context.Context, req adminapi.ListCertificatesRequestObject) (adminapi.ListCertificatesResponseObject, error) {
	p := req.Params
	var source, status string
	if p.Source != nil {
		source = string(*p.Source)
	}
	if p.Status != nil {
		status = string(*p.Status)
	}
	certs, next, err := h.s.listCerts(ctx, deref(p.Cursor), derefInt(p.Limit), source, status)
	if err != nil {
		return nil, err
	}
	resp := adminapi.ListCertificates200JSONResponse{Items: []adminapi.Certificate{}}
	for _, c := range certs {
		resp.Items = append(resp.Items, h.s.toAPI(c))
	}
	if next != "" {
		resp.NextCursor = &next
	}
	return resp, nil
}

// CreateCertificate implements POST /certificates for the sources
// self_signed, upload and acme (FR-CRT-01); kubernetes_secret entries come
// from the Helm release and cannot be created here.
func (h *AdminHandlers) CreateCertificate(ctx context.Context, req adminapi.CreateCertificateRequestObject) (adminapi.CreateCertificateResponseObject, error) {
	if req.Body == nil {
		return nil, problem.New(problem.KindInvalidArgument, "request body is required")
	}
	b := req.Body
	src := string(b.Source)
	switch src {
	case SourceSelfSigned, SourceUpload, SourceACME:
	case SourceKubernetesSecret:
		return adminapi.CreateCertificate422ApplicationProblemPlusJSONResponse{ValidationFailedApplicationProblemPlusJSONResponse: validationFailed(ctx, "source_not_creatable", "kubernetes_secret certificates are managed by the Helm release.")}, nil
	default:
		return nil, problem.New(problem.KindInvalidArgument, "unknown source")
	}
	if b.Name == "" || len(b.Name) > 100 {
		return nil, problem.New(problem.KindInvalidArgument, "name must be 1 to 100 characters")
	}
	if src != SourceACME && b.Acme != nil || src != SourceUpload && (b.CertificatePem != nil || b.PrivateKeyPem != nil) {
		return adminapi.CreateCertificate422ApplicationProblemPlusJSONResponse{ValidationFailedApplicationProblemPlusJSONResponse: validationFailed(ctx, "field_not_applicable", "acme applies to source acme only, certificate_pem and private_key_pem to source upload only.")}, nil
	}
	var (
		c   serverCert
		err error
	)
	switch src {
	case SourceSelfSigned:
		c, err = h.s.createSelfSigned(ctx, b.Name, b.Hostnames)
	case SourceUpload:
		c, err = h.s.createUpload(ctx, b.Name, b.Hostnames, b.CertificatePem, b.PrivateKeyPem)
	case SourceACME:
		var a *acmeSettings
		if b.Acme != nil {
			a = &acmeSettings{DirectoryURL: b.Acme.DirectoryUrl}
			if b.Acme.Challenge != nil {
				a.Challenge = string(*b.Acme.Challenge)
			}
			a.DNSProvider = deref(b.Acme.DnsProvider)
			if b.Acme.AccountEmail != nil {
				a.AccountEmail = string(*b.Acme.AccountEmail)
			}
		}
		// createACME validates again and asks acmeReady once.
		if err = h.s.validateACME(a, b.Hostnames); err == nil {
			c, err = h.s.createACME(ctx, b.Name, b.Hostnames, *a)
		}
	}
	if err != nil {
		return nil, err
	}
	etag, loc := c.etag(), "/api/admin/v1/certificates/"+c.ID.String()
	return adminapi.CreateCertificate201JSONResponse{Body: h.s.toAPI(c), Headers: adminapi.CreateCertificate201ResponseHeaders{ETag: &etag, Location: &loc}}, nil
}

// GetCertificate implements GET /certificates/{id}.
func (h *AdminHandlers) GetCertificate(ctx context.Context, req adminapi.GetCertificateRequestObject) (adminapi.GetCertificateResponseObject, error) {
	c, err := h.s.getCert(ctx, req.Id)
	if err != nil {
		return nil, notFound(err)
	}
	etag := c.etag()
	return adminapi.GetCertificate200JSONResponse{Body: h.s.toAPI(c), Headers: adminapi.GetCertificate200ResponseHeaders{ETag: &etag}}, nil
}

// UpdateCertificate implements PATCH /certificates/{id}: the name of any
// certificate; the host names of a self-signed one (which re-issues it); a
// new chain and key, or host names the current chain covers, for an upload;
// and the host names and ACME settings of an ACME one (which requests a new
// order while the current certificate keeps serving).
func (h *AdminHandlers) UpdateCertificate(ctx context.Context, req adminapi.UpdateCertificateRequestObject) (adminapi.UpdateCertificateResponseObject, error) {
	if req.Params.IfMatch == "" {
		return adminapi.UpdateCertificate428ApplicationProblemPlusJSONResponse{PreconditionRequiredApplicationProblemPlusJSONResponse: preconditionRequired()}, nil
	}
	if req.Body == nil {
		return nil, problem.New(problem.KindInvalidArgument, "request body is required")
	}
	c, err := h.s.getCert(ctx, req.Id)
	if err != nil {
		return nil, notFound(err)
	}
	if req.Params.IfMatch != c.etag() {
		return nil, etagMismatch()
	}
	b := req.Body
	if c.Source == SourceKubernetesSecret {
		return nil, &problem.Error{Kind: problem.KindConflict, Code: "managed_by_helm", Detail: "kubernetes_secret certificates are managed by the Helm release."}
	}
	if c.Source != SourceACME && b.Acme != nil || c.Source != SourceUpload && (b.CertificatePem != nil || b.PrivateKeyPem != nil) {
		return adminapi.UpdateCertificate422ApplicationProblemPlusJSONResponse{ValidationFailedApplicationProblemPlusJSONResponse: validationFailed(ctx, "field_not_applicable", "acme, certificate_pem and private_key_pem do not apply to this certificate source.")}, nil
	}
	name, hosts := c.Name, c.Hostnames
	if b.Name != nil {
		if *b.Name == "" || len(*b.Name) > 100 {
			return nil, problem.New(problem.KindInvalidArgument, "name must be 1 to 100 characters")
		}
		name = *b.Name
	}
	hostsChanged := false
	if b.Hostnames != nil {
		if err := validateHostnames(*b.Hostnames); err != nil {
			return nil, err
		}
		hostsChanged = !equalStrings(hosts, *b.Hostnames)
		hosts = *b.Hostnames
	}
	acmeRaw, acmeChanged := c.ACME, false
	switch c.Source {
	case SourceUpload:
		if b.CertificatePem != nil || b.PrivateKeyPem != nil {
			out, ok, err := h.s.replaceUpload(ctx, c, name, hosts, b.CertificatePem, b.PrivateKeyPem)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, etagMismatch()
			}
			etag := out.etag()
			return adminapi.UpdateCertificate200JSONResponse{Body: h.s.toAPI(out), Headers: adminapi.UpdateCertificate200ResponseHeaders{ETag: &etag}}, nil
		}
		if hostsChanged {
			leaf, perr := parseLeaf(c.CertPEM)
			if perr != nil || coversHosts(leaf, hosts) != nil {
				return nil, &problem.Error{Kind: problem.KindInvalidArgument, Type: "validation-failed", Code: "hostname_not_covered", Detail: "The uploaded certificate does not cover every host name; upload a new certificate."}
			}
		}
	case SourceACME:
		var a acmeSettings
		if err := json.Unmarshal(c.ACME, &a); err != nil {
			return nil, err
		}
		before := a
		if b.Acme != nil {
			if b.Acme.DirectoryUrl != nil {
				a.DirectoryURL = *b.Acme.DirectoryUrl
			}
			if b.Acme.Challenge != nil {
				a.Challenge = string(*b.Acme.Challenge)
			}
			// null clears an optional setting (RFC 7396, issue #190).
			mergepatch.Value(&a.DNSProvider, b.Acme.DnsProvider)
			mergepatch.Value(&a.AccountEmail, b.Acme.AccountEmail)
		}
		if err := h.s.validateACME(&a, hosts); err != nil {
			return nil, err
		}
		// A rename or an account change must not depend on the data planes
		// (ADR-0076 decision 5).
		if hostsChanged || a.Challenge != before.Challenge {
			if err := h.s.acmeReady(ctx, a.Challenge); err != nil {
				return nil, err
			}
		}
		acmeChanged = a != before
		if acmeRaw, err = json.Marshal(a); err != nil {
			return nil, err
		}
	}
	tag, err := h.s.db.Exec(ctx, `UPDATE certificates SET name = $3, hostnames = $4, acme = $5, version = version + 1, updated_at = $6
		WHERE id = $1 AND version = $2`, c.ID, c.Version, name, hosts, acmeRaw, h.s.now())
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, etagMismatch()
	}
	if c, err = h.s.getCert(ctx, c.ID); err != nil {
		return nil, err
	}
	switch {
	case c.Source == SourceSelfSigned && hostsChanged:
		if c, err = h.s.renewSelfSigned(ctx, c); err != nil {
			return nil, err
		}
	case c.Source == SourceACME && (hostsChanged || acmeChanged):
		if c, err = h.s.requestACMERenewal(ctx, c.ID); err != nil {
			return nil, err
		}
	case c.Source == SourceUpload && hostsChanged:
		h.s.changed(ctx, "server certificate host names changed")
	}
	etag := c.etag()
	return adminapi.UpdateCertificate200JSONResponse{Body: h.s.toAPI(c), Headers: adminapi.UpdateCertificate200ResponseHeaders{ETag: &etag}}, nil
}

// DeleteCertificate implements DELETE /certificates/{id}.
func (h *AdminHandlers) DeleteCertificate(ctx context.Context, req adminapi.DeleteCertificateRequestObject) (adminapi.DeleteCertificateResponseObject, error) {
	if req.Params.IfMatch == "" {
		return adminapi.DeleteCertificate428ApplicationProblemPlusJSONResponse{PreconditionRequiredApplicationProblemPlusJSONResponse: preconditionRequired()}, nil
	}
	c, err := h.s.getCert(ctx, req.Id)
	if err != nil {
		return nil, notFound(err)
	}
	if req.Params.IfMatch != c.etag() {
		return nil, etagMismatch()
	}
	if c.Source == SourceKubernetesSecret {
		return nil, &problem.Error{Kind: problem.KindConflict, Code: "managed_by_helm", Detail: "kubernetes_secret certificates are managed by the Helm release."}
	}
	tag, err := h.s.db.Exec(ctx, `DELETE FROM certificates WHERE id = $1 AND version = $2`, c.ID, c.Version)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, etagMismatch()
	}
	h.s.changed(ctx, "server certificate deleted")
	return adminapi.DeleteCertificate204Response{}, nil
}

// RenewCertificate implements POST /certificates/{id}:renew: self-signed
// certificates are re-issued at once; ACME certificates get a new order in
// the background, and the 202 body shows the state at the time of the
// request.
func (h *AdminHandlers) RenewCertificate(ctx context.Context, req adminapi.RenewCertificateRequestObject) (adminapi.RenewCertificateResponseObject, error) {
	c, err := h.s.getCert(ctx, req.Id)
	if err != nil {
		return nil, notFound(err)
	}
	if req.Params.IfMatch != nil && *req.Params.IfMatch != c.etag() {
		return nil, etagMismatch()
	}
	switch c.Source {
	case SourceSelfSigned:
		c, err = h.s.renewSelfSigned(ctx, c)
	case SourceACME:
		c, err = h.s.requestACMERenewal(ctx, c.ID)
	default:
		return nil, &problem.Error{Kind: problem.KindConflict, Code: "not_renewable", Detail: "Only self_signed and acme certificates can be renewed."}
	}
	if err != nil {
		return nil, err
	}
	etag := c.etag()
	return adminapi.RenewCertificate202JSONResponse{Body: h.s.toAPI(c), Headers: adminapi.RenewCertificate202ResponseHeaders{ETag: &etag}}, nil
}

func notFound(err error) error {
	if errors.Is(err, contracts.ErrNotFound) {
		return problem.New(problem.KindNotFound, "certificate not found")
	}
	return err
}

func etagMismatch() error {
	return &problem.Error{Kind: problem.KindPreconditionFailed, Code: "etag_mismatch", Detail: "If-Match does not match the current entity tag."}
}

func validationFailed(ctx context.Context, code, detail string) adminapi.ValidationFailedApplicationProblemPlusJSONResponse {
	r := adminapi.ValidationFailedApplicationProblemPlusJSONResponse{
		Type: "urn:zeroray:problem:validation-failed", Title: "Validation failed", Status: 422, Code: &code, Detail: &detail,
	}
	if id := logging.RequestID(ctx); logging.ValidRequestID(id) {
		r.RequestId = &id
	}
	return r
}

func preconditionRequired() adminapi.PreconditionRequiredApplicationProblemPlusJSONResponse {
	code, detail := "if_match_required", "If-Match is required."
	return adminapi.PreconditionRequiredApplicationProblemPlusJSONResponse{
		Type: "urn:zeroray:problem:precondition-required", Title: "Precondition required", Status: 428, Code: &code, Detail: &detail,
	}
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func derefInt(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
