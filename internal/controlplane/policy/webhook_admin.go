package policy

import (
	"context"
	"crypto/x509"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"time"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminaudit"
	"github.com/zerorayhq/zeroray/internal/platform/mergepatch"
	"github.com/zerorayhq/zeroray/internal/policy"
)

var _ contracts.WebhookEndpointsHandlers = webhookEndpointsHandlers{}

// Webhook endpoint defaults and limits (IF-1 WebhookEndpoint).
const (
	defaultTimeoutMS  = 3000
	defaultTTLSeconds = 300
	// minSecretLength is the shortest accepted HMAC secret (ADR-0036).
	minSecretLength = 32
)

// WebhookEndpointsHandlers returns the IF-1 webhook-endpoints resource.
func (s *Service) WebhookEndpointsHandlers() contracts.WebhookEndpointsHandlers {
	return webhookEndpointsHandlers{s}
}

type webhookEndpointsHandlers struct{ s *Service }

func endpointNotFound(id string) adminapi.Problem {
	return prob(404, "not-found", "Not found", "not_found", "Webhook endpoint "+id+" does not exist.", nil)
}

func endpointInvalid(fields fieldErrors) adminapi.Problem {
	return prob(422, "validation-failed", "Validation failed", "validation_failed", "The webhook endpoint is not valid.", fields)
}

func endpointToAPI(e EndpointRecord) adminapi.WebhookEndpoint {
	out := adminapi.WebhookEndpoint{
		Id: ptr(apiID(e.ID)), Name: e.Name, Url: e.URL, HmacSecretSet: ptr(len(e.HMACSecret) > 0),
		TimeoutMs: e.TimeoutMS, DefaultTtlSeconds: e.DefaultTTLSeconds, InboundAuth: adminapi.WebhookEndpointInboundAuth(e.InboundAuth),
		CreatedAt: ptr(e.CreatedAt.UTC()), UpdatedAt: ptr(e.UpdatedAt.UTC()), Etag: ptr(etagOf(e.Revision)),
	}
	if e.CABundlePEM != "" {
		out.CaBundlePem = ptr(e.CABundlePEM)
	}
	if e.InboundClientIdentity != "" {
		out.InboundClientIdentity = ptr(e.InboundClientIdentity)
	}
	if e.InboundClientCAPEM != "" {
		out.InboundClientCaPem = ptr(e.InboundClientCAPEM)
	}
	h := &struct {
		LastError     *string    `json:"last_error"`
		LastErrorAt   *time.Time `json:"last_error_at"`
		LastSuccessAt *time.Time `json:"last_success_at"`
	}{LastSuccessAt: e.LastSuccessAt, LastErrorAt: e.LastErrorAt}
	if e.LastError != "" {
		h.LastError = ptr(e.LastError)
	}
	out.Health = h
	return out
}

// endpointInput is a create body or a merged update.
type endpointInput struct {
	name, url, caBundle, inboundAuth, identity string
	clientCA                                   string // inbound_client_ca_pem (ADR-0041)
	timeoutMS, ttlSeconds                      int
	secret                                     *string // new secret, if given
	hasSecret                                  bool    // a secret is stored or given
}

// validate checks what the schema cannot: an absolute HTTPS URL without
// credentials, a parsable trust bundle, a strong enough secret, and the
// credentials inbound_auth needs (ADR-0036).
func (s *Service) validateEndpoint(in endpointInput) fieldErrors {
	var errs fieldErrors
	if l := len(in.name); l < 1 || l > 100 {
		errs.add("/name", "name must have 1 to 100 characters")
	}
	if u, err := url.Parse(in.url); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		errs.add("/url", "url must be an absolute https URL without credentials or fragment")
	}
	if in.caBundle != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(in.caBundle)) {
		errs.add("/ca_bundle_pem", "ca_bundle_pem holds no PEM certificate")
	}
	if in.clientCA != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(in.clientCA)) {
		errs.add("/inbound_client_ca_pem", "inbound_client_ca_pem holds no PEM certificate")
	}
	if in.timeoutMS < 100 || in.timeoutMS > 30000 {
		errs.add("/timeout_ms", "timeout_ms must be between 100 and 30000")
	}
	if in.ttlSeconds < 1 || in.ttlSeconds > 86400 {
		errs.add("/default_ttl_seconds", "default_ttl_seconds must be between 1 and 86400")
	}
	switch in.inboundAuth {
	case "hmac":
	case "mutual_tls":
		if in.identity == "" {
			errs.add("/inbound_client_identity", "inbound_client_identity is required with mutual_tls")
		}
		// Without the client CA bundle no client certificate can be
		// accepted (ADR-0041).
		if in.clientCA == "" {
			errs.add("/inbound_client_ca_pem", "inbound_client_ca_pem is required with mutual_tls")
		}
	default:
		errs.add("/inbound_auth", "inbound_auth must be hmac or mutual_tls")
	}
	if in.secret != nil {
		if len(*in.secret) < minSecretLength {
			errs.add("/hmac_secret", "hmac_secret must have at least %d characters", minSecretLength)
		}
		if s.webhooks.secrets == nil {
			errs.add("/hmac_secret", "this control plane has no secret storage for webhook endpoints")
		}
	}
	// Outbound calls are always signed, so every endpoint needs a secret.
	if !in.hasSecret {
		errs.add("/hmac_secret", "hmac_secret is required: outbound calls are signed with it")
	}
	return errs
}

func (s *Service) sealSecret(ctx context.Context, id string, secret *string) ([]byte, error) {
	return s.webhooks.secrets.Seal(ctx, []byte(*secret), endpointSecretAAD(id))
}

func (h webhookEndpointsHandlers) ListWebhookEndpoints(ctx context.Context, req adminapi.ListWebhookEndpointsRequestObject) (adminapi.ListWebhookEndpointsResponseObject, error) {
	after, ok := decodeCursor(req.Params.Cursor)
	if !ok {
		return adminapi.ListWebhookEndpoints400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
			prob(400, "bad-request", "Bad request", "invalid_parameter", "Invalid cursor.", nil))}, nil
	}
	limit := pageLimit(req.Params.Limit)
	recs, err := h.s.store.ListEndpoints(ctx, after, limit+1)
	if err != nil {
		return nil, err
	}
	out := adminapi.ListWebhookEndpoints200JSONResponse{Items: []adminapi.WebhookEndpoint{}}
	if len(recs) > limit {
		recs = recs[:limit]
		out.NextCursor = ptr(encodeCursor(recs[limit-1].ID))
	}
	for _, r := range recs {
		out.Items = append(out.Items, endpointToAPI(r))
	}
	return out, nil
}

func (h webhookEndpointsHandlers) CreateWebhookEndpoint(ctx context.Context, req adminapi.CreateWebhookEndpointRequestObject) (adminapi.CreateWebhookEndpointResponseObject, error) {
	s := h.s
	if req.Body == nil {
		return adminapi.CreateWebhookEndpoint400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
			prob(400, "bad-request", "Bad request", "invalid_body", "A request body is required.", nil))}, nil
	}
	b := req.Body
	in := endpointInput{
		name: b.Name, url: b.Url, caBundle: deref(b.CaBundlePem), identity: deref(b.InboundClientIdentity),
		clientCA:    deref(b.InboundClientCaPem),
		inboundAuth: "hmac", timeoutMS: defaultTimeoutMS, ttlSeconds: defaultTTLSeconds,
		secret: b.HmacSecret, hasSecret: b.HmacSecret != nil,
	}
	if b.InboundAuth != nil {
		in.inboundAuth = string(*b.InboundAuth)
	}
	if b.TimeoutMs != nil {
		in.timeoutMS = *b.TimeoutMs
	}
	if b.DefaultTtlSeconds != nil {
		in.ttlSeconds = *b.DefaultTtlSeconds
	}
	if errs := s.validateEndpoint(in); len(errs) > 0 {
		return adminapi.CreateWebhookEndpoint422ApplicationProblemPlusJSONResponse{ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(endpointInvalid(errs))}, nil
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	rec := EndpointRecord{
		ID: newID(), Name: in.name, URL: in.url, CABundlePEM: in.caBundle, TimeoutMS: in.timeoutMS, DefaultTTLSeconds: in.ttlSeconds,
		InboundAuth: in.inboundAuth, InboundClientIdentity: in.identity, InboundClientCAPEM: in.clientCA, Revision: 1, CreatedAt: now, UpdatedAt: now, UpdatedBy: s.actor(ctx),
	}
	sealed, err := s.sealSecret(ctx, rec.ID, in.secret)
	if err != nil {
		return nil, err
	}
	rec.HMACSecret = sealed
	actx, err := withAdminAudit(ctx, adminaudit.ActionCreate, endpointTarget(rec), nil, endpointAudit(rec), secretsSet(in.secret))
	if err != nil {
		return nil, err
	}
	if err := s.store.CreateEndpoint(actx, rec); errors.Is(err, ErrNameTaken) {
		return adminapi.CreateWebhookEndpoint409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(
			conflict("name_taken", "A webhook endpoint named "+strconv.Quote(rec.Name)+" already exists."))}, nil
	} else if err != nil {
		return nil, err
	}
	return adminapi.CreateWebhookEndpoint201JSONResponse{Body: endpointToAPI(rec), Headers: adminapi.CreateWebhookEndpoint201ResponseHeaders{
		ETag: ptr(etagOf(rec.Revision)), Location: ptr("/api/admin/v1/webhook-endpoints/" + rec.ID),
	}}, nil
}

func (h webhookEndpointsHandlers) GetWebhookEndpoint(ctx context.Context, req adminapi.GetWebhookEndpointRequestObject) (adminapi.GetWebhookEndpointResponseObject, error) {
	e, err := h.s.store.GetEndpoint(ctx, req.Id.String())
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.GetWebhookEndpoint404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(endpointNotFound(req.Id.String()))}, nil
	}
	if err != nil {
		return nil, err
	}
	return adminapi.GetWebhookEndpoint200JSONResponse{Body: endpointToAPI(e), Headers: adminapi.GetWebhookEndpoint200ResponseHeaders{ETag: ptr(etagOf(e.Revision))}}, nil
}

func (h webhookEndpointsHandlers) UpdateWebhookEndpoint(ctx context.Context, req adminapi.UpdateWebhookEndpointRequestObject) (adminapi.UpdateWebhookEndpointResponseObject, error) {
	s := h.s
	id := req.Id.String()
	cur, err := s.store.GetEndpoint(ctx, id)
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.UpdateWebhookEndpoint404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(endpointNotFound(id))}, nil
	}
	if err != nil {
		return nil, err
	}
	missing, mismatch := ifMatch(req.Params.IfMatch, cur.Revision)
	if missing {
		return adminapi.UpdateWebhookEndpoint428ApplicationProblemPlusJSONResponse{PreconditionRequiredApplicationProblemPlusJSONResponse: adminapi.PreconditionRequiredApplicationProblemPlusJSONResponse(preconditionRequired())}, nil
	}
	if mismatch {
		return adminapi.UpdateWebhookEndpoint412ApplicationProblemPlusJSONResponse{PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(preconditionFailed())}, nil
	}
	if req.Body == nil {
		return adminapi.UpdateWebhookEndpoint400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
			prob(400, "bad-request", "Bad request", "invalid_body", "A request body is required.", nil))}, nil
	}
	b := req.Body
	in := endpointInput{
		name: cur.Name, url: cur.URL, caBundle: cur.CABundlePEM, inboundAuth: cur.InboundAuth, identity: cur.InboundClientIdentity, clientCA: cur.InboundClientCAPEM,
		timeoutMS: cur.TimeoutMS, ttlSeconds: cur.DefaultTTLSeconds, secret: b.HmacSecret, hasSecret: len(cur.HMACSecret) > 0 || b.HmacSecret != nil,
	}
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = *v
		}
	}
	set(&in.name, b.Name)
	set(&in.url, b.Url)
	// null clears an optional member like an empty string (RFC 7396,
	// issue #190).
	mergepatch.Value(&in.caBundle, b.CaBundlePem)
	mergepatch.Value(&in.identity, b.InboundClientIdentity)
	mergepatch.Value(&in.clientCA, b.InboundClientCaPem)
	if b.InboundAuth != nil {
		in.inboundAuth = string(*b.InboundAuth)
	}
	if b.TimeoutMs != nil {
		in.timeoutMS = *b.TimeoutMs
	}
	if b.DefaultTtlSeconds != nil {
		in.ttlSeconds = *b.DefaultTtlSeconds
	}
	if errs := s.validateEndpoint(in); len(errs) > 0 {
		return adminapi.UpdateWebhookEndpoint422ApplicationProblemPlusJSONResponse{ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(endpointInvalid(errs))}, nil
	}
	next := cur
	next.Name, next.URL, next.CABundlePEM, next.InboundAuth, next.InboundClientIdentity = in.name, in.url, in.caBundle, in.inboundAuth, in.identity
	next.InboundClientCAPEM = in.clientCA
	next.TimeoutMS, next.DefaultTTLSeconds = in.timeoutMS, in.ttlSeconds
	next.Revision = cur.Revision + 1
	next.UpdatedAt, next.UpdatedBy = s.now().UTC().Truncate(time.Millisecond), s.actor(ctx)
	if in.secret != nil {
		if next.HMACSecret, err = s.sealSecret(ctx, id, in.secret); err != nil {
			return nil, err
		}
	}
	actx, err := withAdminAudit(ctx, adminaudit.ActionUpdate, endpointTarget(next), endpointAudit(cur), endpointAudit(next), secretsSet(in.secret))
	if err != nil {
		return nil, err
	}
	switch err := s.store.UpdateEndpoint(actx, next); {
	case errors.Is(err, ErrRevisionMismatch):
		return adminapi.UpdateWebhookEndpoint412ApplicationProblemPlusJSONResponse{PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(preconditionFailed())}, nil
	case errors.Is(err, ErrNameTaken):
		return adminapi.UpdateWebhookEndpoint409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(
			conflict("name_taken", "A webhook endpoint named "+strconv.Quote(next.Name)+" already exists."))}, nil
	case errors.Is(err, contracts.ErrNotFound):
		return adminapi.UpdateWebhookEndpoint404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(endpointNotFound(id))}, nil
	case err != nil:
		return nil, err
	}
	next.LastSuccessAt, next.LastErrorAt, next.LastError = cur.LastSuccessAt, cur.LastErrorAt, cur.LastError
	return adminapi.UpdateWebhookEndpoint200JSONResponse{Body: endpointToAPI(next), Headers: adminapi.UpdateWebhookEndpoint200ResponseHeaders{ETag: ptr(etagOf(next.Revision))}}, nil
}

func (h webhookEndpointsHandlers) DeleteWebhookEndpoint(ctx context.Context, req adminapi.DeleteWebhookEndpointRequestObject) (adminapi.DeleteWebhookEndpointResponseObject, error) {
	s := h.s
	id := req.Id.String()
	cur, err := s.store.GetEndpoint(ctx, id)
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.DeleteWebhookEndpoint404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(endpointNotFound(id))}, nil
	}
	if err != nil {
		return nil, err
	}
	missing, mismatch := ifMatch(req.Params.IfMatch, cur.Revision)
	if missing {
		return adminapi.DeleteWebhookEndpoint428ApplicationProblemPlusJSONResponse{PreconditionRequiredApplicationProblemPlusJSONResponse: adminapi.PreconditionRequiredApplicationProblemPlusJSONResponse(preconditionRequired())}, nil
	}
	if mismatch {
		return adminapi.DeleteWebhookEndpoint412ApplicationProblemPlusJSONResponse{PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(preconditionFailed())}, nil
	}
	users, err := s.policiesUsingEndpoint(ctx, id)
	if err != nil {
		return nil, err
	}
	if len(users) > 0 {
		return adminapi.DeleteWebhookEndpoint409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(
			conflict("in_use", "The webhook endpoint is used by "+strconv.Itoa(len(users))+" policies; remove its webhook rules first."))}, nil
	}
	actx, err := withAdminAudit(ctx, adminaudit.ActionDelete, endpointTarget(cur), endpointAudit(cur), nil, nil)
	if err != nil {
		return nil, err
	}
	switch err := s.store.DeleteEndpoint(actx, id, cur.Revision); {
	case errors.Is(err, ErrRevisionMismatch):
		return adminapi.DeleteWebhookEndpoint412ApplicationProblemPlusJSONResponse{PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(preconditionFailed())}, nil
	case errors.Is(err, contracts.ErrNotFound):
		return adminapi.DeleteWebhookEndpoint404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(endpointNotFound(id))}, nil
	case err != nil:
		return nil, err
	}
	return adminapi.DeleteWebhookEndpoint204Response{}, nil
}

// policiesUsingEndpoint returns the policies and sub-policies whose current
// document has a webhook rule for the endpoint.
func (s *Service) policiesUsingEndpoint(ctx context.Context, endpointID string) ([]string, error) {
	var out []string
	after := ""
	for {
		recs, err := s.store.ListPolicies(ctx, PolicyFilter{}, after, 500)
		if err != nil {
			return nil, err
		}
		for _, r := range recs {
			d, err := parseDocument(r.Document)
			if err != nil {
				continue
			}
			uses := false
			d.Root.Walk(func(n *policy.Node) {
				uses = uses || (n.Kind == policy.KindRule && n.Rule == policy.RuleWebhook && n.Endpoint == endpointID)
			})
			if uses {
				out = append(out, r.ID)
			}
		}
		if len(recs) < 500 {
			slices.Sort(out)
			return out, nil
		}
		after = recs[len(recs)-1].ID
	}
}
