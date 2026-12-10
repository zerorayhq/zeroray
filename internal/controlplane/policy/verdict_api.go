package policy

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	webhookapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/webhook"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
	"github.com/zerorayhq/zeroray/internal/policy"
)

var _ contracts.VerdictAPI = verdictAPI{}

// verdictAPI implements POST /api/webhook/v1/verdicts (IF-9 webhook.yaml,
// FR-POL-05): answers to 202 calls and verdict changes pushed by external
// systems.
type verdictAPI struct{ s *Service }

// VerdictAPI returns the IF-9 verdict endpoint. The HMAC signature covers
// the raw body, which the generated strict handler does not keep, so serve
// it through VerdictHandler; called without it, signed pushes answer 401.
func (s *Service) VerdictAPI() contracts.VerdictAPI { return verdictAPI{s} }

type rawPushKey struct{}

// rawPush is what the signature and client certificate checks need from
// the HTTP request.
type rawPush struct {
	body  []byte
	peers []*x509.Certificate
}

// VerdictHandler serves POST /api/webhook/v1/verdicts: it keeps the raw
// body and the verified client certificates for the authentication checks,
// bounds the body size and hands the request to the generated handler. The
// control plane mounts it on its HTTPS listener (WS1).
func (s *Service) VerdictHandler() http.Handler {
	inner := webhookapi.HandlerWithOptions(webhookapi.NewStrictHandler(verdictAPI{s}, nil), webhookapi.ChiServerOptions{
		ErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeWebhookProblem(w, 400, "bad-request", "Bad request", "invalid_request", err.Error())
		},
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, webhookBodyLimit+1))
		if err != nil || len(body) > webhookBodyLimit {
			writeWebhookProblem(w, 400, "bad-request", "Bad request", "invalid_body", "The body is unreadable or larger than 64 KiB.")
			return
		}
		rp := &rawPush{body: body}
		if r.TLS != nil {
			// The listener may have verified the chain against the union of
			// all endpoint client CAs (ADR-0041); authenticate verifies it
			// again against the CA of the endpoint the push names.
			rp.peers = r.TLS.PeerCertificates
		}
		r = r.WithContext(context.WithValue(r.Context(), rawPushKey{}, rp))
		r.Body = io.NopCloser(bytes.NewReader(body))
		inner.ServeHTTP(w, r)
	})
}

func writeWebhookProblem(w http.ResponseWriter, status int, typ, title, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"type":%q,"title":%q,"status":%d,"code":%q,"detail":%q}`, problem.TypeBase+typ, title, status, code, detail)
}

func whProblem(status int, typ, title, code, detail string) webhookapi.Problem {
	return webhookapi.Problem{Status: status, Type: problem.TypeBase + typ, Title: title, Code: &code, Detail: &detail}
}

func unauthorized(detail string) webhookapi.PushVerdict401ApplicationProblemPlusJSONResponse {
	return webhookapi.PushVerdict401ApplicationProblemPlusJSONResponse{UnauthorizedApplicationProblemPlusJSONResponse: webhookapi.UnauthorizedApplicationProblemPlusJSONResponse(
		whProblem(401, "invalid-signature", "Invalid signature", "invalid_signature", detail))}
}

func pushNotFound(code, detail string) webhookapi.PushVerdict404ApplicationProblemPlusJSONResponse {
	return webhookapi.PushVerdict404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: webhookapi.NotFoundApplicationProblemPlusJSONResponse(
		whProblem(404, "not-found", "Not found", code, detail))}
}

func pushInvalid(detail string) webhookapi.PushVerdict422ApplicationProblemPlusJSONResponse {
	return webhookapi.PushVerdict422ApplicationProblemPlusJSONResponse{ValidationFailedApplicationProblemPlusJSONResponse: webhookapi.ValidationFailedApplicationProblemPlusJSONResponse(
		whProblem(422, "validation-failed", "Validation failed", "validation_failed", detail))}
}

// authenticate checks a push against the endpoint's inbound_auth
// (webhook.yaml): the HMAC signature with timestamp window and delivery ID
// replay check, or the client certificate identity.
func (a verdictAPI) authenticate(ctx context.Context, ep EndpointRecord, p webhookapi.PushVerdictParams) string {
	rp, _ := ctx.Value(rawPushKey{}).(*rawPush)
	if ep.InboundAuth == "mutual_tls" {
		if rp == nil || len(rp.peers) == 0 || ep.InboundClientIdentity == "" {
			return "a client certificate is required"
		}
		leaf := rp.peers[0]
		if !verifyClientChain(rp.peers, ep.InboundClientCAPEM, a.s.now()) {
			return "the client certificate is not issued by the endpoint's client CA"
		}
		for _, u := range leaf.URIs {
			if u.String() == ep.InboundClientIdentity {
				return ""
			}
		}
		for _, d := range leaf.DNSNames {
			if d == ep.InboundClientIdentity {
				return ""
			}
		}
		return "the client certificate does not match the endpoint"
	}
	if rp == nil {
		return "the raw body is not available for signature verification"
	}
	if p.ZerorayWebhookId == nil || p.ZerorayWebhookTimestamp == nil || p.ZerorayWebhookSignature == nil {
		return "signature headers are required"
	}
	ts, err := strconv.ParseInt(*p.ZerorayWebhookTimestamp, 10, 64)
	now := a.s.now()
	if err != nil || now.Sub(time.Unix(ts, 0)).Abs() > signatureWindow {
		return "the timestamp is outside the accepted window"
	}
	if len(ep.HMACSecret) == 0 || a.s.webhooks.secrets == nil {
		return "the endpoint has no HMAC secret"
	}
	secret, err := a.s.webhooks.secrets.Open(ctx, ep.HMACSecret, endpointSecretAAD(ep.ID))
	if err != nil {
		a.s.log.ErrorContext(ctx, "open webhook secret", "err", err, "endpoint_id", ep.ID)
		return "the signature cannot be verified"
	}
	id := p.ZerorayWebhookId.String()
	if !verifyWebhookSignature(secret, *p.ZerorayWebhookSignature, *p.ZerorayWebhookTimestamp, id, rp.body) {
		return "invalid signature"
	}
	// Record the delivery only after the signature verified, so forged
	// requests cannot burn delivery IDs.
	fresh, err := a.s.store.RecordDelivery(ctx, ep.ID, id, now)
	if err != nil {
		a.s.log.ErrorContext(ctx, "record webhook delivery", "err", err, "endpoint_id", ep.ID)
		return "the delivery cannot be recorded"
	}
	if !fresh {
		return "repeated delivery ID"
	}
	return ""
}

// PushVerdict implements webhookapi.StrictServerInterface.
func (a verdictAPI) PushVerdict(ctx context.Context, req webhookapi.PushVerdictRequestObject) (webhookapi.PushVerdictResponseObject, error) {
	s := a.s
	epID := req.Params.ZerorayWebhookEndpoint.String()
	ep, err := s.store.GetEndpoint(ctx, epID)
	if errors.Is(err, contracts.ErrNotFound) {
		// Unknown endpoints answer 401, not 404, so the endpoint list cannot
		// be probed without a valid signature.
		return unauthorized("unknown endpoint or invalid signature"), nil
	}
	if err != nil {
		return nil, err
	}
	if msg := a.authenticate(ctx, ep, req.Params); msg != "" {
		s.log.WarnContext(ctx, "webhook push rejected", "endpoint_id", epID, "reason", msg)
		return unauthorized(msg), nil
	}
	b := req.Body
	if b == nil {
		return pushInvalid("A body is required."), nil
	}
	if (b.DecisionId == nil) == (b.User == nil) {
		return pushInvalid("Exactly one of decision_id and user is required."), nil
	}
	if b.Verdict != webhookapi.Allow && b.Verdict != webhookapi.Deny {
		return pushInvalid("verdict must be allow or deny."), nil
	}
	if b.Ttl != nil && (*b.Ttl < 0 || *b.Ttl > 86400) {
		return pushInvalid("ttl must be between 0 and 86400."), nil
	}
	now := s.now()
	reason := ""
	if b.Reason != nil {
		reason = truncate(*b.Reason, 500)
	}
	ttl, singleUse := verdictTTL(b.Ttl, ep, s.webhooks.pendingTimeout)
	v := VerdictRecord{
		EndpointID: epID, State: string(b.Verdict), Reason: reason, SingleUse: singleUse,
		ExpiresAt: now.Add(ttl), UpdatedAt: now,
	}
	if b.DecisionId != nil {
		d, err := s.store.GetWebhookDecision(ctx, b.DecisionId.String(), now)
		// A decision without an inputs digest predates the cache key of
		// issue #273; its verdict must not become a user-wide one.
		if errors.Is(err, contracts.ErrNotFound) || (err == nil && (d.EndpointID != epID || d.InputsDigest == "")) {
			return pushNotFound("decision_not_found", "No recent call of this endpoint has this decision_id."), nil
		}
		if err != nil {
			return nil, err
		}
		// The verdict answers the request inputs of that decision only.
		v.IDPID, v.Subject, v.InputsDigest = d.IDPID, d.Subject, d.InputsDigest
		if err := s.store.PutVerdict(ctx, v); err != nil {
			return nil, err
		}
	} else {
		v.IDPID, v.Subject = b.User.IdpId.String(), b.User.Subject
		if v.Subject == "" {
			return pushInvalid("user.subject must not be empty."), nil
		}
		// Every cached verdict of the user for the endpoint (webhook.yaml);
		// a deny also holds for inputs not seen yet.
		if err := s.store.PutUserVerdict(ctx, v, now); err != nil {
			return nil, err
		}
	}
	idp, subject := v.IDPID, v.Subject
	s.webhooks.metrics.verdict(epID, string(b.Verdict))
	revoked := 0
	if b.Verdict == webhookapi.Deny {
		if revoked, err = s.revokeForDeny(ctx, epID, idp, subject); err != nil {
			// The verdict is stored, so renewals deny within the grant
			// lifetime; the external system retries the push on 5xx.
			return nil, err
		}
	}
	s.log.InfoContext(ctx, "webhook verdict pushed", "endpoint_id", epID, "verdict", string(b.Verdict), "revoked_grants", revoked)
	return webhookapi.PushVerdict200JSONResponse{Status: webhookapi.Applied, RevokedGrants: revoked}, nil
}

// revokeForDeny revokes the user's unexpired grants for the applications
// whose policy uses the endpoint (section 6.9, FR-POL-07).
func (s *Service) revokeForDeny(ctx context.Context, endpointID, idp, subject string) (int, error) {
	apps, err := s.applicationsUsingEndpoint(ctx, endpointID)
	if err != nil || len(apps) == 0 {
		return 0, err
	}
	grants, err := s.store.UnexpiredGrants(ctx, idp, subject, apps, s.now())
	if err != nil {
		return 0, err
	}
	for _, g := range grants {
		if err := s.revocations.RevokeGrant(ctx, g.JTI, g.ExpiresAt, edgev1.RevocationReason_REVOCATION_REASON_WEBHOOK_DENY); err != nil {
			return 0, err
		}
	}
	return len(grants), nil
}

// applicationsUsingEndpoint returns the applications whose current policy,
// sub-policies included, has a webhook rule for the endpoint.
func (s *Service) applicationsUsingEndpoint(ctx context.Context, endpointID string) ([]string, error) {
	var out []string
	uses := map[string]bool{} // policy ID -> uses the endpoint
	opts := contracts.ListOptions{Limit: 200}
	for {
		page, err := s.applications.ListApplications(ctx, opts)
		if err != nil {
			return nil, err
		}
		for _, app := range page.Items {
			if app.PolicyId == nil || app.Id == nil {
				continue
			}
			pid := app.PolicyId.String()
			u, ok := uses[pid]
			if !ok {
				if u, err = s.policyUsesEndpoint(ctx, pid, endpointID); err != nil {
					return nil, err
				}
				uses[pid] = u
			}
			if u {
				out = append(out, app.Id.String())
			}
		}
		if page.NextCursor == "" {
			return out, nil
		}
		opts.Cursor = page.NextCursor
	}
}

func (s *Service) policyUsesEndpoint(ctx context.Context, policyID, endpointID string) (bool, error) {
	rec, err := s.store.GetPolicy(ctx, policyID)
	if errors.Is(err, contracts.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	doc, err := s.pdp.docs.parse(rec)
	if err != nil {
		return false, nil
	}
	res := newStoreResolver(ctx, s.store)
	res.docs = s.pdp.docs
	c, cerr := policy.Compile(doc, res)
	if res.err != nil {
		return false, res.err
	}
	if cerr != nil {
		return false, nil
	}
	for _, e := range c.Endpoints() {
		if e == endpointID {
			return true, nil
		}
	}
	return false, nil
}

// verifyClientChain reports whether the leaf of peers chains to a CA of
// caPEM for client authentication at now (ADR-0041). An endpoint without a
// client CA accepts no certificate.
func verifyClientChain(peers []*x509.Certificate, caPEM string, now time.Time) bool {
	roots := x509.NewCertPool()
	if caPEM == "" || !roots.AppendCertsFromPEM([]byte(caPEM)) {
		return false
	}
	inter := x509.NewCertPool()
	for _, c := range peers[1:] {
		inter.AddCert(c)
	}
	_, err := peers[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err == nil
}

// WebhookClientCAs returns the union of the client CAs of all mutual_tls
// webhook endpoints, for the listener that serves VerdictHandler
// (ADR-0041): it requests client certificates with
// tls.VerifyClientCertIfGiven and this pool, read per handshake through
// GetConfigForClient so that endpoint changes apply without a restart. It
// returns nil when no endpoint uses mutual_tls. The verdict handler still
// checks the chain against the CA of the endpoint a push names.
func (s *Service) WebhookClientCAs(ctx context.Context) (*x509.CertPool, error) {
	var pool *x509.CertPool
	after := ""
	for {
		page, err := s.store.ListEndpoints(ctx, after, 200)
		if err != nil {
			return nil, err
		}
		for _, e := range page {
			if e.InboundAuth != "mutual_tls" || e.InboundClientCAPEM == "" {
				continue
			}
			if pool == nil {
				pool = x509.NewCertPool()
			}
			pool.AppendCertsFromPEM([]byte(e.InboundClientCAPEM))
		}
		if len(page) < 200 {
			return pool, nil
		}
		after = page[len(page)-1].ID
	}
}
