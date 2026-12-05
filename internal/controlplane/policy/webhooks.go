package policy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	webhookapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/webhook"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/policy"
)

// SecretSealer seals the HMAC secrets of webhook endpoints at rest
// (NFR-SEC-04). *envelope.Envelope implements it.
type SecretSealer interface {
	Seal(ctx context.Context, plaintext, associatedData []byte) ([]byte, error)
	Open(ctx context.Context, sealed, associatedData []byte) ([]byte, error)
}

func endpointSecretAAD(id string) []byte { return []byte("webhook_endpoints/" + id + "/hmac_secret") }

// Timing of the webhook worker (section 7.4 item 2, ADR-0036).
const (
	// webhookPendingTimeout is how long a decision waits for a verdict
	// after a call started, including a 202 answered by a later push; then
	// the call counts as failed and the rule takes its on_error value.
	webhookPendingTimeout = 10 * time.Second
	// webhookErrorRetention is how long a failed call is remembered before
	// the next decision tries again.
	webhookErrorRetention = 30 * time.Second
	// webhookDecisionRetention is how long a push may still name the
	// decision_id of a call.
	webhookDecisionRetention = time.Hour
	// webhookBodyLimit bounds response and push bodies.
	webhookBodyLimit = 64 << 10
	// signatureWindow is the accepted clock difference of signed requests
	// (webhook.yaml).
	signatureWindow = 300 * time.Second
)

// signWebhook returns the v1 signature of webhook.yaml: HMAC-SHA256 over
// "zeroray-webhook-v1", the timestamp, the delivery ID and the body,
// joined by LF.
func signWebhook(secret []byte, timestamp, deliveryID string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("zeroray-webhook-v1\n" + timestamp + "\n" + deliveryID + "\n"))
	mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// verifyWebhookSignature checks a signature header, which may carry several
// space-separated v1 values during secret rotation; one valid value is
// enough. The comparison is constant-time.
func verifyWebhookSignature(secret []byte, header, timestamp, deliveryID string, body []byte) bool {
	want := []byte(signWebhook(secret, timestamp, deliveryID, body))
	ok := false
	for _, v := range bytes.Fields([]byte(header)) {
		if hmac.Equal(v, want) {
			ok = true
		}
	}
	return ok
}

// webhooks is the webhook worker (section 5.3, FR-POL-05): it reads cached
// verdicts for decisions, starts the outbound calls the library asks for,
// stores their answers and tracks endpoint health.
type webhooks struct {
	store       Store
	secrets     SecretSealer // nil: webhook rules are not available
	now         func() time.Time
	log         *slog.Logger
	callbackURL string
	metrics     *metrics

	pendingTimeout time.Duration
	errorRetention time.Duration
	client         func(EndpointRecord) (*http.Client, error)

	// ctx bounds the calls in flight; Close cancels it and waits.
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newWebhooks(store Store, secrets SecretSealer, callbackURL string, now func() time.Time, log *slog.Logger) *webhooks {
	ctx, cancel := context.WithCancel(context.Background())
	return &webhooks{
		store: store, secrets: secrets, now: now, log: log, callbackURL: callbackURL,
		pendingTimeout: webhookPendingTimeout, errorRetention: webhookErrorRetention, client: endpointClient,
		ctx: ctx, cancel: cancel,
	}
}

// close stops the calls in flight and waits for them.
func (w *webhooks) close() {
	w.cancel()
	w.wg.Wait()
}

// endpointClient builds the HTTP client of one endpoint: its own trust
// bundle when set, TLS 1.2 or later, its timeout, no redirects and no
// connection reuse across endpoints.
func endpointClient(e EndpointRecord) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if e.CABundlePEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(e.CABundlePEM)) {
			return nil, errors.New("ca_bundle_pem holds no certificate")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{
		Transport: tr, Timeout: time.Duration(e.TimeoutMS) * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// verdicts returns the cache state of the endpoints for the session user,
// as the library reads it (api/spec/policy-evaluation.md section 2.2): a
// pending call has no verdict yet.
func (w *webhooks) verdicts(ctx context.Context, sess *edgev1.Session, endpoints []string) (map[string]policy.Verdict, error) {
	recs, err := w.store.Verdicts(ctx, sess.GetUser().GetIdpId(), sess.GetUser().GetSubject(), endpoints, w.now())
	if err != nil {
		return nil, err
	}
	out := make(map[string]policy.Verdict, len(recs))
	for id, v := range recs {
		switch v.State {
		case StateAllow:
			out[id] = policy.VerdictAllow
		case StateDeny:
			out[id] = policy.VerdictDeny
		case StateError:
			out[id] = policy.VerdictError
		}
	}
	return out, nil
}

// callInput is what an outbound call tells the external system.
type callInput struct {
	decisionID string
	endpoints  []string
	session    *edgev1.Session
	app        adminapi.Application
	client     policy.Client
	userAgent  string
	at         time.Time
}

// start claims and starts the calls of a decision. It never blocks on the
// external systems; a claim held by another call (on any replica) means a
// call is already in flight for this user and endpoint.
func (w *webhooks) start(ctx context.Context, in callInput) {
	if in.decisionID == "" {
		in.decisionID = newID()
	}
	user := in.session.GetUser()
	// The claim time identifies the call when it finishes; PostgreSQL keeps
	// microseconds.
	now := w.now().Truncate(time.Microsecond)
	for _, ep := range in.endpoints {
		claimed, err := w.store.ClaimCall(ctx, VerdictRecord{
			EndpointID: ep, IDPID: user.GetIdpId(), Subject: user.GetSubject(), State: StatePending,
			ExpiresAt: now.Add(w.pendingTimeout), UpdatedAt: now,
		}, now)
		if err != nil {
			w.log.ErrorContext(ctx, "claim webhook call", "err", err, "endpoint_id", ep)
			continue
		}
		if !claimed {
			continue
		}
		if err := w.store.InsertWebhookDecision(ctx, WebhookDecision{
			DecisionID: in.decisionID, EndpointID: ep, IDPID: user.GetIdpId(), Subject: user.GetSubject(),
			ExpiresAt: now.Add(webhookDecisionRetention),
		}); err != nil {
			w.log.ErrorContext(ctx, "record webhook decision", "err", err, "endpoint_id", ep)
		}
		w.wg.Add(1)
		go func(ep string) {
			defer w.wg.Done()
			w.call(ep, in, now)
		}(ep)
	}
}

// call performs one outbound call and stores its outcome.
// claimedAt is the time of its claim, which FinishCall matches so that a
// late outcome never replaces a newer call's claim.
func (w *webhooks) call(endpointID string, in callInput, claimedAt time.Time) {
	ctx := w.ctx
	user := in.session.GetUser()
	finish := func(state, reason string, ttl time.Duration) {
		now := w.now()
		if _, err := w.store.FinishCall(ctx, VerdictRecord{
			EndpointID: endpointID, IDPID: user.GetIdpId(), Subject: user.GetSubject(), State: state, Reason: reason,
			ExpiresAt: now.Add(ttl), UpdatedAt: now,
		}, claimedAt); err != nil && ctx.Err() == nil {
			w.log.ErrorContext(ctx, "store webhook verdict", "err", err, "endpoint_id", endpointID)
		}
	}
	fail := func(err error) {
		w.count(endpointID, false)
		w.log.WarnContext(ctx, "webhook call failed", "endpoint_id", endpointID, "decision_id", in.decisionID, "err", err)
		finish(StateError, err.Error(), w.errorRetention)
		_ = w.store.SetEndpointHealth(ctx, endpointID, w.now(), truncate(err.Error(), 500))
	}

	ep, err := w.store.GetEndpoint(ctx, endpointID)
	if err != nil {
		fail(fmt.Errorf("load endpoint: %w", err))
		return
	}
	if len(ep.HMACSecret) == 0 || w.secrets == nil {
		fail(errors.New("endpoint has no HMAC secret"))
		return
	}
	secret, err := w.secrets.Open(ctx, ep.HMACSecret, endpointSecretAAD(ep.ID))
	if err != nil {
		fail(fmt.Errorf("open HMAC secret: %w", err))
		return
	}
	body, err := json.Marshal(verdictRequest(endpointID, w.callbackURL, in))
	if err != nil {
		fail(err)
		return
	}
	hc, err := w.client(ep)
	if err != nil {
		fail(err)
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.URL, bytes.NewReader(body))
	if err != nil {
		fail(err)
		return
	}
	ts, id := strconv.FormatInt(w.now().Unix(), 10), uuid.NewString()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Zeroray-Webhook-Id", id)
	req.Header.Set("Zeroray-Webhook-Timestamp", ts)
	req.Header.Set("Zeroray-Webhook-Signature", signWebhook(secret, ts, id, body))
	started := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		fail(fmt.Errorf("call: %w", err))
		return
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, webhookBodyLimit+1))
	if err != nil {
		fail(fmt.Errorf("read answer: %w", err))
		return
	}
	switch resp.StatusCode {
	case http.StatusOK:
		var v webhookapi.VerdictResponse
		if len(data) > webhookBodyLimit || json.Unmarshal(data, &v) != nil || (v.Verdict != webhookapi.Allow && v.Verdict != webhookapi.Deny) ||
			(v.Ttl != nil && (*v.Ttl < 0 || *v.Ttl > 86400)) {
			fail(errors.New("malformed verdict"))
			return
		}
		reason := ""
		if v.Reason != nil {
			reason = truncate(*v.Reason, 500)
		}
		finish(string(v.Verdict), reason, verdictTTL(v.Ttl, ep, w.pendingTimeout))
		w.count(endpointID, true)
		w.metrics.verdict(endpointID, string(v.Verdict))
		_ = w.store.SetEndpointHealth(ctx, endpointID, w.now(), "")
	case http.StatusAccepted:
		// The verdict follows as a push; without one the call times out.
		w.metrics.verdict(endpointID, "pending")
		_ = w.store.SetEndpointHealth(ctx, endpointID, w.now(), "")
		select {
		case <-ctx.Done():
		case <-time.After(max(0, w.pendingTimeout-time.Since(started))):
			now := w.now()
			if done, err := w.store.FinishCall(ctx, VerdictRecord{
				EndpointID: endpointID, IDPID: user.GetIdpId(), Subject: user.GetSubject(), State: StateError,
				Reason: "no verdict pushed in time", ExpiresAt: now.Add(w.errorRetention), UpdatedAt: now,
			}, claimedAt); err == nil && done {
				w.count(endpointID, false)
				w.log.WarnContext(ctx, "webhook verdict not pushed in time", "endpoint_id", endpointID, "decision_id", in.decisionID)
				_ = w.store.SetEndpointHealth(ctx, endpointID, now, "no verdict pushed within "+w.pendingTimeout.String())
			} else if err == nil {
				w.count(endpointID, true) // the verdict was pushed in time
			}
		}
	default:
		fail(fmt.Errorf("answer status %d", resp.StatusCode))
	}
}

// verdictTTL is the cache lifetime of a verdict: the given ttl, else the
// endpoint's default; ttl 0 ("do not cache") keeps the verdict only for the
// decisions waiting on it, for the pending window (ADR-0036).
func verdictTTL(ttl *int, ep EndpointRecord, pending time.Duration) time.Duration {
	switch {
	case ttl == nil:
		return time.Duration(ep.DefaultTTLSeconds) * time.Second
	case *ttl == 0:
		return pending
	}
	return time.Duration(*ttl) * time.Second
}

func verdictRequest(endpointID, callbackURL string, in callInput) webhookapi.VerdictRequest {
	s := in.session
	u := s.GetUser()
	var r webhookapi.VerdictRequest
	r.DecisionId = uuid.MustParse(in.decisionID)
	r.EndpointId = uuid.MustParse(endpointID)
	r.User.Id, _ = uuid.Parse(u.GetUserId())
	r.User.IdpId, _ = uuid.Parse(u.GetIdpId())
	r.User.Subject = u.GetSubject()
	if u.GetDisplayName() != "" {
		r.User.DisplayName = ptr(u.GetDisplayName())
	}
	if u.GetEmail() != "" {
		e := u.GetEmail()
		r.User.Email = (*openapi_types.Email)(&e)
	}
	r.Groups = []string{}
	for _, g := range s.GetGroups() {
		r.Groups = append(r.Groups, g.GetExternalId())
	}
	if in.app.Id != nil {
		r.Application.Id = *in.app.Id
	}
	r.Application.Name = in.app.Name
	r.Application.Hostname = in.app.Hostname
	if in.client.IP.IsValid() {
		r.Context.ClientIp = in.client.IP.String()
	}
	if in.client.Country != "" {
		r.Context.Country = ptr(in.client.Country)
	}
	if in.userAgent != "" {
		r.Context.UserAgent = ptr(truncate(in.userAgent, 1024))
	}
	if b := in.client.Browser; b != nil {
		r.Context.Browser = &struct {
			Family       *string `json:"family,omitempty"`
			MajorVersion *int    `json:"major_version,omitempty"`
		}{Family: ptr(b.Family), MajorVersion: ptr(b.Major)}
	}
	if in.client.OS != "" {
		r.Context.Os = &struct {
			Family *string `json:"family,omitempty"`
		}{Family: ptr(in.client.OS)}
	}
	r.Context.Time = in.at.UTC()
	if callbackURL != "" {
		r.CallbackUrl = ptr(callbackURL)
	}
	return r
}

// count records a call outcome (zeroray_controlplane_webhook_calls_total).
// A call answered with 202 counts once, as success when its verdict was
// pushed in time and as failure when not.
func (w *webhooks) count(endpointID string, ok bool) {
	if w.metrics == nil {
		return
	}
	outcome := "failure"
	if ok {
		outcome = "success"
	}
	w.metrics.webhookCalls.WithLabelValues(endpointID, outcome).Inc()
}
