package policy

import (
	"bytes"
	"cmp"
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
	"slices"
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

// verdicts returns the cache state of the endpoints for the session user
// and the request inputs of in, as the library reads it
// (api/spec/policy-evaluation.md section 2.2): a pending call has no
// verdict yet. A verdict cached for other inputs (another application,
// client IP, user agent, group list and so on) is not read (issue #273).
// When the user has both a verdict for these inputs and a user-wide deny
// pushed by user, the newer one counts, the deny on a tie.
//
// A single-use verdict (ttl 0, issue #274) counts only when consume is set
// and this decision deletes it first. Decisions that start no calls
// (consume false) never use one. A single-use verdict that cannot be used
// is skipped and the next record counts, so an unexpired user-wide deny
// behind it still denies (fail closed).
func (w *webhooks) verdicts(ctx context.Context, in callInput, endpoints []string, consume bool) (map[string]policy.Verdict, error) {
	user := in.session.GetUser()
	recs, err := w.store.Verdicts(ctx, user.GetIdpId(), user.GetSubject(), in.digest, endpoints, w.now())
	if err != nil {
		return nil, err
	}
	// Newest first, the deny first on a tie.
	slices.SortStableFunc(recs, func(a, b VerdictRecord) int {
		if c := b.UpdatedAt.Compare(a.UpdatedAt); c != 0 {
			return c
		}
		return cmp.Compare(boolInt(a.State != StateDeny), boolInt(b.State != StateDeny))
	})
	best := make(map[string]VerdictRecord, len(endpoints))
	for _, v := range recs {
		if _, done := best[v.EndpointID]; done {
			continue
		}
		if v.SingleUse {
			if !consume {
				continue
			}
			ok, err := w.store.ConsumeVerdict(ctx, v)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue // another decision used it
			}
		}
		best[v.EndpointID] = v
	}
	out := make(map[string]policy.Verdict, len(best))
	for id, v := range best {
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

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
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
	// digest is inputsDigest of the other fields, part of the cache key.
	digest string
}

// newCallInput builds the call input of a decision and its digest.
func newCallInput(decisionID string, sess *edgev1.Session, app adminapi.Application, client policy.Client, userAgent string, at time.Time) callInput {
	in := callInput{decisionID: decisionID, session: sess, app: app, client: client, userAgent: userAgent, at: at}
	in.digest = inputsDigest(in)
	return in
}

// inputsDigest is the lowercase hex SHA-256 of the decision-relevant inputs
// that a call sends to the external system: the whole verdict request body
// except decision_id, endpoint_id (a key column of its own), callback_url
// and context.time, which differ between calls without changing what is
// decided. A cached verdict answers only decisions with the same digest,
// so a verdict given for one application, client IP, user agent, browser,
// operating system, country, group list or user attribute never answers
// another (issue #273, ADR-0036 amendment of 2026-12-10). The time is left
// out on purpose: the verdict's ttl bounds how long it holds.
func inputsDigest(in callInput) string {
	r := requestInputs(in)
	b, err := json.Marshal(r)
	if err != nil {
		// Cannot happen for these types; an unusable digest must never
		// match a cached verdict.
		b = []byte(newID())
	}
	h := sha256.New()
	h.Write([]byte("zeroray-webhook-inputs-v1\n"))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// start claims and starts the calls of a decision. It never blocks on the
// external systems; a claim held by another call (on any replica) means a
// call is already in flight for this user, endpoint and set of inputs.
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
			EndpointID: ep, IDPID: user.GetIdpId(), Subject: user.GetSubject(), InputsDigest: in.digest, State: StatePending,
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
			InputsDigest: in.digest, ExpiresAt: now.Add(webhookDecisionRetention),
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
	finish := func(state, reason string, ttl time.Duration, singleUse bool) {
		now := w.now()
		if _, err := w.store.FinishCall(ctx, VerdictRecord{
			EndpointID: endpointID, IDPID: user.GetIdpId(), Subject: user.GetSubject(), InputsDigest: in.digest,
			State: state, Reason: reason, SingleUse: singleUse, ExpiresAt: now.Add(ttl), UpdatedAt: now,
		}, claimedAt); err != nil && ctx.Err() == nil {
			w.log.ErrorContext(ctx, "store webhook verdict", "err", err, "endpoint_id", endpointID)
		}
	}
	fail := func(err error) {
		w.count(endpointID, false)
		w.log.WarnContext(ctx, "webhook call failed", "endpoint_id", endpointID, "decision_id", in.decisionID, "err", err)
		finish(StateError, err.Error(), w.errorRetention, false)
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
		ttl, singleUse := verdictTTL(v.Ttl, ep, w.pendingTimeout)
		finish(string(v.Verdict), reason, ttl, singleUse)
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
				EndpointID: endpointID, IDPID: user.GetIdpId(), Subject: user.GetSubject(), InputsDigest: in.digest, State: StateError,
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

// verdictTTL is the cache lifetime of a verdict and whether it is single
// use: the given ttl, else the endpoint's default. ttl 0 ("do not cache")
// makes the verdict single use: it is held for at most the pending window
// so that the decision waiting on the call (the waiting page's retry of
// the decision that started it) can read it, the first decision with the
// same inputs that reads it consumes it, and no later decision sees it
// (issue #274, ADR-0036 amendment of 2026-12-10).
func verdictTTL(ttl *int, ep EndpointRecord, pending time.Duration) (time.Duration, bool) {
	switch {
	case ttl == nil:
		return time.Duration(ep.DefaultTTLSeconds) * time.Second, false
	case *ttl == 0:
		return pending, true
	}
	return time.Duration(*ttl) * time.Second, false
}

func verdictRequest(endpointID, callbackURL string, in callInput) webhookapi.VerdictRequest {
	r := requestInputs(in)
	r.DecisionId = uuid.MustParse(in.decisionID)
	r.EndpointId = uuid.MustParse(endpointID)
	r.Context.Time = in.at.UTC()
	if callbackURL != "" {
		r.CallbackUrl = ptr(callbackURL)
	}
	return r
}

// requestInputs is the verdict request body without decision_id,
// endpoint_id, context.time and callback_url: the inputs the external
// system decides on, which inputsDigest covers.
func requestInputs(in callInput) webhookapi.VerdictRequest {
	s := in.session
	u := s.GetUser()
	var r webhookapi.VerdictRequest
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
