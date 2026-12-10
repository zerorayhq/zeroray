package policy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/oapi-codegen/nullable"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.yaml.in/yaml/v3"

	"github.com/zerorayhq/zeroray/api"
	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	webhookapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/webhook"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestWebhookSignatureVector verifies the worked example of webhook.yaml
// (IF-9, FR-POL-05).
func TestWebhookSignatureVector(t *testing.T) {
	raw, err := api.OpenAPI.ReadFile("openapi/webhook.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Info struct {
			Vector struct {
				Secret     string `yaml:"secret"`
				Timestamp  string `yaml:"timestamp"`
				DeliveryID string `yaml:"delivery_id"`
				Body       string `yaml:"body"`
				Signature  string `yaml:"signature"`
			} `yaml:"x-zeroray-signature-test-vector"`
		} `yaml:"info"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	v := doc.Info.Vector
	if v.Signature == "" {
		t.Fatal("test vector missing")
	}
	if got := signWebhook([]byte(v.Secret), v.Timestamp, v.DeliveryID, []byte(v.Body)); got != v.Signature {
		t.Fatalf("signature %s, want %s", got, v.Signature)
	}
	rotated := "v1=" + strings.Repeat("0", 64) + " " + v.Signature
	if !verifyWebhookSignature([]byte(v.Secret), rotated, v.Timestamp, v.DeliveryID, []byte(v.Body)) {
		t.Error("rotation header with one valid value rejected")
	}
	if verifyWebhookSignature([]byte(v.Secret), v.Signature, v.Timestamp, v.DeliveryID, []byte(v.Body+" ")) {
		t.Error("changed body accepted")
	}
}

// fakeSealer stands in for the envelope; it binds the associated data.
type fakeSealer struct{}

func (fakeSealer) Seal(_ context.Context, p, aad []byte) ([]byte, error) {
	return append(append([]byte("sealed:"+string(aad)+":"), p...), 0), nil
}

func (fakeSealer) Open(_ context.Context, s, aad []byte) ([]byte, error) {
	prefix := []byte("sealed:" + string(aad) + ":")
	if !bytes.HasPrefix(s, prefix) || len(s) < len(prefix)+1 {
		return nil, errors.New("wrong associated data")
	}
	return bytes.Clone(s[len(prefix) : len(s)-1]), nil
}

const whSecret = "webhook-test-secret-0123456789abcdef"

// externalSystem is the mock external system behind a webhook endpoint.
type externalSystem struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	answer   func(w http.ResponseWriter) // nil: allow
	requests []webhookapi.VerdictRequest
	badSig   int
}

func newExternalSystem(t *testing.T) *externalSystem {
	x := &externalSystem{t: t}
	x.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		x.mu.Lock()
		if !verifyWebhookSignature([]byte(whSecret), r.Header.Get("Zeroray-Webhook-Signature"),
			r.Header.Get("Zeroray-Webhook-Timestamp"), r.Header.Get("Zeroray-Webhook-Id"), body) {
			x.badSig++
		}
		var req webhookapi.VerdictRequest
		_ = json.Unmarshal(body, &req)
		x.requests = append(x.requests, req)
		answer := x.answer
		x.mu.Unlock()
		if answer == nil {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"verdict":"allow","ttl":300}`))
			return
		}
		answer(w)
	}))
	t.Cleanup(x.srv.Close)
	return x
}

func (x *externalSystem) setAnswer(f func(w http.ResponseWriter)) {
	x.mu.Lock()
	x.answer = f
	x.mu.Unlock()
}

func (x *externalSystem) calls() []webhookapi.VerdictRequest {
	x.mu.Lock()
	defer x.mu.Unlock()
	return append([]webhookapi.VerdictRequest(nil), x.requests...)
}

func (x *externalSystem) caPEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: x.srv.Certificate().Raw}))
}

type webhookHarness struct {
	*harness
	ext      *externalSystem
	endpoint string
	app      string
	policy   string
	verdicts http.Handler
	client   edgev1.AccessServiceClient
}

const whSession = "0193a6f0-0000-7000-8000-00000000d201"
const whUser = "0193a6f0-0000-7000-8000-00000000e201"

// newWebhookHarness wires a policy service with webhook support, a mock
// external system, an endpoint and an application whose policy is
// "group grp-ops AND webhook".
func newWebhookHarness(t *testing.T, rule string) *webhookHarness {
	return newWebhookHarnessWith(t, nil, rule)
}

// newWebhookHarnessWith is newWebhookHarness on the given store (nil: the
// memory store).
func newWebhookHarnessWith(t *testing.T, store Store, rule string) *webhookHarness {
	h := &webhookHarness{harness: newHarnessWith(t, store, func(c *Config) {
		c.Secrets = fakeSealer{}
		c.WebhookCallbackURL = "https://admin.example.org/api/webhook/v1/verdicts"
	})}
	h.svc.webhooks.pendingTimeout = 400 * time.Millisecond
	t.Cleanup(h.svc.webhooks.close)
	h.ext = newExternalSystem(t)
	h.endpoint = h.createEndpoint(t, "EDR", h.ext.srv.URL+"/verdict", h.ext.caPEM())
	if rule == "" {
		rule = `{"rule":"webhook","endpoint":"` + h.endpoint + `"}`
	}
	rule = strings.ReplaceAll(rule, "ENDPOINT", h.endpoint)
	h.policy = h.createPolicy(t, "EDR policy", KindPolicy, `{"all":[`+groupRule("grp-ops")+`,`+rule+`]}`)
	h.app = newAppID()
	h.apps.put(app(h.app, "crm", h.policy))
	h.sessions.put("tok-wh", session(whSession, whUser, "grp-ops"))
	h.verdicts = h.svc.VerdictHandler()
	h.client = edgev1.NewAccessServiceClient(serve(t, h.harness))
	return h
}

func (h *webhookHarness) createEndpoint(t *testing.T, name, u, ca string) string {
	t.Helper()
	r, err := h.svc.WebhookEndpointsHandlers().CreateWebhookEndpoint(adminCtx, adminapi.CreateWebhookEndpointRequestObject{Body: &adminapi.WebhookEndpointCreate{
		Name: name, Url: u, CaBundlePem: ptr(ca), HmacSecret: ptr(whSecret), TimeoutMs: ptr(1000),
	}})
	if err != nil {
		t.Fatal(err)
	}
	ok, isOK := r.(adminapi.CreateWebhookEndpoint201JSONResponse)
	if !isOK {
		t.Fatalf("create endpoint: %s", problemDetail(r))
	}
	return ok.Body.Id.String()
}

func (h *webhookHarness) authorize(t *testing.T) *edgev1.Decision {
	t.Helper()
	r, err := h.client.Authorize(context.Background(), &edgev1.AuthorizeRequest{SessionToken: "tok-wh", ApplicationId: h.app, Context: &edgev1.RequestContext{
		ClientIp: exIP, UserAgent: uaChromeWin, RequestId: "req-wh",
	}})
	if err != nil {
		t.Fatal(err)
	}
	return r.Decision
}

// waitDecision retries Authorize like the waiting page until the decision
// is no longer pending or the deadline passes.
func (h *webhookHarness) waitDecision(t *testing.T, within time.Duration) *edgev1.Decision {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		d := h.authorize(t)
		if d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_PENDING || time.Now().After(deadline) {
			return d
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// push sends a signed verdict push through the HTTP handler.
func (h *webhookHarness) push(t *testing.T, endpoint, body string, mod func(*http.Request)) (int, string) {
	t.Helper()
	ts, id := strconv.FormatInt(h.clock.Now().Unix(), 10), uuid.NewString()
	req := httptest.NewRequest(http.MethodPost, "/api/webhook/v1/verdicts", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Zeroray-Webhook-Endpoint", endpoint)
	req.Header.Set("Zeroray-Webhook-Id", id)
	req.Header.Set("Zeroray-Webhook-Timestamp", ts)
	req.Header.Set("Zeroray-Webhook-Signature", signWebhook([]byte(whSecret), ts, id, []byte(body)))
	if mod != nil {
		mod(req)
	}
	rec := httptest.NewRecorder()
	h.verdicts.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func pending(d *edgev1.Decision) bool {
	return d.GetDenial().GetReason() == edgev1.DenyReason_DENY_REASON_PENDING
}

// TestWebhookAllow: without a cached verdict the decision is pending, the
// call carries the decision, user and context with a valid signature, and
// the 200 allow answer is cached so the retried decision allows (FR-POL-05,
// section 7.4 items 2 to 4).
func TestWebhookAllow(t *testing.T) {
	h := newWebhookHarness(t, "")
	first := h.authorize(t)
	if !pending(first) || first.GetDenial().GetRetryAfter() == nil {
		t.Fatalf("first decision %v, want pending with retry_after", first)
	}
	d := h.waitDecision(t, 3*time.Second)
	if d.GetGrant() == nil {
		t.Fatalf("decision after allow verdict: %v", d)
	}
	calls := h.ext.calls()
	if len(calls) != 1 {
		t.Fatalf("%d calls, want 1 (verdict cached)", len(calls))
	}
	c := calls[0]
	if c.DecisionId.String() != first.GetDenial().GetDecisionId() || c.EndpointId.String() != h.endpoint ||
		c.User.Subject != "subject-"+whUser || c.User.IdpId.String() != exIDP || len(c.Groups) != 1 || c.Groups[0] != "grp-ops" ||
		c.Application.Name != "crm" || c.Context.ClientIp != exIP || c.Context.Browser == nil || *c.Context.Browser.Family != "chrome" ||
		c.CallbackUrl == nil || *c.CallbackUrl != "https://admin.example.org/api/webhook/v1/verdicts" {
		t.Errorf("call body %+v", c)
	}
	if h.ext.badSig != 0 {
		t.Error("outbound call signature invalid")
	}
	g, _ := h.svc.WebhookEndpointsHandlers().GetWebhookEndpoint(adminCtx, adminapi.GetWebhookEndpointRequestObject{Id: uuid.MustParse(h.endpoint)})
	if hl := g.(adminapi.GetWebhookEndpoint200JSONResponse).Body.Health; hl == nil || hl.LastSuccessAt == nil {
		t.Errorf("health not recorded: %+v", hl)
	}
}

// TestWebhookDeny: a 200 deny answer denies with policy_denied (FR-POL-05).
func TestWebhookDeny(t *testing.T) {
	h := newWebhookHarness(t, "")
	h.ext.setAnswer(func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"verdict":"deny","reason":"EDR alert"}`)) })
	d := h.waitDecision(t, 3*time.Second)
	if d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
		t.Fatalf("decision %v, want policy_denied", d)
	}
}

// TestWebhookAcceptedThenCallback: a 202 answer keeps the decision pending
// until the external system pushes the verdict for the decision_id
// (FR-POL-05, webhook.yaml).
func TestWebhookAcceptedThenCallback(t *testing.T) {
	h := newWebhookHarness(t, "")
	h.svc.webhooks.pendingTimeout = 5 * time.Second
	h.ext.setAnswer(func(w http.ResponseWriter) { w.WriteHeader(http.StatusAccepted) })
	first := h.authorize(t)
	if !pending(first) {
		t.Fatalf("first decision %v", first)
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(h.ext.calls()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if d := h.authorize(t); !pending(d) {
		t.Fatalf("decision after 202: %v, want pending", d)
	}
	code, body := h.push(t, h.endpoint, `{"decision_id":"`+first.GetDenial().GetDecisionId()+`","verdict":"allow","ttl":600}`, nil)
	if code != 200 || !strings.Contains(body, `"status":"applied"`) {
		t.Fatalf("push: %d %s", code, body)
	}
	if d := h.authorize(t); d.GetGrant() == nil {
		t.Fatalf("decision after callback: %v", d)
	}
	if n := len(h.ext.calls()); n != 1 {
		t.Errorf("%d calls, want 1", n)
	}
	// FR-MON-05: the 202 counts as a pending verdict and the push as an
	// allow verdict of the endpoint (ADR-0077).
	for outcome, want := range map[string]float64{"pending": 1, "allow": 1, "deny": 0} {
		if got := testutil.ToFloat64(h.svc.webhooks.metrics.webhookVerdicts.WithLabelValues(h.endpoint, outcome)); got != want {
			t.Errorf("%s verdicts %v, want %v", outcome, got, want)
		}
	}
}

// TestWebhookTimeout: a 202 without a push, and an endpoint slower than its
// timeout, both end in the rule's on_error value, deny by default
// (section 7.4 item 4, FR-POL-05).
func TestWebhookTimeout(t *testing.T) {
	t.Run("no callback", func(t *testing.T) {
		h := newWebhookHarness(t, "")
		h.ext.setAnswer(func(w http.ResponseWriter) { w.WriteHeader(http.StatusAccepted) })
		d := h.waitDecision(t, 3*time.Second)
		if d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
			t.Fatalf("decision %v, want policy_denied after the pending timeout", d)
		}
		g, _ := h.svc.WebhookEndpointsHandlers().GetWebhookEndpoint(adminCtx, adminapi.GetWebhookEndpointRequestObject{Id: uuid.MustParse(h.endpoint)})
		if hl := g.(adminapi.GetWebhookEndpoint200JSONResponse).Body.Health; hl.LastError == nil || !strings.Contains(*hl.LastError, "no verdict") {
			t.Errorf("health %+v", hl)
		}
	})
	t.Run("slow endpoint", func(t *testing.T) {
		h := newWebhookHarness(t, "")
		block := make(chan struct{})
		t.Cleanup(func() { close(block) })
		h.ext.setAnswer(func(w http.ResponseWriter) { <-block })
		d := h.waitDecision(t, 4*time.Second)
		if d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
			t.Fatalf("decision %v, want policy_denied after the call timeout", d)
		}
	})
}

// TestWebhookErrorsDefaultToDeny: non-2xx answers, malformed bodies and
// unknown verdicts deny unless the rule says on_error allow (FR-POL-05).
func TestWebhookErrorsDefaultToDeny(t *testing.T) {
	for name, answer := range map[string]func(http.ResponseWriter){
		"500":          func(w http.ResponseWriter) { w.WriteHeader(500) },
		"malformed":    func(w http.ResponseWriter) { _, _ = w.Write([]byte(`not json`)) },
		"verdict":      func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"verdict":"maybe"}`)) },
		"redirect":     func(w http.ResponseWriter) { w.Header().Set("Location", "https://example.org/"); w.WriteHeader(302) },
		"negative ttl": func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"verdict":"allow","ttl":-1}`)) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newWebhookHarness(t, "")
			h.ext.setAnswer(answer)
			if d := h.waitDecision(t, 3*time.Second); d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
				t.Fatalf("decision %v, want policy_denied", d)
			}
		})
	}
	t.Run("on_error allow", func(t *testing.T) {
		h := newWebhookHarness(t, `{"rule":"webhook","endpoint":"ENDPOINT","on_error":"allow"}`)
		h.ext.setAnswer(func(w http.ResponseWriter) { w.WriteHeader(503) })
		if d := h.waitDecision(t, 3*time.Second); d.GetGrant() == nil {
			t.Fatalf("decision %v, want allow", d)
		}
	})
	t.Run("on_pending allow does not wait", func(t *testing.T) {
		h := newWebhookHarness(t, `{"rule":"webhook","endpoint":"ENDPOINT","on_pending":"allow"}`)
		h.ext.setAnswer(func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"verdict":"deny"}`)) })
		if d := h.authorize(t); d.GetGrant() == nil {
			t.Fatalf("first decision %v, want allow while pending", d)
		}
		deadline := time.Now().Add(3 * time.Second)
		for h.authorize(t).GetGrant() != nil {
			if time.Now().After(deadline) {
				t.Fatal("decision still allows after the deny verdict")
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	t.Run("irrelevant webhook not called", func(t *testing.T) {
		h := newWebhookHarness(t, "")
		h.sessions.put("tok-wh", session(whSession, whUser, "grp-sales"))
		if d := h.authorize(t); d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
			t.Fatalf("decision %v", d)
		}
		time.Sleep(100 * time.Millisecond)
		if n := len(h.ext.calls()); n != 0 {
			t.Fatalf("%d calls for a decision that does not depend on the webhook", n)
		}
	})
}

// TestWebhookPushedDeny: a pushed deny for a user revokes that user's
// grants of applications using the endpoint, the revocation reaches the
// data plane stream, and the next decision denies (section 6.9, FR-POL-05,
// FR-POL-07).
func TestWebhookPushedDeny(t *testing.T) {
	h := newWebhookHarness(t, "")
	// An application whose policy does not use the endpoint keeps its grant.
	other := newAppID()
	h.apps.put(app(other, "wiki", h.createPolicy(t, "Ops only", KindPolicy, groupRule("grp-ops"))))
	d := h.waitDecision(t, 3*time.Second)
	g := d.GetGrant()
	if g == nil {
		t.Fatalf("decision %v", d)
	}
	og := authorize(t, h.client, "tok-wh", other).GetGrant()
	if og == nil {
		t.Fatal("other application denied")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, err := h.client.WatchRevocations(ctx, &edgev1.WatchRevocationsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan *edgev1.Revocation, 16)
	go func() {
		for {
			r, err := stream.Recv()
			if err != nil {
				return
			}
			for _, rv := range r.GetRevocations() {
				got <- rv
			}
		}
	}()

	start := time.Now()
	code, body := h.push(t, h.endpoint, `{"user":{"idp_id":"`+exIDP+`","subject":"subject-`+whUser+`"},"verdict":"deny","reason":"EDR alert"}`, nil)
	if code != 200 || !strings.Contains(body, `"revoked_grants":1`) {
		t.Fatalf("push: %d %s", code, body)
	}
	timeout := time.After(10 * time.Second)
	for {
		select {
		case rv := <-got:
			if rv.GetGrantJti() == og.Jti {
				t.Fatal("grant of an application without the webhook revoked")
			}
			if rv.GetGrantJti() != g.Jti {
				continue
			}
			if rv.GetReason() != edgev1.RevocationReason_REVOCATION_REASON_WEBHOOK_DENY {
				t.Errorf("reason %v", rv.GetReason())
			}
			t.Logf("revocation reached the data plane stream after %v", time.Since(start))
			if d := h.authorize(t); d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
				t.Errorf("decision after pushed deny: %v", d)
			}
			return
		case <-timeout:
			t.Fatal("revocation did not reach the data plane within 10 s (FR-POL-07)")
		}
	}
}

// TestVerdictPushAuthentication: signatures, the timestamp window, replayed
// delivery IDs, unknown endpoints and decisions, malformed bodies and the
// client certificate mode of pushed verdicts (FR-POL-05, webhook.yaml).
func TestVerdictPushAuthentication(t *testing.T) {
	h := newWebhookHarness(t, "")
	byUser := `{"user":{"idp_id":"` + exIDP + `","subject":"alice"},"verdict":"allow"}`
	for _, c := range []struct {
		name     string
		endpoint string
		body     string
		mod      func(*http.Request)
		want     int
	}{
		{"valid", "", byUser, nil, 200},
		{"bad signature", "", byUser, func(r *http.Request) { r.Header.Set("Zeroray-Webhook-Signature", "v1="+strings.Repeat("a", 64)) }, 401},
		{"missing signature", "", byUser, func(r *http.Request) { r.Header.Del("Zeroray-Webhook-Signature") }, 401},
		{"stale timestamp", "", byUser, func(r *http.Request) {
			ts := strconv.FormatInt(h.clock.Now().Add(-10*time.Minute).Unix(), 10)
			id := r.Header.Get("Zeroray-Webhook-Id")
			r.Header.Set("Zeroray-Webhook-Timestamp", ts)
			r.Header.Set("Zeroray-Webhook-Signature", signWebhook([]byte(whSecret), ts, id, []byte(byUser)))
		}, 401},
		{"unknown endpoint", "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7777", byUser, nil, 401},
		{"both decision and user", "", `{"decision_id":"0193a73f-9a8b-7c6d-8e5f-4a3b2c1d0e9f","user":{"idp_id":"` + exIDP + `","subject":"a"},"verdict":"deny"}`, nil, 422},
		{"neither", "", `{"verdict":"deny"}`, nil, 422},
		{"unknown decision", "", `{"decision_id":"0193a73f-9a8b-7c6d-8e5f-4a3b2c1d0e9f","verdict":"deny"}`, nil, 404},
		{"ttl too large", "", `{"user":{"idp_id":"` + exIDP + `","subject":"a"},"verdict":"deny","ttl":90000}`, nil, 422},
		{"not json", "", `{`, nil, 400},
	} {
		t.Run(c.name, func(t *testing.T) {
			ep := c.endpoint
			if ep == "" {
				ep = h.endpoint
			}
			if code, body := h.push(t, ep, c.body, c.mod); code != c.want {
				t.Fatalf("status %d (%s), want %d", code, body, c.want)
			}
		})
	}
	t.Run("replayed delivery", func(t *testing.T) {
		ts, id := strconv.FormatInt(h.clock.Now().Unix(), 10), uuid.NewString()
		fixed := func(r *http.Request) {
			r.Header.Set("Zeroray-Webhook-Id", id)
			r.Header.Set("Zeroray-Webhook-Timestamp", ts)
			r.Header.Set("Zeroray-Webhook-Signature", signWebhook([]byte(whSecret), ts, id, []byte(byUser)))
		}
		if code, _ := h.push(t, h.endpoint, byUser, fixed); code != 200 {
			t.Fatalf("first delivery %d", code)
		}
		if code, _ := h.push(t, h.endpoint, byUser, fixed); code != 401 {
			t.Fatalf("replayed delivery %d, want 401", code)
		}
	})
	t.Run("mutual tls", func(t *testing.T) {
		hd := h.svc.WebhookEndpointsHandlers()
		update := func(body adminapi.WebhookEndpointUpdate) adminapi.UpdateWebhookEndpointResponseObject {
			t.Helper()
			g, _ := hd.GetWebhookEndpoint(adminCtx, adminapi.GetWebhookEndpointRequestObject{Id: uuid.MustParse(h.endpoint)})
			etag := *g.(adminapi.GetWebhookEndpoint200JSONResponse).Body.Etag
			r, err := hd.UpdateWebhookEndpoint(adminCtx, adminapi.UpdateWebhookEndpointRequestObject{
				Id: uuid.MustParse(h.endpoint), Params: adminapi.UpdateWebhookEndpointParams{IfMatch: etag}, Body: &body,
			})
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		mtls := ptr(adminapi.WebhookEndpointUpdateInboundAuth("mutual_tls"))
		identity := nullable.NewNullableWithValue("spiffe://edr.example.org/push")
		// The client CA bundle is required with mutual_tls and must hold a
		// certificate (ADR-0041).
		if _, ok := update(adminapi.WebhookEndpointUpdate{InboundAuth: mtls, InboundClientIdentity: identity}).(adminapi.UpdateWebhookEndpoint422ApplicationProblemPlusJSONResponse); !ok {
			t.Fatal("mutual_tls without a client CA accepted")
		}
		if _, ok := update(adminapi.WebhookEndpointUpdate{InboundAuth: mtls, InboundClientIdentity: identity, InboundClientCaPem: nullable.NewNullableWithValue("nope")}).(adminapi.UpdateWebhookEndpoint422ApplicationProblemPlusJSONResponse); !ok {
			t.Fatal("client CA without a certificate accepted")
		}
		if pool, err := h.svc.WebhookClientCAs(context.Background()); err != nil || pool != nil {
			t.Fatalf("client CAs without mutual_tls endpoints: %v %v", pool, err)
		}

		ca, caPEM := testCA(t, "Push CA")
		other, _ := testCA(t, "Other CA")
		r := update(adminapi.WebhookEndpointUpdate{InboundAuth: mtls, InboundClientIdentity: identity, InboundClientCaPem: nullable.NewNullableWithValue(caPEM)})
		ok, isOK := r.(adminapi.UpdateWebhookEndpoint200JSONResponse)
		if !isOK {
			t.Fatalf("switch to mutual_tls: %s", problemDetail(r))
		}
		if ok.Body.InboundClientCaPem == nil || *ok.Body.InboundClientCaPem != caPEM {
			t.Fatalf("client CA not returned: %+v", ok.Body)
		}
		if pool, err := h.svc.WebhookClientCAs(context.Background()); err != nil || pool == nil {
			t.Fatalf("client CAs: %v %v", pool, err)
		}
		if code, _ := h.push(t, h.endpoint, byUser, nil); code != 401 {
			t.Fatalf("push without client certificate: %d, want 401", code)
		}
		withCert := func(c *x509.Certificate) func(*http.Request) {
			return func(r *http.Request) { r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}} }
		}
		now := h.clock.Now()
		for name, tc := range map[string]struct {
			cert *x509.Certificate
			want int
		}{
			"matching certificate": {ca.leaf(t, "spiffe://edr.example.org/push", x509.ExtKeyUsageClientAuth, now), 200},
			"other identity":       {ca.leaf(t, "spiffe://other.example.org/push", x509.ExtKeyUsageClientAuth, now), 401},
			"other CA":             {other.leaf(t, "spiffe://edr.example.org/push", x509.ExtKeyUsageClientAuth, now), 401},
			"server-only usage":    {ca.leaf(t, "spiffe://edr.example.org/push", x509.ExtKeyUsageServerAuth, now), 401},
			"expired":              {ca.leaf(t, "spiffe://edr.example.org/push", x509.ExtKeyUsageClientAuth, now.Add(-48*time.Hour)), 401},
		} {
			if code, body := h.push(t, h.endpoint, byUser, withCert(tc.cert)); code != tc.want {
				t.Errorf("%s: %d %s, want %d", name, code, body, tc.want)
			}
		}

		// Merge patch null semantics (issue #190, FR-ADM-06): the client
		// identity and CA cannot be cleared while mutual_tls needs them, and
		// null clears them together with the switch back to hmac.
		var clear adminapi.WebhookEndpointUpdate
		clear.InboundClientIdentity.SetNull()
		if _, ok := update(clear).(adminapi.UpdateWebhookEndpoint422ApplicationProblemPlusJSONResponse); !ok {
			t.Fatal("clearing the client identity under mutual_tls accepted")
		}
		clear.InboundAuth = ptr(adminapi.WebhookEndpointUpdateInboundAuth("hmac"))
		clear.InboundClientCaPem.SetNull()
		clear.CaBundlePem.SetNull()
		r = update(clear)
		if ok, isOK = r.(adminapi.UpdateWebhookEndpoint200JSONResponse); !isOK {
			t.Fatalf("clear with null: %s", problemDetail(r))
		}
		if b := ok.Body; b.InboundClientIdentity != nil || b.InboundClientCaPem != nil || b.CaBundlePem != nil {
			t.Fatalf("null did not clear: %+v", b)
		}
	})
}

// testIssuer is a throwaway CA for client certificate tests.
type testIssuer struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func testCA(t *testing.T, name string) (testIssuer, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-72 * time.Hour), NotAfter: time.Now().Add(72 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return testIssuer{cert, key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// leaf issues a certificate with a URI SAN and one extended key usage,
// valid for 24 hours from notBefore.
func (ti testIssuer) leaf(t *testing.T, uri string, usage x509.ExtKeyUsage, notBefore time.Time) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(uri)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "push client"},
		NotBefore: notBefore, NotAfter: notBefore.Add(24 * time.Hour),
		URIs: []*url.URL{u}, ExtKeyUsage: []x509.ExtKeyUsage{usage}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ti.cert, &key.PublicKey, ti.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert
}

// TestWebhookEndpointsResource covers the IF-1 webhook-endpoints resource:
// validation, write-only secret, ETags, name conflicts, delete protection
// while a policy uses the endpoint, and saving webhook rules only for
// existing endpoints (FR-POL-05, policy-evaluation.md section 5).
func TestWebhookEndpointsResource(t *testing.T) {
	h := newWebhookHarness(t, "")
	hd := h.svc.WebhookEndpointsHandlers()
	for name, body := range map[string]adminapi.WebhookEndpointCreate{
		"http url":          {Name: "a", Url: "http://edr.example.org/v", HmacSecret: ptr(whSecret)},
		"credentials":       {Name: "a", Url: "https://u:p@edr.example.org/v", HmacSecret: ptr(whSecret)},
		"no secret":         {Name: "a", Url: "https://edr.example.org/v"},
		"short secret":      {Name: "a", Url: "https://edr.example.org/v", HmacSecret: ptr("short")},
		"bad ca bundle":     {Name: "a", Url: "https://edr.example.org/v", HmacSecret: ptr(whSecret), CaBundlePem: ptr("nope")},
		"mtls without id":   {Name: "a", Url: "https://edr.example.org/v", HmacSecret: ptr(whSecret), InboundAuth: ptr(adminapi.WebhookEndpointCreateInboundAuth("mutual_tls"))},
		"timeout too short": {Name: "a", Url: "https://edr.example.org/v", HmacSecret: ptr(whSecret), TimeoutMs: ptr(10)},
	} {
		r, err := hd.CreateWebhookEndpoint(adminCtx, adminapi.CreateWebhookEndpointRequestObject{Body: &body})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := r.(adminapi.CreateWebhookEndpoint422ApplicationProblemPlusJSONResponse); !ok {
			t.Errorf("%s: %T, want 422", name, r)
		}
	}
	r, _ := hd.CreateWebhookEndpoint(adminCtx, adminapi.CreateWebhookEndpointRequestObject{Body: &adminapi.WebhookEndpointCreate{Name: "edr", Url: "https://x.example.org/", HmacSecret: ptr(whSecret)}})
	if _, ok := r.(adminapi.CreateWebhookEndpoint409ApplicationProblemPlusJSONResponse); !ok {
		t.Errorf("duplicate name: %T", r)
	}
	g, _ := hd.GetWebhookEndpoint(adminCtx, adminapi.GetWebhookEndpointRequestObject{Id: uuid.MustParse(h.endpoint)})
	ep := g.(adminapi.GetWebhookEndpoint200JSONResponse).Body
	if ep.HmacSecretSet == nil || !*ep.HmacSecretSet || ep.TimeoutMs != 1000 || ep.DefaultTtlSeconds != 300 || ep.InboundAuth != "hmac" {
		t.Errorf("endpoint %+v", ep)
	}
	if b, _ := json.Marshal(ep); strings.Contains(string(b), whSecret) {
		t.Error("secret returned")
	}
	if rec, _ := h.store.GetEndpoint(context.Background(), h.endpoint); bytes.Contains(rec.HMACSecret, []byte("sealed:")) == false {
		t.Error("secret stored without the sealer")
	}

	u, _ := hd.UpdateWebhookEndpoint(adminCtx, adminapi.UpdateWebhookEndpointRequestObject{Id: uuid.MustParse(h.endpoint),
		Params: adminapi.UpdateWebhookEndpointParams{IfMatch: `"r99"`}, Body: &adminapi.WebhookEndpointUpdate{TimeoutMs: ptr(2000)}})
	if _, ok := u.(adminapi.UpdateWebhookEndpoint412ApplicationProblemPlusJSONResponse); !ok {
		t.Errorf("stale etag: %T", u)
	}
	u, _ = hd.UpdateWebhookEndpoint(adminCtx, adminapi.UpdateWebhookEndpointRequestObject{Id: uuid.MustParse(h.endpoint),
		Params: adminapi.UpdateWebhookEndpointParams{IfMatch: *ep.Etag}, Body: &adminapi.WebhookEndpointUpdate{TimeoutMs: ptr(2000), DefaultTtlSeconds: ptr(60)}})
	up, ok := u.(adminapi.UpdateWebhookEndpoint200JSONResponse)
	if !ok || up.Body.TimeoutMs != 2000 || up.Body.DefaultTtlSeconds != 60 || !*up.Body.HmacSecretSet {
		t.Fatalf("update: %s", problemDetail(u))
	}

	// Webhook rules need an existing endpoint.
	if r := create(t, h.harness, "unknown endpoint", KindPolicy, `{"rule":"webhook","endpoint":"0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7777"}`); r == nil {
		t.Fatal("nil")
	} else if _, ok := r.(adminapi.CreatePolicy422ApplicationProblemPlusJSONResponse); !ok || !strings.Contains(problemDetail(r), "does not exist") {
		t.Errorf("unknown endpoint accepted: %s", problemDetail(r))
	}

	// Delete is refused while the policy uses the endpoint.
	d, _ := hd.DeleteWebhookEndpoint(adminCtx, adminapi.DeleteWebhookEndpointRequestObject{Id: uuid.MustParse(h.endpoint), Params: adminapi.DeleteWebhookEndpointParams{IfMatch: *up.Body.Etag}})
	if _, ok := d.(adminapi.DeleteWebhookEndpoint409ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("delete in use: %T", d)
	}
	spare := h.createEndpoint(t, "spare", "https://spare.example.org/v", "")
	l, _ := hd.ListWebhookEndpoints(adminCtx, adminapi.ListWebhookEndpointsRequestObject{Params: adminapi.ListWebhookEndpointsParams{Limit: ptr(1)}})
	page := l.(adminapi.ListWebhookEndpoints200JSONResponse)
	if len(page.Items) != 1 || page.NextCursor == nil {
		t.Fatalf("list page %+v", page)
	}
	d, _ = hd.DeleteWebhookEndpoint(adminCtx, adminapi.DeleteWebhookEndpointRequestObject{Id: uuid.MustParse(spare), Params: adminapi.DeleteWebhookEndpointParams{IfMatch: `"r1"`}})
	if _, ok := d.(adminapi.DeleteWebhookEndpoint204Response); !ok {
		t.Fatalf("delete unused: %s", problemDetail(d))
	}
}

// TestWebhookRulesNeedSecretStorage: without a secret sealer the control
// plane refuses webhook rules, because no endpoint could hold its secret
// encrypted at rest (FR-POL-05, NFR-SEC-04).
func TestWebhookRulesNeedSecretStorage(t *testing.T) {
	h := newHarness(t, nil)
	r := create(t, h, "webhook", KindPolicy, `{"rule":"webhook","endpoint":"0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a85"}`)
	if _, ok := r.(adminapi.CreatePolicy422ApplicationProblemPlusJSONResponse); !ok || !strings.Contains(problemDetail(r), `rule type \"webhook\"`) {
		t.Fatalf("webhook rule accepted without secret storage: %s", problemDetail(r))
	}
}
