package policy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// TestWebhookRuleWiredEndToEnd drives the webhook rule through the parts
// the control plane binary wires together (cmd/controlplane core.go,
// !188), not through the package's fakes: PostgreSQL as the runtime role
// with every migration, the envelope sealing the HMAC secret, WS1's Admin
// API server and router hosting WS3's policies and webhook-endpoints areas
// with RBAC, applications created and assigned through WS1 and read back
// through WS1's reader, the verdict API over HTTP and AccessService over
// gRPC. Only the identity provider session (WS2) and the grant signer
// (WS11) are test doubles.
//
// It checks FR-POL-05 (asynchronous call, cached verdict, pushed verdict
// change) and FR-POL-02 (the webhook rule type, ANDed with a group rule):
// the first decision is pending and denies by default while the external
// system has not answered; the call is signed and carries the decision;
// the pushed allow is cached so later decisions allow without a new call;
// a pushed deny revokes the grant on a data plane following
// WatchRevocations within 10 seconds (FR-POL-07) and the next decision
// denies.
func TestWebhookRuleWiredEndToEnd(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	owner, app := coretest.StartAppDB(t)
	ctx := context.Background()
	kp, err := envelope.NewRandomSoftwareProvider("test")
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}

	// WS1's Admin API server, as newCore builds it.
	srv := &adminapi.Server{Store: store.New(app), Envelope: env, BaseDomain: "access.example.com", Auth: coretest.Authenticator}
	const callback = "https://admin.example.org/api/webhook/v1/verdicts"
	h := newHarnessWith(t, &PGStore{Pool: app}, func(c *Config) {
		c.Applications = adminapi.Reader{S: srv}
		c.Secrets = env
		c.WebhookCallbackURL = callback
	})
	h.svc.webhooks.pendingTimeout = 2 * time.Second
	t.Cleanup(h.svc.webhooks.close)
	srv.Hosted.PoliciesHandlers = h.svc.AdminHandlers()
	srv.Hosted.WebhookEndpointsHandlers = h.svc.WebhookEndpointsHandlers()
	srv.Policies, srv.Revoker = h.svc, h.svc.Revoker()
	adminHandler, err := srv.Handler()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/admin/v1/", adminHandler)
	mux.Handle("/api/webhook/v1/verdicts", h.svc.VerdictHandler())
	cp := httptest.NewServer(mux)
	t.Cleanup(cp.Close)

	call := func(method, path, token, body string, header map[string]string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, cp.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := cp.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	create := func(path, token string, body any) string {
		t.Helper()
		raw, _ := json.Marshal(body)
		code, b := call(http.MethodPost, "/api/admin/v1"+path, token, string(raw), nil)
		var out struct {
			ID string `json:"id"`
		}
		if code != http.StatusCreated || json.Unmarshal(b, &out) != nil || out.ID == "" {
			t.Fatalf("POST %s: %d %s", path, code, b)
		}
		return out.ID
	}
	pa, sa := coretest.Token("pa"), coretest.Token("sa")

	// The external system answers 202 and pushes its verdict later.
	ext := newExternalSystem(t)
	ext.setAnswer(func(w http.ResponseWriter) { w.WriteHeader(http.StatusAccepted) })

	// The System Administrator may not manage webhook endpoints (section 5.9).
	epBody := map[string]any{"name": "EDR", "url": ext.srv.URL + "/verdict", "ca_bundle_pem": ext.caPEM(), "hmac_secret": whSecret, "timeout_ms": 2000}
	rawEP, _ := json.Marshal(epBody)
	if code, b := call(http.MethodPost, "/api/admin/v1/webhook-endpoints", sa, string(rawEP), nil); code != http.StatusForbidden {
		t.Fatalf("webhook endpoint created by a System Administrator: %d %s", code, b)
	}
	endpoint := create("/webhook-endpoints", pa, epBody)
	// The secret is stored sealed, never in plain text (NFR-SEC-04).
	var sealed []byte
	if err := owner.QueryRow(ctx, `SELECT hmac_secret FROM webhook_endpoints WHERE id = $1`, endpoint).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if len(sealed) == 0 || strings.Contains(string(sealed), whSecret) {
		t.Fatal("HMAC secret not sealed in the database")
	}

	var doc map[string]any
	root := `{"all":[` + groupRule("grp-ops") + `,{"rule":"webhook","endpoint":"` + endpoint + `"}]}`
	if err := json.Unmarshal([]byte(`{"schema":"zeroray.policy/v1","root":`+root+`}`), &doc); err != nil {
		t.Fatal(err)
	}
	pid := create("/policies", pa, map[string]any{"name": "EDR check", "kind": KindPolicy, "document": doc})
	group := create("/ray-groups", sa, map[string]any{"name": "dmz"})
	appID := create("/applications", sa, map[string]any{
		"name": "CRM", "slug": "crm", "protocol": "https", "ray_group_id": group,
		"target": map[string]any{"host": "crm.internal.example.com", "port": 443},
	})
	req, _ := http.NewRequest(http.MethodGet, cp.URL+"/api/admin/v1/applications/"+appID, nil)
	req.Header.Set("Authorization", pa)
	got, err := cp.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = got.Body.Close()
	etag := got.Header.Get("ETag")
	if code, b := call(http.MethodPut, "/api/admin/v1/applications/"+appID+"/policy", pa, `{"policy_id":"`+pid+`"}`, map[string]string{"If-Match": etag}); code != http.StatusOK {
		t.Fatalf("assign policy: %d %s", code, b)
	}

	const token = "tok-wired"
	h.sessions.put(token, session(whSession, whUser, "grp-ops"))
	client := edgev1.NewAccessServiceClient(serve(t, h))
	// The same client IP and user agent as the fake data plane below: a
	// verdict answers only decisions with the inputs of its call (#273).
	authorize := func() *edgev1.Decision {
		t.Helper()
		r, err := client.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: token, ApplicationId: appID, Context: &edgev1.RequestContext{
			ClientIp: exIP, UserAgent: exUA, RequestId: "req-wired",
		}})
		if err != nil {
			t.Fatal(err)
		}
		return r.Decision
	}
	push := func(body string) {
		t.Helper()
		ts, id := strconv.FormatInt(h.clock.Now().Unix(), 10), uuid.NewString()
		code, b := call(http.MethodPost, "/api/webhook/v1/verdicts", "", body, map[string]string{
			"Zeroray-Webhook-Endpoint":  endpoint,
			"Zeroray-Webhook-Id":        id,
			"Zeroray-Webhook-Timestamp": ts,
			"Zeroray-Webhook-Signature": signWebhook([]byte(whSecret), ts, id, []byte(body)),
		})
		if code != http.StatusOK {
			t.Fatalf("push %s: %d %s", body, code, b)
		}
	}

	// Default deny while pending: the decision does not wait for the
	// external system (section 7.4 items 2 and 3).
	if d := authorize(); !pending(d) || d.GetGrant() != nil {
		t.Fatalf("first decision: %v", d)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(ext.calls()) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	calls := ext.calls()
	ext.mu.Lock()
	badSig := ext.badSig
	ext.mu.Unlock()
	if len(calls) != 1 || badSig != 0 {
		t.Fatalf("external system calls %d, bad signatures %d", len(calls), badSig)
	}
	if calls[0].Application.Id.String() != appID || calls[0].CallbackUrl == nil || *calls[0].CallbackUrl != callback || calls[0].EndpointId.String() != endpoint {
		t.Fatalf("call payload %+v", calls[0])
	}
	if d := authorize(); !pending(d) {
		t.Fatalf("decision before the push: %v", d)
	}

	// The pushed allow for the decision is cached; later decisions allow
	// without calling the external system again.
	push(`{"decision_id":"` + calls[0].DecisionId.String() + `","verdict":"allow","ttl":600}`)
	if d := authorize(); d.GetGrant() == nil {
		t.Fatalf("decision after the pushed allow: %v", d)
	}
	dp := newFakeDataPlane(t, client, token)
	dp.open(appID)
	if n := len(ext.calls()); n != 1 {
		t.Fatalf("external system called %d times with a cached verdict", n)
	}

	// A pushed verdict change to deny revokes the grant on the data plane
	// and the next decision denies.
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	dp.watch(wctx)
	start := time.Now()
	push(`{"user":{"idp_id":"` + exIDP + `","subject":"subject-` + whUser + `"},"verdict":"deny","reason":"host isolated"}`)
	took := dp.waitDropped(appID, start, 10*time.Second)
	t.Logf("from the pushed deny to the grant dropped on the data plane: %v (limit 10 s, FR-POL-07)", took)
	if d := authorize(); d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
		t.Fatalf("decision after the pushed deny: %v", d)
	}
}
