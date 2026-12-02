package policy

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// outboxEvent is the part of an IF-8 admin event the tests check.
type outboxEvent struct {
	Class   string `json:"class"`
	Action  string `json:"action"`
	Outcome string `json:"outcome"`
	Actor   struct {
		Type string `json:"type"`
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"actor"`
	Target struct {
		Type string `json:"type"`
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"target"`
	Component string         `json:"component"`
	Details   map[string]any `json:"details"`
	raw       string
}

func outbox(t *testing.T, pool *pgxpool.Pool) []outboxEvent {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT event_json FROM audit_outbox ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []outboxEvent
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var ev outboxEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Fatal(err)
		}
		ev.raw = string(raw)
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestAdminChangesAudited_FR_AUD_02: every change of a policy or webhook
// endpoint through WS3's Admin API areas writes one IF-8 admin event to
// the audit outbox, with the action, the target and its name, the acting
// administrator, and the before and after API representations. A webhook
// endpoint's HMAC secret appears only by name under secrets_set, never by
// value (NFR-SEC-04). Requests refused before the write, such as a stale
// ETag, write no event (#194).
func TestAdminChangesAudited_FR_AUD_02(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	_, app := coretest.StartAppDB(t)
	kp, err := envelope.NewRandomSoftwareProvider("test")
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, &PGStore{Pool: app}, func(c *Config) { c.Secrets = env })
	t.Cleanup(h.svc.webhooks.close)
	ctx := adminCtx
	hd, wh := h.svc.AdminHandlers(), h.svc.WebhookEndpointsHandlers()
	const carolID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b01"

	check := func(ev outboxEvent, action, typ, id, name string, before, after bool) {
		t.Helper()
		if ev.Class != "admin" || ev.Action != action || ev.Outcome != "success" || ev.Component != "controlplane" ||
			ev.Actor.Type != "admin" || ev.Actor.ID != carolID || ev.Actor.Name != "carol@example.org" ||
			ev.Target.Type != typ || ev.Target.ID != id || ev.Target.Name != name {
			t.Fatalf("event %s", ev.raw)
		}
		if _, ok := ev.Details["before"]; ok != before {
			t.Fatalf("before present %v, want %v: %s", ok, before, ev.raw)
		}
		if _, ok := ev.Details["after"]; ok != after {
			t.Fatalf("after present %v, want %v: %s", ok, after, ev.raw)
		}
	}

	// Policy: create, update, stale update (no event), delete.
	pid := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))
	evs := outbox(t, app)
	if len(evs) != 1 {
		t.Fatalf("%d events after create", len(evs))
	}
	check(evs[0], "create", "policy", pid, "Ops", false, true)
	if doc, _ := json.Marshal(evs[0].Details["after"]); !strings.Contains(string(doc), "grp-ops") {
		t.Fatalf("after holds no document: %s", doc)
	}
	ur, err := hd.UpdatePolicy(ctx, adminapi.UpdatePolicyRequestObject{Id: uuid.MustParse(pid), Params: adminapi.UpdatePolicyParams{IfMatch: etagOf(1)},
		Body: &adminapi.PolicyUpdate{Name: ptr("Operations")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ur.(adminapi.UpdatePolicy200JSONResponse); !ok {
		t.Fatalf("update: %+v", ur)
	}
	if r, _ := hd.UpdatePolicy(ctx, adminapi.UpdatePolicyRequestObject{Id: uuid.MustParse(pid), Params: adminapi.UpdatePolicyParams{IfMatch: etagOf(1)},
		Body: &adminapi.PolicyUpdate{Name: ptr("Stale")}}); r == nil {
		t.Fatal("stale update")
	}
	evs = outbox(t, app)
	if len(evs) != 2 {
		t.Fatalf("%d events after update and stale update", len(evs))
	}
	check(evs[1], "update", "policy", pid, "Operations", true, true)
	b, _ := evs[1].Details["before"].(map[string]any)
	a, _ := evs[1].Details["after"].(map[string]any)
	if b["name"] != "Ops" || a["name"] != "Operations" {
		t.Fatalf("before/after %v / %v", b["name"], a["name"])
	}
	dr, err := hd.DeletePolicy(ctx, adminapi.DeletePolicyRequestObject{Id: uuid.MustParse(pid), Params: adminapi.DeletePolicyParams{IfMatch: etagOf(2)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := dr.(adminapi.DeletePolicy204Response); !ok {
		t.Fatalf("delete: %+v", dr)
	}
	evs = outbox(t, app)
	if len(evs) != 3 {
		t.Fatalf("%d events after delete", len(evs))
	}
	check(evs[2], "delete", "policy", pid, "Operations", true, false)

	// Webhook endpoint: create with a secret, update replacing it, delete.
	cr, err := wh.CreateWebhookEndpoint(ctx, adminapi.CreateWebhookEndpointRequestObject{Body: &adminapi.WebhookEndpointCreate{
		Name: "EDR", Url: "https://edr.example.org/hook", HmacSecret: ptr(whSecret),
	}})
	if err != nil {
		t.Fatal(err)
	}
	created, ok := cr.(adminapi.CreateWebhookEndpoint201JSONResponse)
	if !ok {
		t.Fatalf("create endpoint: %s", problemDetail(cr))
	}
	eid := created.Body.Id.String()
	const rotated = "rotated-test-secret-0123456789abcdef"
	upd, err := wh.UpdateWebhookEndpoint(ctx, adminapi.UpdateWebhookEndpointRequestObject{Id: uuid.MustParse(eid), Params: adminapi.UpdateWebhookEndpointParams{IfMatch: etagOf(1)},
		Body: &adminapi.WebhookEndpointUpdate{TimeoutMs: ptr(4000), HmacSecret: ptr(rotated)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := upd.(adminapi.UpdateWebhookEndpoint200JSONResponse); !ok {
		t.Fatalf("update endpoint: %s", problemDetail(upd))
	}
	del, err := wh.DeleteWebhookEndpoint(ctx, adminapi.DeleteWebhookEndpointRequestObject{Id: uuid.MustParse(eid), Params: adminapi.DeleteWebhookEndpointParams{IfMatch: etagOf(2)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := del.(adminapi.DeleteWebhookEndpoint204Response); !ok {
		t.Fatalf("delete endpoint: %s", problemDetail(del))
	}
	evs = outbox(t, app)
	if len(evs) != 6 {
		t.Fatalf("%d events after the endpoint changes", len(evs))
	}
	check(evs[3], "create", "webhook_endpoint", eid, "EDR", false, true)
	check(evs[4], "update", "webhook_endpoint", eid, "EDR", true, true)
	check(evs[5], "delete", "webhook_endpoint", eid, "EDR", true, false)
	for _, ev := range evs[3:5] {
		if s, _ := json.Marshal(ev.Details["secrets_set"]); string(s) != `["hmac_secret"]` {
			t.Fatalf("secrets_set %s in %s", s, ev.raw)
		}
	}
	if b, a := evs[4].Details["before"].(map[string]any), evs[4].Details["after"].(map[string]any); b["timeout_ms"] == a["timeout_ms"] {
		t.Fatalf("timeout change not in before/after: %s", evs[4].raw)
	}
	for _, ev := range evs {
		if strings.Contains(ev.raw, whSecret) || strings.Contains(ev.raw, rotated) {
			t.Fatalf("secret in the audit event: %s", ev.raw)
		}
	}
}

// TestAdminAuditSameTransaction_FR_AUD_02 is the failure-injection test:
// when the audit event cannot be written, the change does not commit,
// so no policy or webhook endpoint change is ever left unaudited (#194).
func TestAdminAuditSameTransaction_FR_AUD_02(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	owner, app := coretest.StartAppDB(t)
	bg := context.Background()
	kp, err := envelope.NewRandomSoftwareProvider("test")
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, &PGStore{Pool: app}, func(c *Config) { c.Secrets = env })
	t.Cleanup(h.svc.webhooks.close)
	pid := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))

	if _, err := owner.Exec(bg, `REVOKE INSERT ON audit_outbox FROM zeroray_app`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = owner.Exec(bg, `GRANT INSERT ON audit_outbox TO zeroray_app`) })

	var doc adminapi.PolicyDocument
	if err := json.Unmarshal([]byte(`{"schema":"zeroray.policy/v1","root":`+groupRule("grp-x")+`}`), &doc); err != nil {
		t.Fatal(err)
	}
	if r, err := h.svc.AdminHandlers().CreatePolicy(adminCtx, adminapi.CreatePolicyRequestObject{
		Body: &adminapi.PolicyCreate{Name: "Unaudited", Kind: adminapi.PolicyCreateKind(KindPolicy), Document: doc},
	}); err == nil {
		t.Fatalf("create committed without its audit event: %+v", r)
	}
	if r, err := h.svc.AdminHandlers().UpdatePolicy(adminCtx, adminapi.UpdatePolicyRequestObject{Id: uuid.MustParse(pid),
		Params: adminapi.UpdatePolicyParams{IfMatch: etagOf(1)}, Body: &adminapi.PolicyUpdate{Name: ptr("Renamed")}}); err == nil {
		t.Fatalf("update committed without its audit event: %+v", r)
	}
	if r, err := h.svc.AdminHandlers().DeletePolicy(adminCtx, adminapi.DeletePolicyRequestObject{Id: uuid.MustParse(pid),
		Params: adminapi.DeletePolicyParams{IfMatch: etagOf(1)}}); err == nil {
		t.Fatalf("delete committed without its audit event: %+v", r)
	}
	if r, err := h.svc.WebhookEndpointsHandlers().CreateWebhookEndpoint(adminCtx, adminapi.CreateWebhookEndpointRequestObject{Body: &adminapi.WebhookEndpointCreate{
		Name: "EDR", Url: "https://edr.example.org/hook", HmacSecret: ptr(whSecret),
	}}); err == nil {
		t.Fatalf("endpoint create committed without its audit event: %+v", r)
	}

	var policies, endpoints int
	if err := owner.QueryRow(bg, `SELECT (SELECT count(*) FROM policies), (SELECT count(*) FROM webhook_endpoints)`).Scan(&policies, &endpoints); err != nil {
		t.Fatal(err)
	}
	p, err := h.store.GetPolicy(bg, pid)
	if err != nil || policies != 1 || endpoints != 0 || p.Name != "Ops" || p.Revision != 1 {
		t.Fatalf("after failed audit: %d policies, %d endpoints, policy %q rev %d, %v", policies, endpoints, p.Name, p.Revision, err)
	}
}
