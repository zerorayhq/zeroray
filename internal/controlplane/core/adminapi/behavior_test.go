package adminapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/zerorayhq/zeroray/api"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminaudit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

const wikiBody = `{"name":"Wiki","slug":"wiki","protocol":"https","target":{"host":"wiki.internal.example.com","port":443},"ray_group_id":"` + exampleGroupID + `"}`

// reply is the status and headers of a finished Admin API call.
type reply struct {
	StatusCode int
	Header     http.Header
}

func (h *harness) do(t *testing.T, method, path, contentType, body string, header ...string) (reply, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, h.http.URL+"/api/admin/v1"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", coretest.Token("sa", "pa", "au"))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := h.http.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return reply{StatusCode: resp.StatusCode, Header: resp.Header}, b
}

func count(t *testing.T, h *harness, table string) int {
	t.Helper()
	var n int
	if err := h.pool.QueryRow(context.Background(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func auditSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	raw, err := api.Schemas.ReadFile("schema/audit-event.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	if err := c.AddResource("audit-event.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("audit-event.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestAuditInSameTransaction proves that an administrative change and its
// audit event commit together: when the commit fails, neither the change
// nor the event exists; when it succeeds, both do, and the event conforms
// to IF-8 (FR-AUD-02, ADR-0016).
func TestAuditInSameTransaction(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	appsBefore, auditBefore := count(t, h, "applications"), count(t, h, "audit_outbox")

	h.server.Store.BeforeCommit = func(context.Context, pgx.Tx) error { return errors.New("injected commit failure") }
	resp, _ := h.do(t, http.MethodPost, "/applications", "application/json", wikiBody)
	if resp.StatusCode < 500 {
		t.Fatalf("create with failing commit: %d", resp.StatusCode)
	}
	if a, e := count(t, h, "applications"), count(t, h, "audit_outbox"); a != appsBefore || e != auditBefore {
		t.Fatalf("after failed commit: %d applications, %d audit events (before %d, %d)", a, e, appsBefore, auditBefore)
	}

	// The audit write itself failing must also undo the change.
	h.server.Store.BeforeCommit = func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO audit_outbox (event_id, event_json) VALUES (NULL, '\x7b7d')`)
		return err
	}
	resp, _ = h.do(t, http.MethodPost, "/applications", "application/json", wikiBody)
	if resp.StatusCode < 500 || count(t, h, "applications") != appsBefore {
		t.Fatalf("create with failing audit write: %d", resp.StatusCode)
	}

	h.server.Store.BeforeCommit = nil
	resp, body := h.do(t, http.MethodPost, "/applications", "application/json", wikiBody)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, body)
	}
	if a, e := count(t, h, "applications"), count(t, h, "audit_outbox"); a != appsBefore+1 || e != auditBefore+1 {
		t.Fatalf("after commit: %d applications, %d audit events", a, e)
	}
	events, err := store.PendingAudit(context.Background(), h.pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	last := events[len(events)-1]
	var ev map[string]any
	if err := json.Unmarshal(last.EventJSON, &ev); err != nil {
		t.Fatal(err)
	}
	if err := auditSchema(t).Validate(ev); err != nil {
		t.Fatalf("audit event violates IF-8: %v\n%s", err, last.EventJSON)
	}
	if ev["class"] != "admin" || ev["action"] != "create" || ev["outcome"] != "success" {
		t.Errorf("event %s", last.EventJSON)
	}
	if target, _ := ev["target"].(map[string]any); target["type"] != "application" {
		t.Errorf("target %v", ev["target"])
	}
}

type sink struct {
	mu      sync.Mutex
	records []*commonv1.AuditRecord
	fail    bool
}

func (s *sink) Append(_ context.Context, r []*commonv1.AuditRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("audit store unavailable")
	}
	s.records = append(s.records, r...)
	return nil
}

// TestForwarderDeliversAtLeastOnce proves that outbox events reach the
// audit store in order and stay in the outbox while the store is
// unavailable (FR-AUD-02, ADR-0016).
func TestForwarderDeliversAtLeastOnce(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	for _, body := range []string{wikiBody, strings.ReplaceAll(wikiBody, "wiki", "docs")} {
		if resp, b := h.do(t, http.MethodPost, "/applications", "application/json", body); resp.StatusCode != http.StatusCreated {
			t.Fatalf("create: %d %s", resp.StatusCode, b)
		}
	}
	s := &sink{fail: true}
	f := &adminaudit.Forwarder{Store: h.server.Store, Sink: s, Batch: 1}
	if err := f.Forward(context.Background()); err == nil {
		t.Fatal("forwarding to an unavailable store succeeded")
	}
	if n := count(t, h, "audit_outbox"); n != 2 {
		t.Fatalf("outbox holds %d events after a failed forward", n)
	}
	s.fail = false
	if err := f.Forward(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := count(t, h, "audit_outbox"); n != 0 {
		t.Fatalf("outbox holds %d events after forwarding", n)
	}
	if len(s.records) != 2 {
		t.Fatalf("%d events forwarded", len(s.records))
	}
	var first map[string]any
	_ = json.Unmarshal(s.records[0].EventJson, &first)
	if first["id"] != s.records[0].EventId {
		t.Errorf("record ID %s, event ID %v", s.records[0].EventId, first["id"])
	}
}

// TestOptimisticConcurrency proves the If-Match rules of section 6.1:
// missing gives 428, stale gives 412, current succeeds and changes the ETag.
func TestOptimisticConcurrency(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	path := "/applications/" + examplePathID
	resp, _ := h.do(t, http.MethodGet, path, "", "")
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}
	if resp, _ := h.do(t, http.MethodPatch, path, "application/merge-patch+json", `{"name":"CRM 2"}`); resp.StatusCode != http.StatusPreconditionRequired {
		t.Errorf("without If-Match: %d", resp.StatusCode)
	}
	if resp, _ := h.do(t, http.MethodPatch, path, "application/merge-patch+json", `{"name":"CRM 2"}`, "If-Match", `"r999"`); resp.StatusCode != http.StatusPreconditionFailed {
		t.Errorf("stale If-Match: %d", resp.StatusCode)
	}
	resp, _ = h.do(t, http.MethodPatch, path, "application/merge-patch+json", `{"name":"CRM 2"}`, "If-Match", etag)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") == etag {
		t.Errorf("current If-Match: %d, ETag %q", resp.StatusCode, resp.Header.Get("ETag"))
	}
	if resp, _ := h.do(t, http.MethodDelete, path, "", "", "If-Match", etag); resp.StatusCode != http.StatusPreconditionFailed {
		t.Errorf("delete with the old ETag: %d", resp.StatusCode)
	}
}

// TestStoredCredentialsSealed proves that stored target credentials are
// encrypted at rest, never returned by the Admin API, and available in
// plain text only through ApplicationCredentialSource (FR-ACC-06,
// section 8.1).
func TestStoredCredentialsSealed(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	const secret = "correct-horse-battery-staple"
	body := `{"name":"Ops RDP","slug":"ops-rdp","protocol":"rdp","target":{"host":"10.20.4.18","port":3389},"ray_group_id":"` + exampleGroupID + `",
		"remote":{"credentials":{"mode":"stored","username":"ops","password":"` + secret + `"}}}`
	resp, b := h.do(t, http.MethodPost, "/applications", "application/json", body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, b)
	}
	if bytes.Contains(b, []byte(secret)) {
		t.Fatal("response contains the password")
	}
	var app struct {
		ID     string `json:"id"`
		Remote struct {
			Credentials struct {
				PasswordSet bool `json:"password_set"`
			} `json:"credentials"`
		} `json:"remote"`
	}
	if err := json.Unmarshal(b, &app); err != nil {
		t.Fatal(err)
	}
	if !app.Remote.Credentials.PasswordSet {
		t.Errorf("password_set is false: %s", b)
	}
	var sealed []byte
	if err := h.pool.QueryRow(context.Background(), `SELECT credentials_sealed FROM applications WHERE id = $1`, app.ID).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if len(sealed) == 0 || bytes.Contains(sealed, []byte(secret)) {
		t.Fatal("credentials are not sealed at rest")
	}
	events, _ := store.PendingAudit(context.Background(), h.pool, 100)
	for _, e := range events {
		if bytes.Contains(e.EventJSON, []byte(secret)) {
			t.Fatal("audit event contains the password")
		}
	}
	creds, err := h.server.ApplicationCredentials(context.Background(), app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if creds.GetUsername() != "ops" || creds.GetPassword() != secret {
		t.Errorf("credentials %v", creds)
	}
	if _, err := h.server.ApplicationCredentials(context.Background(), examplePathID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("application without credentials: %v", err)
	}
}

// TestSettingsRejectInvalidCABundle proves that a malformed upstream trust
// bundle is refused with 422 instead of breaking configuration
// distribution (FR-CRT-03).
func TestSettingsRejectInvalidCABundle(t *testing.T) {
	h := newHarness(t)
	resp, _ := h.do(t, http.MethodGet, "/settings", "", "")
	etag := resp.Header.Get("ETag")
	for _, bundle := range []string{
		"not pem",
		"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
		"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
	} {
		b, _ := json.Marshal(map[string]any{"upstream_trust": map[string]any{"ca_bundle_pem": bundle}})
		if resp, body := h.do(t, http.MethodPatch, "/settings", "application/merge-patch+json", string(b), "If-Match", etag); resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("bundle %q: %d %s", bundle, resp.StatusCode, body)
		}
	}
	if resp, body := h.do(t, http.MethodPatch, "/settings", "application/merge-patch+json", `{"upstream_trust":{"ca_bundle_pem":""}}`, "If-Match", etag); resp.StatusCode != http.StatusOK {
		t.Errorf("empty bundle: %d %s", resp.StatusCode, body)
	}
}

// TestSettingsAccessRequestPendingTimeout covers the setting that bounds
// how long an access request waits for a decision: default 24 hours, range
// 1 hour to 7 days, ETag protected (FR-POL-09, priority L, ADR-0069).
func TestSettingsAccessRequestPendingTimeout(t *testing.T) {
	h := newHarness(t)
	resp, body := h.do(t, http.MethodGet, "/settings", "", "")
	var got struct {
		Policy struct {
			Timeout *int `json:"access_request_pending_timeout_seconds"`
		} `json:"policy"`
	}
	if err := json.Unmarshal(body, &got); err != nil || got.Policy.Timeout == nil || *got.Policy.Timeout != 86400 {
		t.Fatalf("default: %s %v", body, err)
	}
	etag := resp.Header.Get("ETag")
	for _, v := range []int{3599, 604801} {
		patch := fmt.Sprintf(`{"policy":{"access_request_pending_timeout_seconds":%d}}`, v)
		if resp, body := h.do(t, http.MethodPatch, "/settings", "application/merge-patch+json", patch, "If-Match", etag); resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%d: %d %s", v, resp.StatusCode, body)
		}
	}
	resp, body = h.do(t, http.MethodPatch, "/settings", "application/merge-patch+json", `{"policy":{"access_request_pending_timeout_seconds":3600}}`, "If-Match", etag)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update: %d %s", resp.StatusCode, body)
	}
	if err := json.Unmarshal(body, &got); err != nil || *got.Policy.Timeout != 3600 {
		t.Errorf("after update: %s", body)
	}
	if resp, body := h.do(t, http.MethodPatch, "/settings", "application/merge-patch+json", `{"policy":{"access_request_pending_timeout_seconds":7200}}`, "If-Match", etag); resp.StatusCode != http.StatusPreconditionFailed {
		t.Errorf("stale ETag: %d %s", resp.StatusCode, body)
	}
	v, err := h.server.GetSettingsValue(context.Background())
	if err != nil || v.Policy.AccessRequestPendingTimeoutSeconds == nil || *v.Policy.AccessRequestPendingTimeoutSeconds != 3600 {
		t.Errorf("settings reader: %v %v", v.Policy.AccessRequestPendingTimeoutSeconds, err)
	}
}

// TestForwarderKeepsLateCommits proves that an event whose transaction
// commits after the forwarder read the outbox is not deleted unsent, even
// though its sequence value is lower than a forwarded one (FR-AUD-02).
func TestForwarderKeepsLateCommits(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	late, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const lateID, earlyID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b01", "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b02"
	if err := store.AppendAudit(ctx, late, lateID, []byte(`{"id":"`+lateID+`"}`)); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendAudit(ctx, h.pool, earlyID, []byte(`{"id":"`+earlyID+`"}`)); err != nil {
		t.Fatal(err)
	}
	s := &sink{}
	committed := false
	f := &adminaudit.Forwarder{Store: h.server.Store, Sink: appendThen{s, func() {
		if !committed {
			committed = true
			if err := late.Commit(ctx); err != nil {
				t.Error(err)
			}
		}
	}}}
	if err := f.Forward(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.Forward(ctx); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range s.records {
		ids = append(ids, r.EventId)
	}
	if len(ids) != 2 || ids[0] != earlyID || ids[1] != lateID {
		t.Fatalf("forwarded %v, want both events", ids)
	}
}

// appendThen runs after once Append returned, to interleave a commit.
type appendThen struct {
	*sink
	after func()
}

func (a appendThen) Append(ctx context.Context, r []*commonv1.AuditRecord) error {
	err := a.sink.Append(ctx, r)
	a.after()
	return err
}

// TestReservedSlugs proves that an application cannot take the portal or
// tunnel hostname (section 5.4).
func TestReservedSlugs(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	for _, slug := range []string{"portal", "tunnel"} {
		if resp, b := h.do(t, http.MethodPost, "/applications", "application/json", strings.ReplaceAll(wikiBody, `"slug":"wiki"`, `"slug":"`+slug+`"`)); resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("create with slug %s: %d %s", slug, resp.StatusCode, b)
		}
	}
	resp, _ := h.do(t, http.MethodGet, "/applications/"+examplePathID, "", "")
	if resp, b := h.do(t, http.MethodPatch, "/applications/"+examplePathID, "application/merge-patch+json", `{"slug":"portal"}`, "If-Match", resp.Header.Get("ETag")); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("rename to portal: %d %s", resp.StatusCode, b)
	}
}

// TestTargetChangeClearsCredentials proves that changing the target host
// or port drops stored credentials unless the same request supplies them
// again, so they never reach a host they were not stored for (ADR-0023,
// FR-ACC-06).
func TestTargetChangeClearsCredentials(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	body := `{"name":"Ops RDP","slug":"ops-rdp","protocol":"rdp","target":{"host":"10.20.4.18","port":3389},"ray_group_id":"` + exampleGroupID + `",
		"remote":{"credentials":{"mode":"stored","username":"ops","password":"first-secret"}}}`
	resp, b := h.do(t, http.MethodPost, "/applications", "application/json", body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, b)
	}
	var app struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(b, &app)
	path := "/applications/" + app.ID
	ctx := context.Background()

	resp, b = h.do(t, http.MethodPatch, path, "application/merge-patch+json", `{"name":"Ops RDP 2"}`, "If-Match", resp.Header.Get("ETag"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rename: %d %s", resp.StatusCode, b)
	}
	if c, err := h.server.ApplicationCredentials(ctx, app.ID); err != nil || c.GetPassword() != "first-secret" {
		t.Fatalf("credentials lost on a rename: %v %v", c, err)
	}

	resp, b = h.do(t, http.MethodPatch, path, "application/merge-patch+json", `{"target":{"host":"10.99.0.1"}}`, "If-Match", resp.Header.Get("ETag"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retarget: %d %s", resp.StatusCode, b)
	}
	if bytes.Contains(b, []byte(`"password_set":true`)) {
		t.Errorf("password_set still true: %s", b)
	}
	if _, err := h.server.ApplicationCredentials(ctx, app.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("credentials kept after a target change: %v", err)
	}

	resp, b = h.do(t, http.MethodPatch, path, "application/merge-patch+json",
		`{"target":{"port":3390},"remote":{"credentials":{"mode":"stored","password":"second-secret"}}}`, "If-Match", resp.Header.Get("ETag"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retarget with credentials: %d %s", resp.StatusCode, b)
	}
	c, err := h.server.ApplicationCredentials(ctx, app.ID)
	if err != nil || c.GetPassword() != "second-secret" || c.GetUsername() != "ops" {
		t.Fatalf("re-supplied credentials: %v %v", c, err)
	}
}

// TestAuditReachesAuditStore proves that admin audit events from the
// outbox land in the WS9 hash-chained audit store, and that an event the
// store rejects neither blocks the outbox nor is lost: it stays, marked as
// rejected (FR-AUD-02, ADR-0016).
func TestAuditReachesAuditStore(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	ctx := context.Background()
	sinkStore, err := audit.New(h.pool, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	const bogus = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b20"
	if err := store.AppendAudit(ctx, h.pool, bogus, []byte(`{"id":"`+bogus+`"}`)); err != nil {
		t.Fatal(err)
	}
	if resp, b := h.do(t, http.MethodPost, "/applications", "application/json", wikiBody); resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, b)
	}
	f := &adminaudit.Forwarder{Store: h.server.Store, Sink: sinkStore, Rejections: func(err error) (map[string]string, bool) {
		var rej *audit.RejectedError
		if !errors.As(err, &rej) {
			return nil, false
		}
		out := map[string]string{}
		for _, r := range rej.Rejected {
			out[r.EventID] = "rejected"
		}
		return out, true
	}}
	if err := f.Forward(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.Forward(ctx); err != nil {
		t.Fatalf("a rejected event blocks the outbox: %v", err)
	}
	var left []string
	rows, err := h.pool.Query(ctx, `SELECT event_id::text FROM audit_outbox WHERE rejected_at IS NOT NULL`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		left = append(left, id)
	}
	rows.Close()
	if n := count(t, h, "audit_outbox"); n != 1 || len(left) != 1 || left[0] != bogus {
		t.Fatalf("outbox holds %d events, rejected %v; want only %s", n, left, bogus)
	}
	var n int
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE class = 'admin' AND action = 'create'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("%d admin create events in the audit store", n)
	}
}
