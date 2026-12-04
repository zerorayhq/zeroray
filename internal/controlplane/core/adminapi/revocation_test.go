package adminapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/revocation"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// revoker records RevokeApplication and RevokeRay calls. Application
// revocations fail while fail > 0 and always for failApp.
type revoker struct {
	contracts.GrantRevoker // session and user revocations are not called
	mu                     sync.Mutex
	fail                   int
	failApp                string
	calls                  []string
	rays                   []string
}

func (r *revoker) RevokeRay(_ context.Context, id, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rays = append(r.rays, id)
	return nil
}

func (r *revoker) RevokeApplication(_ context.Context, id string, reason edgev1.RevocationReason) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if reason != edgev1.RevocationReason_REVOCATION_REASON_APPLICATION_CHANGED {
		return errors.New("unexpected reason " + reason.String())
	}
	if r.fail > 0 || id == r.failApp {
		if r.fail > 0 {
			r.fail--
		}
		return errors.New("policy engine unavailable")
	}
	r.calls = append(r.calls, id)
	return nil
}

// TestApplicationChangesRevokeGrants proves that disabling, retargeting,
// moving to another ray group and deleting an application revoke its access grants through
// GrantRevoker.RevokeApplication, that a rename does not, and that a
// revocation survives an unavailable policy engine (FR-POL-01, ADR-0024).
func TestApplicationChangesRevokeGrants(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	ctx := context.Background()
	woken := 0
	h.server.RevocationQueued = func() { woken++ }
	rv := &revoker{fail: 1}
	f := &revocation.Forwarder{Store: h.server.Store, Revoker: rv}
	pending := func() int { return count(t, h, "application_revocations") }

	resp, b := h.do(t, http.MethodPost, "/applications", "application/json", wikiBody)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, b)
	}
	var app struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(b, &app)
	path := "/applications/" + app.ID
	etag := resp.Header.Get("ETag")

	patch := func(body string) {
		t.Helper()
		resp, b := h.do(t, http.MethodPatch, path, "application/merge-patch+json", body, "If-Match", etag)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("patch %s: %d %s", body, resp.StatusCode, b)
		}
		etag = resp.Header.Get("ETag")
	}

	patch(`{"name":"Wiki 2"}`)
	if n := pending(); n != 0 || woken != 0 {
		t.Fatalf("a rename queued %d revocations (woken %d)", n, woken)
	}
	patch(`{"enabled":false}`)
	if n := pending(); n != 1 || woken != 1 {
		t.Fatalf("disable: %d queued, woken %d", n, woken)
	}
	patch(`{"enabled":true}`)
	if n := pending(); n != 1 {
		t.Fatalf("enabling queued a revocation: %d", n)
	}
	patch(`{"target":{"port":8443}}`)
	if n := pending(); n != 2 || woken != 2 {
		t.Fatalf("retarget: %d queued, woken %d", n, woken)
	}
	patch(`{"ray_group_id":"` + examplePathID + `"}`)
	if n := pending(); n != 3 || woken != 3 {
		t.Fatalf("group change: %d queued, woken %d", n, woken)
	}

	// The policy engine is down: the revocations stay queued.
	if err := f.Forward(ctx); err == nil {
		t.Fatal("Forward succeeded while the revoker failed")
	}
	if n := pending(); n != 3 {
		t.Fatalf("failed revocation removed from the outbox: %d left", n)
	}
	// All queued rows are delivered with one call.
	if err := f.Forward(ctx); err != nil {
		t.Fatal(err)
	}
	if n := pending(); n != 0 || !slices.Equal(rv.calls, []string{app.ID}) {
		t.Fatalf("after delivery: %d left, calls %v", n, rv.calls)
	}

	resp, b = h.do(t, http.MethodDelete, path, "", "", "If-Match", etag)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete: %d %s", resp.StatusCode, b)
	}
	if n := pending(); n != 1 || woken != 4 {
		t.Fatalf("delete: %d queued, woken %d", n, woken)
	}
	if err := f.Forward(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rv.calls, []string{app.ID, app.ID}) {
		t.Fatalf("calls after delete: %v", rv.calls)
	}
}

// certRevoker records ray certificate revocations (WS11).
type certRevoker struct {
	err   error
	calls []string
}

func (c *certRevoker) RevokeRay(_ context.Context, id, _ string) error {
	c.calls = append(c.calls, id)
	return c.err
}

// TestRayRevocationRevokesCertificates proves that revoking a
// ray also revokes its certificates through WS11, that a ray
// without certificates is not an error, and that a failed certificate
// revocation is reported for retry (FR-CON-05).
func TestRayRevocationRevokesCertificates(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	cr := &certRevoker{err: errors.New("database unavailable")}
	h.server.Certificates = cr
	gr := &revoker{}
	h.server.Revoker = gr
	path := "/rays/" + examplePathID + ":revoke"
	resp, b := h.do(t, http.MethodPost, path, "application/json", `{"reason":"host decommissioned"}`)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("failed certificate revocation: %d %s", resp.StatusCode, b)
	}
	cr.err = contracts.ErrNotFound
	resp, b = h.do(t, http.MethodPost, path, "application/json", `{"reason":"host decommissioned"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retry: %d %s", resp.StatusCode, b)
	}
	if !slices.Equal(cr.calls, []string{examplePathID, examplePathID}) {
		t.Fatalf("certificate revocations %v", cr.calls)
	}
	// The grants were revoked on the first call although the certificates
	// were not, so the tunnels close without waiting for a retry.
	if !slices.Equal(gr.rays, []string{examplePathID, examplePathID}) {
		t.Fatalf("grant revocations %v", gr.rays)
	}
}

// TestRevocationsContinuePastFailures proves that an application whose
// revocation keeps failing does not hold up the revocations queued after
// it, across pages, and keeps its own rows (FR-POL-01, ADR-0024).
func TestRevocationsContinuePastFailures(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	const stuck, other = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b31", "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b32"
	reason := edgev1.RevocationReason_REVOCATION_REASON_APPLICATION_CHANGED
	for _, id := range []string{stuck, stuck, other} {
		if err := store.QueueRevocation(ctx, h.pool, id, reason); err != nil {
			t.Fatal(err)
		}
	}
	rv := &revoker{failApp: stuck}
	f := &revocation.Forwarder{Store: h.server.Store, Revoker: rv, Batch: 1}
	if err := f.Forward(ctx); err == nil {
		t.Fatal("Forward reported no failure")
	}
	if !slices.Equal(rv.calls, []string{other}) {
		t.Fatalf("delivered %v", rv.calls)
	}
	left, err := store.PendingRevocations(ctx, h.pool, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 2 || left[0].ApplicationID != stuck || left[1].ApplicationID != stuck {
		t.Fatalf("left in the outbox: %+v", left)
	}
}

// TestPolicyAssignmentAndUpstreamTrustRevokeGrants proves that assigning
// another policy (or none) and changing the upstream trust of an HTTPS
// application queue a revocation of its grants, so data planes drop the
// sessions and upstream connections opened under the old settings
// (FR-POL-07, FR-ACC-07, section 7.5), and that assigning the same policy
// again or a change outside the upstream trust does not.
func TestPolicyAssignmentAndUpstreamTrustRevokeGrants(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	woken := 0
	h.server.RevocationQueued = func() { woken++ }
	pending := func() int { return count(t, h, "application_revocations") }

	resp, b := h.do(t, http.MethodPost, "/applications", "application/json", wikiBody)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, b)
	}
	var app struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(b, &app)
	path := "/applications/" + app.ID
	etag := resp.Header.Get("ETag")
	send := func(method, p, ct, body string) {
		t.Helper()
		resp, b := h.do(t, method, p, ct, body, "If-Match", etag)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s %s: %d %s", method, p, body, resp.StatusCode, b)
		}
		etag = resp.Header.Get("ETag")
	}
	assign := func(policy string) {
		t.Helper()
		send(http.MethodPut, path+"/policy", "application/json", `{"policy_id":`+policy+`}`)
	}

	assign(`"` + examplePathID + `"`)
	if n := pending(); n != 1 || woken != 1 {
		t.Fatalf("first assignment: %d queued, woken %d", n, woken)
	}
	assign(`"` + examplePathID + `"`)
	if n := pending(); n != 1 {
		t.Fatalf("assigning the same policy queued a revocation: %d", n)
	}
	assign(`null`)
	if n := pending(); n != 2 || woken != 2 {
		t.Fatalf("unassignment: %d queued, woken %d", n, woken)
	}
	send(http.MethodPatch, path, "application/merge-patch+json", `{"http":{"request_timeout_seconds":30}}`)
	if n := pending(); n != 2 {
		t.Fatalf("a timeout change queued a revocation: %d", n)
	}
	send(http.MethodPatch, path, "application/merge-patch+json", `{"http":{"tls_server_name":"wiki.example.com"}}`)
	if n := pending(); n != 3 || woken != 3 {
		t.Fatalf("upstream trust change: %d queued, woken %d", n, woken)
	}
}
