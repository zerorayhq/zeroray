package policy

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
)

// Approver identity provider rule (FR-ADM-05, ADR-0069 decision 5,
// amendment #147) against PostgreSQL, through the service and the Admin
// API handlers.

// taIdP is an identity provider for the approver rule: enabled or not,
// with an admin_client or portal-only.
func taIdP(id string, enabled, adminClient bool) adminapi.IdentityProvider {
	u := uuid.MustParse(id)
	p := adminapi.IdentityProvider{Id: &u, DisplayName: "IdP " + id[len(id)-4:], Enabled: enabled}
	if adminClient {
		p.AdminClient = &struct {
			ClientId        string `json:"client_id"`
			ClientSecretSet *bool  `json:"client_secret_set,omitempty"`
		}{ClientId: "zeroray-admin"}
	}
	return p
}

// taIdentities is a paginated contracts.IdentityReader whose providers
// tests change.
type taIdentities struct {
	mu       sync.Mutex
	items    []adminapi.IdentityProvider
	pageSize int   // 0: everything on one page
	lists    int   // ListIdentityProviders calls
	err      error // returned by ListIdentityProviders when set
}

func (r *taIdentities) fail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = err
}

func newTAIdentities(items ...adminapi.IdentityProvider) *taIdentities {
	return &taIdentities{items: items}
}

func (r *taIdentities) set(items ...adminapi.IdentityProvider) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items = items
}

func (r *taIdentities) paged(size int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pageSize, r.lists = size, 0
}

func (r *taIdentities) listCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lists
}

func (r *taIdentities) GetIdentityProvider(_ context.Context, id string) (adminapi.IdentityProvider, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.items {
		if p.Id != nil && p.Id.String() == id {
			return p, nil
		}
	}
	return adminapi.IdentityProvider{}, contracts.ErrNotFound
}

func (r *taIdentities) ListIdentityProviders(_ context.Context, opts contracts.ListOptions) (contracts.Page[adminapi.IdentityProvider], error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lists++
	if r.err != nil {
		return contracts.Page[adminapi.IdentityProvider]{}, r.err
	}
	start := 0
	if opts.Cursor != "" {
		start, _ = strconv.Atoi(opts.Cursor)
	}
	end := len(r.items)
	if r.pageSize > 0 && start+r.pageSize < end {
		end = start + r.pageSize
	}
	page := contracts.Page[adminapi.IdentityProvider]{Items: slices.Clone(r.items[start:end])}
	if end < len(r.items) {
		page.NextCursor = strconv.Itoa(end)
	}
	return page, nil
}

// taSettings is a contracts.SettingsReader with the approver identity
// provider setting.
type taSettings struct {
	mu       sync.Mutex
	approver string // "" for null
	err      error
}

func (s *taSettings) setApprover(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.approver = id
}

func (s *taSettings) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

func (s *taSettings) GetSettings(context.Context) (adminapi.Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out adminapi.Settings
	if s.err != nil {
		return out, s.err
	}
	if s.approver != "" {
		id := uuid.MustParse(s.approver)
		out.Policy.AccessApproverIdpId = &id
	}
	return out, nil
}

// IDs of the approver identity provider tests.
const (
	taThirdIDP   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7a02"
	taMissingIDP = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7a03"
)

var taTokenCtx = contracts.WithPrincipal(context.Background(), contracts.Principal{Type: "api_token", ID: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7d01",
	Name: "ci", Roles: []adminapi.PrincipalRoles{adminapi.PrincipalRolesAccessApprover}})

// decide runs approve and reject of request id as ctx and returns their
// problem codes ("" on success). Reject runs on a separate request when
// approve succeeded, since a decided request is no longer pending.
func (e *taEnv) decide(t *testing.T, ctx context.Context, approveID, rejectID string) (approve, reject string) {
	t.Helper()
	_, aerr := e.h.svc.approve(ctx, approveID, nil, nil, nil)
	_, rerr := e.h.svc.reject(ctx, rejectID, nil, nil)
	return opCode(aerr), opCode(rerr)
}

// twoPending creates a pending request of alice and one of bob.
func (e *taEnv) twoPending(t *testing.T) (alice, bob string) {
	t.Helper()
	return e.mustCreate(t, taAliceTok, time.Hour), e.mustCreate(t, taBobTok, time.Hour)
}

// TestApproverIdPUnset_FR_ADM_05: with the setting unset, two enabled
// providers with admin_client make approve and reject by an admin user
// fail with approver_idp_not_configured; one such provider plus a
// portal-only one lets them succeed; a disabled second provider with
// admin_client does not count.
func TestApproverIdPUnset_FR_ADM_05(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	alice, bob := e.twoPending(t)

	e.ids.set(taIdP(exIDP, true, true), taIdP(taOtherIDP, true, true))
	if a, r := e.decide(t, carolCtx, alice, bob); a != contracts.ProblemApproverIdpNotConfigured || r != contracts.ProblemApproverIdpNotConfigured {
		t.Errorf("two admin providers: approve %q, reject %q", a, r)
	}
	// No admin provider at all also fails closed.
	e.ids.set(taIdP(exIDP, true, false), taIdP(taOtherIDP, true, false))
	if a, r := e.decide(t, carolCtx, alice, bob); a != contracts.ProblemApproverIdpNotConfigured || r != contracts.ProblemApproverIdpNotConfigured {
		t.Errorf("no admin provider: approve %q, reject %q", a, r)
	}
	// One admin provider plus a portal-only one (the default of newTAEnv):
	// an admin user of the portal-only provider is refused with mismatch,
	// and carol decides.
	e.ids.set(taIdP(exIDP, true, true), taIdP(taOtherIDP, true, false))
	if a, r := e.decide(t, asAdmin(taAliceIdP), bob, bob); a != contracts.ProblemApproverIdpMismatch || r != contracts.ProblemApproverIdpMismatch {
		t.Errorf("admin of the portal-only provider: approve %q, reject %q", a, r)
	}
	if a, r := e.decide(t, carolCtx, alice, bob); a != "" || r != "" {
		t.Errorf("one admin provider and a portal-only one: approve %q, reject %q", a, r)
	}
	// A disabled second provider with admin_client does not count.
	e.ids.set(taIdP(exIDP, true, true), taIdP(taOtherIDP, false, true))
	bob2 := e.mustCreate(t, taBobTok, time.Hour)
	if _, err := e.h.svc.reject(carolCtx, bob2, nil, nil); err != nil {
		t.Errorf("reject with a disabled second admin provider: %v", err)
	}
	bob3 := e.mustCreate(t, taBobTok, time.Hour)
	if _, err := e.h.svc.approve(carolCtx, bob3, nil, nil, nil); err != nil {
		t.Errorf("approve with a disabled second admin provider: %v", err)
	}
}

// TestApproverIdPConfigured_FR_ADM_05: with the setting set, an admin user
// of another provider gets approver_idp_mismatch on approve and reject; a
// disabled, missing or admin-client-less configured provider gets
// approver_idp_not_configured and never falls back to the unset rule.
func TestApproverIdPConfigured_FR_ADM_05(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	alice, bob := e.twoPending(t)
	// taAliceIdP is an admin user of taOtherIDP and another person than
	// bob; carol is an admin user of exIDP.
	otherCtx := asAdmin(taAliceIdP)

	e.ids.set(taIdP(exIDP, true, true), taIdP(taOtherIDP, true, true))
	e.settings.setApprover(exIDP)
	if a, r := e.decide(t, otherCtx, bob, bob); a != contracts.ProblemApproverIdpMismatch || r != contracts.ProblemApproverIdpMismatch {
		t.Errorf("admin of another provider: approve %q, reject %q", a, r)
	}
	e.settings.setApprover(taOtherIDP)
	if a, r := e.decide(t, carolCtx, alice, bob); a != contracts.ProblemApproverIdpMismatch || r != contracts.ProblemApproverIdpMismatch {
		t.Errorf("carol with the other provider configured: approve %q, reject %q", a, r)
	}

	// In each case exIDP is the only provider that can approve, so the
	// unset rule would allow carol: the configured provider never falls
	// back to it.
	for name, other := range map[string][]adminapi.IdentityProvider{
		"disabled":        {taIdP(exIDP, true, true), taIdP(taOtherIDP, false, true)},
		"no admin_client": {taIdP(exIDP, true, true), taIdP(taOtherIDP, true, false)},
		"deleted":         {taIdP(exIDP, true, true)},
	} {
		e.ids.set(other...)
		e.settings.setApprover(taOtherIDP)
		if a, r := e.decide(t, carolCtx, alice, bob); a != contracts.ProblemApproverIdpNotConfigured || r != contracts.ProblemApproverIdpNotConfigured {
			t.Errorf("%s configured provider, carol: approve %q, reject %q", name, a, r)
		}
		if a, r := e.decide(t, otherCtx, bob, bob); a != contracts.ProblemApproverIdpNotConfigured || r != contracts.ProblemApproverIdpNotConfigured {
			t.Errorf("%s configured provider, its own admin: approve %q, reject %q", name, a, r)
		}
	}
	// An ID that names no provider at all (a save that raced a delete).
	e.settings.setApprover(taMissingIDP)
	if a, r := e.decide(t, carolCtx, alice, bob); a != contracts.ProblemApproverIdpNotConfigured || r != contracts.ProblemApproverIdpNotConfigured {
		t.Errorf("unknown configured ID: approve %q, reject %q", a, r)
	}

	// The configured provider that can approve: its admin user decides.
	e.ids.set(taIdP(exIDP, true, true), taIdP(taOtherIDP, true, true))
	e.settings.setApprover(taOtherIDP)
	if a, r := e.decide(t, otherCtx, bob, alice); a != "" || r != "" {
		t.Errorf("admin of the configured provider: approve %q, reject %q", a, r)
	}

	// An unreadable setting is an error, never a decision.
	e.settings.mu.Lock()
	e.settings.err = errors.New("settings store down")
	e.settings.mu.Unlock()
	id := e.mustCreate(t, taAliceT2, time.Hour)
	if _, err := e.h.svc.approve(otherCtx, id, nil, nil, nil); err == nil || opCode(err) == "" || !strings.HasPrefix(opCode(err), "error: ") {
		t.Errorf("approve with unreadable settings: %v", err)
	}
}

// TestApproverIdPAllPages_FR_ADM_05: with more identity providers than one
// ListIdentityProviders page and a second provider with admin_client on a
// later page, the unset rule fails closed, because all pages are read.
func TestApproverIdPAllPages_FR_ADM_05(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	alice, bob := e.twoPending(t)
	e.ids.set(taIdP(exIDP, true, true), taIdP(taOtherIDP, true, false), taIdP(taMissingIDP, true, false), taIdP(taThirdIDP, true, true))
	e.ids.paged(2)
	if a, r := e.decide(t, carolCtx, alice, bob); a != contracts.ProblemApproverIdpNotConfigured || r != contracts.ProblemApproverIdpNotConfigured {
		t.Errorf("second admin provider on page 2: approve %q, reject %q", a, r)
	}
	// Each decision read both pages.
	if n := e.ids.listCalls(); n != 4 {
		t.Errorf("ListIdentityProviders calls = %d, want 4 (two decisions, two pages each)", n)
	}
	// The same list without the later admin provider: carol decides.
	e.ids.set(taIdP(exIDP, true, true), taIdP(taOtherIDP, true, false), taIdP(taMissingIDP, true, false), taIdP(taThirdIDP, true, false))
	if a, r := e.decide(t, carolCtx, alice, bob); a != "" || r != "" {
		t.Errorf("one admin provider over two pages: approve %q, reject %q", a, r)
	}
}

// TestApproverIdPCheckOrder_FR_ADM_05: the rule comes after the 404, the
// role check and approval_requires_user, before self_decision_forbidden
// and person_key_missing, and before every 422, 409 and 412 check.
func TestApproverIdPCheckOrder_FR_ADM_05(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	// A request that is no longer pending (409 request_not_pending).
	done := e.mustCreate(t, taAliceT2, time.Hour)
	if _, err := e.h.svc.reject(carolCtx, done, nil, nil); err != nil {
		t.Fatal(err)
	}
	alice, bob := e.twoPending(t)
	e.ids.set(taIdP(exIDP, true, true), taIdP(taOtherIDP, true, true))
	notConf := contracts.ProblemApproverIdpNotConfigured

	// After the 404.
	missing := newID()
	if _, err := e.h.svc.approve(carolCtx, missing, nil, nil, nil); !errors.Is(err, contracts.ErrNotFound) {
		t.Errorf("approve of an unknown request: %v, want not found", err)
	}
	if _, err := e.h.svc.reject(carolCtx, missing, nil, nil); !errors.Is(err, contracts.ErrNotFound) {
		t.Errorf("reject of an unknown request: %v, want not found", err)
	}
	hr, err := e.h.svc.AccessRequestsHandlers().ApproveAccessRequest(carolCtx, adminapi.ApproveAccessRequestRequestObject{Id: uuid.MustParse(missing)})
	if _, ok := hr.(adminapi.ApproveAccessRequest404ApplicationProblemPlusJSONResponse); err != nil || !ok {
		t.Errorf("handler approve of an unknown request: %#v %v", hr, err)
	}

	// After the role check and approval_requires_user; API tokens may
	// still reject.
	auditor := asAdmin(taCarol, adminapi.PrincipalRolesAuditor)
	if a, r := e.decide(t, auditor, alice, alice); a != "forbidden" || r != "forbidden" {
		t.Errorf("auditor: approve %q, reject %q", a, r)
	}
	if _, err := e.h.svc.approve(taTokenCtx, alice, nil, nil, nil); opCode(err) != "approval_requires_user" {
		t.Errorf("API token approve: %v", err)
	}

	// Before self-decision (same users.id and same person) and before
	// person_key_missing.
	for name, ctx := range map[string]context.Context{
		"requester":       asAdmin(taAlice),
		"same person_key": asAdmin(taAliceAlt),
		"same email":      asAdmin(taByEmail),
		"no person_key":   asAdmin(taNoKey),
		"no users record": asAdmin("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7bff"),
	} {
		if a, r := e.decide(t, ctx, alice, alice); a != notConf || r != notConf {
			t.Errorf("%s with no approver provider: approve %q, reject %q", name, a, r)
		}
	}
	e.settings.setApprover(taOtherIDP)
	for name, ctx := range map[string]context.Context{
		"requester":       asAdmin(taAlice),
		"same person_key": asAdmin(taAliceAlt),
		"no person_key":   asAdmin(taNoKey),
	} {
		if a, r := e.decide(t, ctx, alice, alice); a != contracts.ProblemApproverIdpMismatch || r != contracts.ProblemApproverIdpMismatch {
			t.Errorf("%s of another provider: approve %q, reject %q", name, a, r)
		}
	}
	e.settings.setApprover("")

	// Before 422 (comment, duration), 412 (stale If-Match) and 409 (not
	// pending).
	long := strings.Repeat("x", maxDecisionCommentChars+1)
	stale := `"ar99"`
	checks := []struct {
		name string
		run  func(ctx context.Context) error
		want string // the code once the rule allows the caller
	}{
		{"approve comment", func(ctx context.Context) error { _, err := e.h.svc.approve(ctx, bob, nil, nil, &long); return err }, "validation_failed"},
		{"reject comment", func(ctx context.Context) error { _, err := e.h.svc.reject(ctx, bob, nil, &long); return err }, "validation_failed"},
		{"approve duration", func(ctx context.Context) error { _, err := e.h.svc.approve(ctx, bob, nil, ptr(60), nil); return err }, "duration_out_of_range"},
		{"approve If-Match", func(ctx context.Context) error { _, err := e.h.svc.approve(ctx, bob, &stale, nil, nil); return err }, "etag_mismatch"},
		{"reject If-Match", func(ctx context.Context) error { _, err := e.h.svc.reject(ctx, bob, &stale, nil); return err }, "etag_mismatch"},
		{"approve not pending", func(ctx context.Context) error { _, err := e.h.svc.approve(ctx, done, nil, nil, nil); return err }, "request_not_pending"},
		{"reject not pending", func(ctx context.Context) error { _, err := e.h.svc.reject(ctx, done, nil, nil); return err }, "request_not_pending"},
	}
	for _, c := range checks {
		if got := opCode(c.run(carolCtx)); got != notConf {
			t.Errorf("%s with no approver provider: %q, want %s", c.name, got, notConf)
		}
	}
	e.ids.set(taIdP(exIDP, true, true), taIdP(taOtherIDP, true, false))
	for _, c := range checks {
		if got := opCode(c.run(carolCtx)); got != c.want {
			t.Errorf("%s once the rule allows carol: %q, want %s", c.name, got, c.want)
		}
	}
	// And self-decision and person_key_missing apply again in their order.
	if a, r := e.decide(t, asAdmin(taAliceAlt), alice, alice); a != "self_decision_forbidden" || r != "self_decision_forbidden" {
		t.Errorf("self decider once the rule allows: approve %q, reject %q", a, r)
	}
	if a, r := e.decide(t, asAdmin(taNoKey), alice, alice); a != "person_key_missing" || r != "person_key_missing" {
		t.Errorf("admin without person_key once the rule allows: approve %q, reject %q", a, r)
	}

	// The handlers carry the codes as 403 problems.
	e.ids.set(taIdP(exIDP, true, true), taIdP(taOtherIDP, true, true))
	ar, err := e.h.svc.AccessRequestsHandlers().ApproveAccessRequest(carolCtx, adminapi.ApproveAccessRequestRequestObject{Id: uuid.MustParse(alice)})
	if p, ok := ar.(adminapi.ApproveAccessRequest403ApplicationProblemPlusJSONResponse); err != nil || !ok || p.Code == nil || *p.Code != notConf {
		t.Errorf("handler approve: %#v %v", ar, err)
	}
	rr, err := e.h.svc.AccessRequestsHandlers().RejectAccessRequest(carolCtx, adminapi.RejectAccessRequestRequestObject{Id: uuid.MustParse(alice)})
	if p, ok := rr.(adminapi.RejectAccessRequest403ApplicationProblemPlusJSONResponse); err != nil || !ok || p.Code == nil || *p.Code != notConf {
		t.Errorf("handler reject: %#v %v", rr, err)
	}
}

// TestApproverIdPTokensAndRevoke_FR_ADM_05: an API token still rejects and
// revokes while the rule refuses every admin user, and revoke stays
// allowed for an admin user the rule refuses.
func TestApproverIdPTokensAndRevoke_FR_ADM_05(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	allow := func() { e.ids.set(taIdP(exIDP, true, true), taIdP(taOtherIDP, true, false)) }
	refuseAll := func() { e.ids.set(taIdP(exIDP, true, true), taIdP(taOtherIDP, true, true)) }
	tg := e.mustApprove(t, e.mustCreate(t, taAliceTok, time.Hour))
	pending := e.mustCreate(t, taBobTok, time.Hour)

	refuseAll()
	if _, err := e.h.svc.reject(taTokenCtx, pending, nil, nil); err != nil {
		t.Errorf("API token reject with no approver provider: %v", err)
	}
	if _, err := e.h.svc.revoke(taTokenCtx, tg.ID, nil, "Incident closed"); err != nil {
		t.Errorf("API token revoke with no approver provider: %v", err)
	}
	allow()
	tg2 := e.mustApprove(t, e.mustCreate(t, taBobTok, time.Hour))
	refuseAll()
	if _, err := e.h.svc.revoke(carolCtx, tg2.ID, nil, "Incident closed"); err != nil {
		t.Errorf("revoke by an admin user the rule refuses: %v", err)
	}
	// Temporary grants still offer revoke to an admin user the rule refuses.
	allow()
	tg3 := e.mustApprove(t, e.mustCreate(t, taAliceTok, time.Hour))
	refuseAll()
	resp, err := e.h.svc.TemporaryGrantsHandlers().GetTemporaryGrant(carolCtx, adminapi.GetTemporaryGrantRequestObject{Id: uuid.MustParse(tg3.ID)})
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.(adminapi.GetTemporaryGrant200JSONResponse).Body.AllowedActions; !slices.Equal(got, []adminapi.TemporaryGrantAllowedActions{adminapi.Revoke}) {
		t.Errorf("temporary grant allowed_actions for a refused admin user: %v", got)
	}
}

// TestApproverIdPAllowedActions_FR_ADM_05: allowed_actions is empty and
// decisions_blocked_reason carries the code for an admin user the rule
// refuses (and person_key_missing for one without a person identifier);
// both are as before, with the reason null, for an allowed admin user, an
// Auditor and an API token.
func TestApproverIdPAllowedActions_FR_ADM_05(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	id := e.mustCreate(t, taAliceTok, time.Hour)
	list := func(ctx context.Context) adminapi.ListAccessRequests200JSONResponse {
		t.Helper()
		resp, err := e.h.svc.AccessRequestsHandlers().ListAccessRequests(ctx, adminapi.ListAccessRequestsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		out, ok := resp.(adminapi.ListAccessRequests200JSONResponse)
		if !ok || len(out.Items) != 1 {
			t.Fatalf("list: %#v", resp)
		}
		return out
	}
	get := func(ctx context.Context) []adminapi.AccessRequestAllowedActions {
		t.Helper()
		resp, err := e.h.svc.AccessRequestsHandlers().GetAccessRequest(ctx, adminapi.GetAccessRequestRequestObject{Id: uuid.MustParse(id)})
		if err != nil {
			t.Fatal(err)
		}
		return resp.(adminapi.GetAccessRequest200JSONResponse).Body.AllowedActions
	}
	reason := func(r *adminapi.AccessRequestListDecisionsBlockedReason) string {
		if r == nil {
			return "<null>"
		}
		return string(*r)
	}
	both := []adminapi.AccessRequestAllowedActions{adminapi.Approve, adminapi.Reject}
	cases := []struct {
		name     string
		ids      []adminapi.IdentityProvider
		approver string
		ctx      context.Context
		actions  []adminapi.AccessRequestAllowedActions
		reason   string
	}{
		{"allowed admin user", []adminapi.IdentityProvider{taIdP(exIDP, true, true), taIdP(taOtherIDP, true, false)}, "", carolCtx, both, "<null>"},
		{"no approver provider", []adminapi.IdentityProvider{taIdP(exIDP, true, true), taIdP(taOtherIDP, true, true)}, "", carolCtx, nil, contracts.ProblemApproverIdpNotConfigured},
		{"another provider", []adminapi.IdentityProvider{taIdP(exIDP, true, true), taIdP(taOtherIDP, true, true)}, taOtherIDP, carolCtx, nil, contracts.ProblemApproverIdpMismatch},
		{"no person_key", []adminapi.IdentityProvider{taIdP(exIDP, true, true)}, "", asAdmin(taNoKey), nil, "person_key_missing"},
		{"rule before person_key", []adminapi.IdentityProvider{taIdP(exIDP, true, true), taIdP(taOtherIDP, true, true)}, "", asAdmin(taNoKey), nil, contracts.ProblemApproverIdpNotConfigured},
		{"self decider (per request, no reason)", []adminapi.IdentityProvider{taIdP(exIDP, true, true)}, "", asAdmin(taAliceAlt), nil, "<null>"},
		{"auditor", []adminapi.IdentityProvider{taIdP(exIDP, true, true), taIdP(taOtherIDP, true, true)}, "", asAdmin(taCarol, adminapi.PrincipalRolesAuditor), nil, "<null>"},
		{"api token", []adminapi.IdentityProvider{taIdP(exIDP, true, true), taIdP(taOtherIDP, true, true)}, "", taTokenCtx, []adminapi.AccessRequestAllowedActions{adminapi.Reject}, "<null>"},
	}
	for _, c := range cases {
		e.ids.set(c.ids...)
		e.settings.setApprover(c.approver)
		l := list(c.ctx)
		if got := l.Items[0].AllowedActions; !slices.Equal(got, c.actions) && len(got)+len(c.actions) != 0 {
			t.Errorf("%s: list allowed_actions %v, want %v", c.name, got, c.actions)
		}
		if got := reason(l.DecisionsBlockedReason); got != c.reason {
			t.Errorf("%s: decisions_blocked_reason %s, want %s", c.name, got, c.reason)
		}
		if got := get(c.ctx); !slices.Equal(got, c.actions) && len(got)+len(c.actions) != 0 {
			t.Errorf("%s: get allowed_actions %v, want %v", c.name, got, c.actions)
		}
	}
}

// TestApproverIdPReadFailure_FR_ADM_05: when the identity providers or the
// setting cannot be read, list and get still answer and fail closed
// (allowed_actions empty, decisions_blocked_reason
// approver_idp_not_configured), while approve and reject return an error
// and decide nothing.
func TestApproverIdPReadFailure_FR_ADM_05(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	id := e.mustCreate(t, taAliceTok, time.Hour)
	h := e.h.svc.AccessRequestsHandlers()

	for name, broken := range map[string]func(error){
		"ListIdentityProviders fails": e.ids.fail,
		"GetSettings fails":           e.settings.fail,
	} {
		broken(errors.New("store down"))
		resp, err := h.ListAccessRequests(carolCtx, adminapi.ListAccessRequestsRequestObject{})
		if err != nil {
			t.Fatalf("%s: list returned an error: %v", name, err)
		}
		l, ok := resp.(adminapi.ListAccessRequests200JSONResponse)
		if !ok || len(l.Items) != 1 {
			t.Fatalf("%s: list: %#v", name, resp)
		}
		if r := l.DecisionsBlockedReason; r == nil || string(*r) != contracts.ProblemApproverIdpNotConfigured {
			t.Errorf("%s: decisions_blocked_reason %v, want %s", name, r, contracts.ProblemApproverIdpNotConfigured)
		}
		if got := l.Items[0].AllowedActions; len(got) != 0 {
			t.Errorf("%s: list allowed_actions %v, want none", name, got)
		}
		g, err := h.GetAccessRequest(carolCtx, adminapi.GetAccessRequestRequestObject{Id: uuid.MustParse(id)})
		if err != nil {
			t.Fatalf("%s: get returned an error: %v", name, err)
		}
		if got := g.(adminapi.GetAccessRequest200JSONResponse).Body.AllowedActions; len(got) != 0 {
			t.Errorf("%s: get allowed_actions %v, want none", name, got)
		}
		// Decisions never proceed on a read failure.
		if _, err := e.h.svc.approve(carolCtx, id, nil, nil, nil); err == nil || !strings.HasPrefix(opCode(err), "error: ") {
			t.Errorf("%s: approve %v, want an error", name, err)
		}
		if _, err := e.h.svc.reject(carolCtx, id, nil, nil); err == nil || !strings.HasPrefix(opCode(err), "error: ") {
			t.Errorf("%s: reject %v, want an error", name, err)
		}
		broken(nil)
	}
	// The request is still pending and carol can decide it again.
	if _, err := e.h.svc.approve(carolCtx, id, nil, nil, nil); err != nil {
		t.Errorf("approve after the failures: %v", err)
	}
}
