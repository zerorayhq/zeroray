package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/protobuf/types/known/durationpb"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// Time-limited access with approval on PostgreSQL (priority L, ADR-0069):
// FR-POL-08 (temporary_access rule and dependent grants), FR-POL-09
// (requests, refusal order, deadlines), FR-POL-10 (revocation and expiry
// end dependent access), FR-ADM-05 (decisions and the self-decision rule),
// FR-AUD-05 (events in the same transaction).

// pgPersons is a test PersonReader over WS2's users table; production uses
// WS2's reader through cmd/controlplane.
type pgPersons struct{ pool *pgxpool.Pool }

func (r pgPersons) PersonIdentity(ctx context.Context, id string) (Person, error) {
	m, err := r.PersonIdentities(ctx, []string{id})
	if err != nil {
		return Person{}, err
	}
	p, ok := m[id]
	if !ok {
		return Person{}, contracts.ErrNotFound
	}
	return p, nil
}

func (r pgPersons) PersonIdentities(ctx context.Context, ids []string) (map[string]Person, error) {
	out := map[string]Person{}
	var valid []string
	for _, id := range ids {
		if _, err := uuid.Parse(id); err == nil {
			valid = append(valid, id)
		}
	}
	rows, err := r.pool.Query(ctx, `SELECT id::text, idp_id::text, coalesce(person_key, ''), email, username FROM users WHERE id = ANY($1::uuid[])`, valid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p Person
		if err := rows.Scan(&p.UserID, &p.IdpID, &p.PersonKey, &p.Email, &p.Username); err != nil {
			return nil, err
		}
		p.Email, p.Username = contracts.NormalizeIdentifier(p.Email), contracts.NormalizeIdentifier(p.Username)
		out[p.UserID] = p
	}
	return out, rows.Err()
}

// IDs of the temporary access tests.
const (
	taOtherIDP = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7a01"
	taAlice    = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7b01" // requester
	taCarol    = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b01" // carolCtx principal
	taAliceAlt = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7b02" // alice's admin record, same IdP and person_key
	taNoKey    = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7b03" // admin without person_key
	taAliceIdP = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7b04" // same email at another IdP
	taByEmail  = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7b05" // same IdP, other key, same email in other case
	taBob      = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7b06" // second requester
	taByName   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7b07" // same IdP, other key and email, same username in other case
	taAliceTok = "ta-alice-token-0000000000000000000000000000"
	taBobTok   = "ta-bob-token-00000000000000000000000000000000"
	taAliceSID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7c01"
	taAliceS2  = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7c02"
	taBobSID   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7c03"
	taAliceT2  = "ta-alice-token-2-00000000000000000000000000"
)

type taEnv struct {
	h        *harness
	pg       *PGStore
	owner    *pgxpool.Pool // migration owner, for setup the runtime role may not do
	ar       *AccessRequestService
	appID    string
	policyID string
	c        edgev1.AccessServiceClient
	// ids and settings feed the approver identity provider rule.
	ids      *taIdentities
	settings *taSettings
}

// newTAEnv seeds two identity providers, the users records of the
// self-decision cases and an application whose policy offers temporary
// access of at most 4 hours to grp-ops. The caller holds pgMu.
func newTAEnv(t *testing.T) *taEnv {
	t.Helper()
	pg, owner := pgStoreWithOwner(t)
	ctx := context.Background()
	for _, idp := range []string{exIDP, taOtherIDP} {
		if _, err := pg.Pool.Exec(ctx, `INSERT INTO identity_providers (id, display_name, type, issuer, client_id, client_secret_sealed,
			scopes, claims, enabled, created_at, updated_at) VALUES ($1::uuid, $1::text, 'keycloak', 'https://idp.example.org/'||$1::text, 'zeroray', '\x00',
			'{openid}', '{}', true, now(), now())`, idp); err != nil {
			t.Fatal(err)
		}
	}
	users := []struct{ id, idp, key, email, username string }{
		{taAlice, exIDP, "pk-alice", taAlice + "@example.org", "alice"},
		{taCarol, exIDP, "pk-carol", "carol@example.org", "carol"},
		{taAliceAlt, exIDP, "pk-alice", "alice.admin@example.org", "alice-admin"},
		{taNoKey, exIDP, "", "dave@example.org", "dave"},
		{taAliceIdP, taOtherIDP, "pk-alice", taAlice + "@example.org", "alice"},
		{taByEmail, exIDP, "pk-other", "  " + taAlice + "@EXAMPLE.ORG", "erin"},
		{taBob, exIDP, "pk-bob", taBob + "@example.org", "bob"},
		{taByName, exIDP, "pk-frank", "frank@example.org", " ALICE "},
	}
	for _, u := range users {
		var key *string
		if u.key != "" {
			key = &u.key
		}
		if _, err := pg.Pool.Exec(ctx, `INSERT INTO users (id, idp_id, subject, username, email, created_at, last_seen_at, person_key)
			VALUES ($1::uuid, $2, 'subject-'||$1::text, $3, $4, now(), now(), $5)`, u.id, u.idp, u.username, u.email, key); err != nil {
			t.Fatal(err)
		}
	}
	// exIDP allows admin login and taOtherIDP is portal-only, so with the
	// setting unset exIDP is the approver identity provider (ADR-0069
	// decision 5, amendment #147).
	ids := newTAIdentities(taIdP(exIDP, true, true), taIdP(taOtherIDP, true, false))
	st := &taSettings{}
	h := newHarnessWith(t, pg, func(c *Config) {
		c.Persons = pgPersons{pool: pg.Pool}
		c.Identities, c.Settings = ids, st
	})
	alice := session(taAliceSID, taAlice, "grp-ops")
	h.sessions.put(taAliceTok, alice)
	alice2 := session(taAliceS2, taAlice, "grp-ops")
	h.sessions.put(taAliceT2, alice2)
	h.sessions.put(taBobTok, session(taBobSID, taBob, "grp-ops"))
	pid := h.createPolicy(t, "Ops on request", KindPolicy, `{"all":[`+groupRule("grp-ops")+`,{"rule":"temporary_access","max_hours":4}]}`)
	appID := newAppID()
	h.apps.put(app(appID, "crm", pid))
	return &taEnv{h: h, pg: pg, owner: owner, ar: h.svc.AccessRequests(), appID: appID, policyID: pid, c: edgev1.NewAccessServiceClient(serve(t, h)),
		ids: ids, settings: st}
}

func (e *taEnv) create(t *testing.T, token string, d time.Duration) *edgev1.CreateAccessRequestResponse {
	t.Helper()
	r, err := e.ar.CreateAccessRequest(context.Background(), &edgev1.CreateAccessRequestRequest{
		SessionToken: token, Context: reqCtx(), ApplicationId: e.appID,
		RequestedDuration: durationpb.New(d), Justification: "Incident 4711",
	})
	if err != nil {
		t.Fatalf("CreateAccessRequest: %v", err)
	}
	return r
}

func (e *taEnv) mustCreate(t *testing.T, token string, d time.Duration) string {
	t.Helper()
	r := e.create(t, token, d)
	if r.GetAccessRequest() == nil {
		t.Fatalf("refused: %v", r.GetRefusal())
	}
	return r.GetAccessRequest().GetAccessRequestId()
}

// asAdmin is an Admin API context of an admin user with the given roles,
// Access Approver when none are given.
func asAdmin(id string, roles ...adminapi.PrincipalRoles) context.Context {
	if len(roles) == 0 {
		roles = []adminapi.PrincipalRoles{adminapi.PrincipalRolesAccessApprover}
	}
	return contracts.WithPrincipal(context.Background(), contracts.Principal{Type: "admin_user", ID: id, Name: id + "@example.org", Roles: roles})
}

// carolCtx is carol, a Policy Administrator.
var carolCtx = asAdmin(taCarol, adminapi.PrincipalRolesPolicyAdministrator)

func (e *taEnv) mustApprove(t *testing.T, id string) TemporaryGrantRecord {
	t.Helper()
	r, err := e.h.svc.approve(carolCtx, id, nil, nil, nil)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if r.TemporaryGrant == nil {
		t.Fatal("approved request without temporary grant")
	}
	return *r.TemporaryGrant
}

// outbox returns the IF-8 events in the WS1 audit outbox, validated
// against api/schema/audit-event.json.
func (e *taEnv) outbox(t *testing.T) []map[string]any {
	t.Helper()
	evs, err := store.PendingAudit(context.Background(), e.pg.Pool, 10000)
	if err != nil {
		t.Fatal(err)
	}
	rec := newAuditRecorder(t)
	for _, ev := range evs {
		if err := rec.Append(context.Background(), []*commonv1.AuditRecord{{EventId: ev.EventID, EventJson: ev.EventJSON}}); err != nil {
			t.Fatal(err)
		}
	}
	return rec.all()
}

func countAction(evs []map[string]any, class, action string) int {
	n := 0
	for _, ev := range evs {
		if ev["class"] == class && ev["action"] == action {
			n++
		}
	}
	return n
}

func opCode(err error) string {
	var oe *opError
	if errors.As(err, &oe) {
		return oe.code
	}
	if err != nil {
		return "error: " + err.Error()
	}
	return ""
}

// insertPending writes a pending request directly, for refusal-order
// states the service itself never creates.
func (e *taEnv) insertPending(t *testing.T, userID, sessionID, appID string) {
	t.Helper()
	now := e.h.clock.Now()
	if _, err := e.pg.Pool.Exec(context.Background(), `INSERT INTO access_requests (id, user_id, user_idp_id, user_subject, session_id,
		application_id, application_name, status, requested_duration_s, justification, created_at, decision_deadline)
		VALUES ($1, $2, $3, 'subject', $4, $5, 'app', 'pending', 3600, 'x', $6, $7)`,
		newID(), userID, exIDP, sessionID, appID, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func refusalOf(r *edgev1.CreateAccessRequestResponse) edgev1.AccessRequestRefusal {
	return r.GetRefusal()
}

// TestAccessRequestLifecycle walks one request from the portal to a
// dependent grant and its revocation (FR-POL-08, FR-POL-09, FR-POL-10,
// FR-ADM-05, FR-AUD-05).
func TestAccessRequestLifecycle(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	ctx := context.Background()

	list, err := e.ar.ListRequestableApplications(ctx, &edgev1.ListRequestableApplicationsRequest{SessionToken: taAliceTok, Context: reqCtx()})
	if err != nil || len(list.Applications) != 1 || list.Applications[0].ApplicationId != e.appID ||
		list.Applications[0].MaxDuration.AsDuration() != 4*time.Hour {
		t.Fatalf("requestable: %v %v", list, err)
	}
	if d := authorize(t, e.c, taAliceTok, e.appID); d.GetGrant() != nil {
		t.Fatal("allowed before any temporary grant")
	}
	// Duration outside 15 minutes to max_hours (FR-POL-09).
	for _, d := range []time.Duration{10 * time.Minute, 5 * time.Hour, 61 * time.Minute / 60 * 61} {
		if r := e.create(t, taAliceTok, d); refusalOf(r) != edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_DURATION_OUT_OF_RANGE {
			t.Errorf("duration %v: %v", d, r)
		}
	}
	id := e.mustCreate(t, taAliceTok, 2*time.Hour)
	if r := e.create(t, taAliceTok, time.Hour); refusalOf(r) != edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_REQUEST_PENDING {
		t.Fatalf("second pending request: %v", r)
	}
	tg := e.mustApprove(t, id)
	if got := tg.NotAfter.Sub(tg.NotBefore); got != 2*time.Hour {
		t.Fatalf("grant duration %v", got)
	}
	if r := e.create(t, taAliceTok, time.Hour); refusalOf(r) != edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_ACCESS_ACTIVE {
		t.Fatalf("request with an active grant: %v", r)
	}
	list, _ = e.ar.ListRequestableApplications(ctx, &edgev1.ListRequestableApplicationsRequest{SessionToken: taAliceTok, Context: reqCtx()})
	if len(list.GetApplications()) != 0 {
		t.Fatalf("still requestable with an active grant: %v", list)
	}

	// Two sessions, two grants each: one grant_use event per session.
	var jtis []string
	for _, tok := range []string{taAliceTok, taAliceTok, taAliceT2, taAliceT2} {
		d := authorize(t, e.c, tok, e.appID)
		if d.GetGrant() == nil {
			t.Fatalf("denied with an active temporary grant: %v", d)
		}
		jtis = append(jtis, d.GetGrant().GetJti())
	}
	var linked int
	if err := e.pg.Pool.QueryRow(ctx, `SELECT count(*) FROM access_grants WHERE temporary_grant_id = $1`, tg.ID).Scan(&linked); err != nil || linked != 4 {
		t.Fatalf("dependent grants recorded %d %v", linked, err)
	}
	allow := 0
	for _, ev := range e.h.audit.all() {
		if ev["action"] == "allow" {
			if det, _ := ev["details"].(map[string]any); det["temporary_grant_id"] == tg.ID {
				allow++
			}
		}
	}
	if allow != 4 {
		t.Errorf("access.allow with temporary_grant_id: %d, want 4", allow)
	}

	// A user with no temporary grant stays denied.
	if d := authorize(t, e.c, taBobTok, e.appID); d.GetGrant() != nil {
		t.Fatal("bob allowed without a grant")
	}

	// Revocation ends every dependent grant (FR-POL-10).
	if _, err := e.h.svc.revoke(carolCtx, tg.ID, nil, "Incident closed"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	for _, jti := range jtis {
		var reason int32
		if err := e.pg.Pool.QueryRow(ctx, `SELECT reason FROM revocations WHERE kind = 'grant' AND target = $1`, jti).Scan(&reason); err != nil ||
			reason != int32(edgev1.RevocationReason_REVOCATION_REASON_TEMPORARY_ACCESS_ENDED) {
			t.Errorf("grant %s revocation reason %d %v", jti, reason, err)
		}
	}
	if d := authorize(t, e.c, taAliceTok, e.appID); d.GetGrant() != nil {
		t.Fatal("allowed after the temporary grant was revoked")
	}
	if _, err := e.h.svc.revoke(carolCtx, tg.ID, nil, "again"); opCode(err) != "grant_not_active" {
		t.Errorf("second revoke: %v", err)
	}

	evs := e.outbox(t)
	for _, ev := range evs {
		if ev["action"] == "revoke" {
			if a, _ := ev["actor"].(map[string]any); a["type"] != "admin" || a["id"] != taCarol {
				t.Errorf("access.revoke of an admin revocation has actor %v", ev["actor"])
			}
		}
	}
	for action, want := range map[string]int{"request_create": 1, "request_approve": 1, "grant_use": 2, "grant_revoke": 1, "revoke": 2} {
		if got := countAction(evs, "access", action); got != want {
			t.Errorf("access.%s events: %d, want %d", action, got, want)
		}
	}
}

// TestRefusalOrder checks the refusal order of CreateAccessRequest
// (api/spec/policy-evaluation.md section 4.3, FR-POL-09).
func TestRefusalOrder(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	ctx := context.Background()
	// Not requestable outranks a bad duration: no person_key.
	noKey := session(newAppID(), taNoKey, "grp-ops")
	e.h.sessions.put("ta-nokey-token-000000000000000000000000000000", noKey)
	if r := e.create(t, "ta-nokey-token-000000000000000000000000000000", time.Minute); refusalOf(r) != edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_NOT_REQUESTABLE {
		t.Errorf("user without person_key: %v", r)
	}
	if l, err := e.ar.ListRequestableApplications(ctx, &edgev1.ListRequestableApplicationsRequest{
		SessionToken: "ta-nokey-token-000000000000000000000000000000", Context: reqCtx()}); err != nil || len(l.GetApplications()) != 0 {
		t.Errorf("requestable for a user without person_key: %v %v", l, err)
	}
	// Not in grp-ops: not requestable.
	e.h.sessions.put("ta-outsider-token-0000000000000000000000000000", session(newAppID(), taCarol, "grp-sales"))
	if r := e.create(t, "ta-outsider-token-0000000000000000000000000000", time.Hour); refusalOf(r) != edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_NOT_REQUESTABLE {
		t.Errorf("ineligible user: %v", r)
	}
	// Pending outranks a bad duration.
	e.mustCreate(t, taAliceTok, time.Hour)
	if r := e.create(t, taAliceTok, time.Minute); refusalOf(r) != edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_REQUEST_PENDING {
		t.Errorf("pending before duration: %v", r)
	}
	// Access allowed already: a policy that allows grp-ops outright.
	pid := e.h.createPolicy(t, "Ops always", KindPolicy, `{"any":[`+groupRule("grp-ops")+`,{"rule":"temporary_access"}]}`)
	allowed := newAppID()
	e.h.apps.put(app(allowed, "wiki", pid))
	r, err := e.ar.CreateAccessRequest(ctx, &edgev1.CreateAccessRequestRequest{SessionToken: taBobTok, Context: reqCtx(), ApplicationId: allowed,
		RequestedDuration: durationpb.New(time.Hour), Justification: "x"})
	if err != nil || refusalOf(r) != edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_ACCESS_ALLOWED {
		t.Errorf("already allowed: %v %v", r, err)
	}
	// Allowed outranks a bad duration.
	r, err = e.ar.CreateAccessRequest(ctx, &edgev1.CreateAccessRequestRequest{SessionToken: taBobTok, Context: reqCtx(), ApplicationId: allowed,
		RequestedDuration: durationpb.New(time.Minute), Justification: "x"})
	if err != nil || refusalOf(r) != edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_ACCESS_ALLOWED {
		t.Errorf("allowed before duration: %v %v", r, err)
	}
	// Pending outranks allowed: a pending request filed before the policy
	// allowed the user outright.
	e.insertPending(t, taBob, taBobSID, allowed)
	r, err = e.ar.CreateAccessRequest(ctx, &edgev1.CreateAccessRequestRequest{SessionToken: taBobTok, Context: reqCtx(), ApplicationId: allowed,
		RequestedDuration: durationpb.New(time.Hour), Justification: "x"})
	if err != nil || refusalOf(r) != edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_REQUEST_PENDING {
		t.Errorf("pending before allowed: %v %v", r, err)
	}
	// An active grant outranks pending (and allowed, which the grant
	// implies): alice's pending request is approved, then another pending
	// row appears beside the grant.
	pending, err := e.ar.ListAccessRequests(ctx, &edgev1.ListAccessRequestsRequest{SessionToken: taAliceTok, Context: reqCtx()})
	if err != nil || len(pending.GetAccessRequests()) != 1 {
		t.Fatalf("alice's requests: %v %v", pending, err)
	}
	e.mustApprove(t, pending.GetAccessRequests()[0].GetAccessRequestId())
	e.insertPending(t, taAlice, taAliceSID, e.appID)
	if r := e.create(t, taAliceTok, time.Minute); refusalOf(r) != edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_ACCESS_ACTIVE {
		t.Errorf("active grant before pending: %v", r)
	}
	// Unknown application.
	r, err = e.ar.CreateAccessRequest(ctx, &edgev1.CreateAccessRequestRequest{SessionToken: taBobTok, Context: reqCtx(), ApplicationId: newAppID(),
		RequestedDuration: durationpb.New(time.Hour), Justification: "x"})
	if err != nil || refusalOf(r) != edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_NOT_REQUESTABLE {
		t.Errorf("unknown application: %v %v", r, err)
	}
}

// TestSelfDecisionRule covers ADR-0069 decision 5 (FR-ADM-05): no decision
// on one's own request by users.id, by IdP and person_key, or by IdP and
// normalised email; another IdP with the same email may decide; an admin
// without person_key and an API token may not.
func TestSelfDecisionRule(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	cases := []struct {
		name string
		ctx  context.Context
		want string
	}{
		{"same users.id", asAdmin(taAlice), "self_decision_forbidden"},
		{"same IdP and person_key", asAdmin(taAliceAlt), "self_decision_forbidden"},
		{"same IdP and email, other case and spaces", asAdmin(taByEmail), "self_decision_forbidden"},
		{"same IdP and username, other case and spaces", asAdmin(taByName), "self_decision_forbidden"},
		{"no person_key", asAdmin(taNoKey), "person_key_missing"},
		// Without a users record the admin user has no identity provider,
		// so the approver identity provider rule, which precedes
		// person_key_missing, refuses first (ADR-0069 decision 5, #147).
		{"unknown admin (break-glass)", asAdmin("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7bff"), "approver_idp_mismatch"},
		{"api token", contracts.WithPrincipal(context.Background(), contracts.Principal{Type: "api_token", ID: newAppID(), Name: "ci",
			Roles: []adminapi.PrincipalRoles{adminapi.PrincipalRolesPolicyAdministrator}}), "approval_requires_user"},
		{"auditor", asAdmin(taCarol, adminapi.PrincipalRolesAuditor), "forbidden"},
	}
	id := e.mustCreate(t, taAliceTok, time.Hour)
	for _, c := range cases {
		if _, err := e.h.svc.approve(c.ctx, id, nil, nil, nil); opCode(err) != c.want {
			t.Errorf("%s: approve %v, want %s", c.name, err, c.want)
		}
		if c.want == "approval_requires_user" {
			continue // an API token may reject
		}
		if _, err := e.h.svc.reject(c.ctx, id, nil, nil); opCode(err) != c.want {
			t.Errorf("%s: reject %v, want %s", c.name, err, c.want)
		}
	}
	// allowed_actions shows nothing to a self decider.
	resp, err := e.h.svc.AccessRequestsHandlers().GetAccessRequest(asAdmin(taAliceAlt), adminapi.GetAccessRequestRequestObject{Id: uuid.MustParse(id)})
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.(adminapi.GetAccessRequest200JSONResponse).Body.AllowedActions; len(got) != 0 {
		t.Errorf("allowed_actions for a self decider: %v", got)
	}
	resp, _ = e.h.svc.AccessRequestsHandlers().GetAccessRequest(carolCtx, adminapi.GetAccessRequestRequestObject{Id: uuid.MustParse(id)})
	if got := resp.(adminapi.GetAccessRequest200JSONResponse).Body.AllowedActions; len(got) != 2 {
		t.Errorf("allowed_actions for carol: %v", got)
	}
	// The same email at another identity provider is another person. That
	// provider becomes the approver identity provider for this step
	// (ADR-0069 decision 5, amendment #147).
	e.ids.set(taIdP(exIDP, true, true), taIdP(taOtherIDP, true, true))
	e.settings.setApprover(taOtherIDP)
	if _, err := e.h.svc.approve(asAdmin(taAliceIdP), id, nil, nil, nil); err != nil {
		t.Fatalf("approve by a record of another IdP: %v", err)
	}
	e.ids.set(taIdP(exIDP, true, true), taIdP(taOtherIDP, true, false))
	e.settings.setApprover("")
	// 403 through the handler carries the problem code.
	id2 := e.mustCreate(t, taBobTok, time.Hour)
	hr, err := e.h.svc.AccessRequestsHandlers().ApproveAccessRequest(asAdmin(taBob), adminapi.ApproveAccessRequestRequestObject{Id: uuid.MustParse(id2)})
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := hr.(adminapi.ApproveAccessRequest403ApplicationProblemPlusJSONResponse); !ok || p.Code == nil || *p.Code != "self_decision_forbidden" {
		t.Errorf("handler: %#v", hr)
	}
}

// TestDecisionDeadline checks that a decision or cancellation after the
// deadline fails with request_not_pending and reads show expired, before
// and after the job records it (FR-POL-09).
func TestDecisionDeadline(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	ctx := context.Background()
	id := e.mustCreate(t, taAliceTok, time.Hour)
	id2 := e.mustCreate(t, taBobTok, time.Hour)
	e.h.clock.Add(DefaultPendingTimeout)
	if _, err := e.h.svc.approve(carolCtx, id, nil, nil, nil); opCode(err) != "request_not_pending" {
		t.Errorf("approve at the deadline: %v", err)
	}
	if _, err := e.h.svc.reject(carolCtx, id, nil, nil); opCode(err) != "request_not_pending" {
		t.Errorf("reject at the deadline: %v", err)
	}
	if _, err := e.ar.CancelAccessRequest(ctx, &edgev1.CancelAccessRequestRequest{SessionToken: taBobTok, Context: reqCtx(), AccessRequestId: id2}); err == nil {
		t.Error("cancel after the deadline succeeded")
	}
	resp, err := e.h.svc.AccessRequestsHandlers().GetAccessRequest(carolCtx, adminapi.GetAccessRequestRequestObject{Id: uuid.MustParse(id)})
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.(adminapi.GetAccessRequest200JSONResponse).Body.Status; got != adminapi.AccessRequestStatusExpired {
		t.Errorf("status before the job: %s", got)
	}
	// A new request is possible although the job has not run yet.
	e.mustCreate(t, taAliceTok, time.Hour)
	if err := e.h.svc.ExpireAccessRequests(ctx); err != nil {
		t.Fatal(err)
	}
	evs := e.outbox(t)
	if got := countAction(evs, "access", "request_expire"); got != 2 {
		t.Errorf("request_expire events %d, want 2", got)
	}
	if err := e.h.svc.ExpireAccessRequests(ctx); err != nil {
		t.Fatal(err)
	}
	if got := countAction(e.outbox(t), "access", "request_expire"); got != 2 {
		t.Errorf("request_expire events after a second run %d", got)
	}
}

// TestNotRequestableAtApproval refuses approval when the application or
// the policy no longer offers the request (request_not_requestable).
func TestNotRequestableAtApproval(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	id := e.mustCreate(t, taAliceTok, time.Hour)
	a, _ := e.h.apps.GetApplication(context.Background(), e.appID)
	a.Enabled = false
	e.h.apps.put(a)
	if _, err := e.h.svc.approve(carolCtx, id, nil, nil, nil); opCode(err) != "request_not_requestable" {
		t.Errorf("disabled application: %v", err)
	}
	// The application's policy no longer offers temporary access.
	plain := e.h.createPolicy(t, "Ops plain", KindPolicy, groupRule("grp-admins"))
	a.Enabled, a.PolicyId = true, ptr(uuid.MustParse(plain))
	e.h.apps.put(a)
	if _, err := e.h.svc.approve(carolCtx, id, nil, nil, nil); opCode(err) != "request_not_requestable" {
		t.Errorf("policy without temporary_access: %v", err)
	}
	// The application was deleted.
	e.h.apps.mu.Lock()
	delete(e.h.apps.apps, e.appID)
	e.h.apps.mu.Unlock()
	if _, err := e.h.svc.approve(carolCtx, id, nil, nil, nil); opCode(err) != "request_not_requestable" {
		t.Errorf("deleted application: %v", err)
	}
	a = app(e.appID, "crm", e.policyID)
	e.h.apps.put(a)
	// Approving a shorter duration than requested works; a longer one does not.
	if _, err := e.h.svc.approve(carolCtx, id, nil, ptr(7200), nil); opCode(err) != "duration_out_of_range" {
		t.Errorf("longer than requested: %v", err)
	}
	r, err := e.h.svc.approve(carolCtx, id, ptr(`"ar0"`), ptr(1800), nil)
	if opCode(err) != "etag_mismatch" {
		t.Errorf("stale If-Match: %v %v", r, err)
	}
	r, err = e.h.svc.approve(carolCtx, id, nil, ptr(1800), nil)
	if err != nil || r.TemporaryGrant.NotAfter.Sub(r.TemporaryGrant.NotBefore) != 30*time.Minute {
		t.Fatalf("shorter approval: %v %v", r, err)
	}
	if _, err := e.h.svc.approve(carolCtx, id, nil, nil, nil); opCode(err) != "request_not_pending" {
		t.Errorf("approve twice: %v", err)
	}
}

// TestApprovalMaxDurationNow re-computes the maximum duration at approval:
// a request filed for 4 hours under max_hours 4 cannot be approved for 4
// hours once the policy allows only 1 (ADR-0069 decision 3, FR-POL-09).
func TestApprovalMaxDurationNow(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	id := e.mustCreate(t, taAliceTok, 4*time.Hour)
	var doc adminapi.PolicyDocument
	if err := json.Unmarshal([]byte(`{"schema":"zeroray.policy/v1","root":{"all":[`+groupRule("grp-ops")+
		`,{"rule":"temporary_access","max_hours":1}]}}`), &doc); err != nil {
		t.Fatal(err)
	}
	ur, err := e.h.svc.AdminHandlers().UpdatePolicy(adminCtx, adminapi.UpdatePolicyRequestObject{Id: uuid.MustParse(e.policyID),
		Params: adminapi.UpdatePolicyParams{IfMatch: etagOf(1)}, Body: &adminapi.PolicyUpdate{Document: &doc}})
	if _, ok := ur.(adminapi.UpdatePolicy200JSONResponse); err != nil || !ok {
		t.Fatalf("update policy: %#v %v", ur, err)
	}
	hr, err := e.h.svc.AccessRequestsHandlers().ApproveAccessRequest(carolCtx, adminapi.ApproveAccessRequestRequestObject{Id: uuid.MustParse(id)})
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := hr.(adminapi.ApproveAccessRequest422ApplicationProblemPlusJSONResponse); !ok || p.Code == nil || *p.Code != "duration_out_of_range" {
		t.Fatalf("approve 4 h under max_hours 1: %#v", hr)
	}
	r, err := e.h.svc.approve(carolCtx, id, nil, ptr(3600), nil)
	if err != nil || r.ApprovedDuration != time.Hour {
		t.Fatalf("approve 1 h: %v %v", r.ApprovedDuration, err)
	}
}

// TestDependentGrantCaps checks exp = min(iat + 300 s, floor(not_after)),
// renew_after = exp and a dgr that ends with the temporary grant, and a
// deny when less than a second of the temporary grant is left (FR-POL-08,
// access-grant.md section 2.3).
func TestDependentGrantCaps(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	ctx := context.Background()
	tg := e.mustApprove(t, e.mustCreate(t, taAliceTok, time.Hour))
	end := e.h.clock.Now().Add(100*time.Second + 500*time.Millisecond)
	if _, err := e.owner.Exec(ctx, `UPDATE temporary_grants SET not_after = $2 WHERE id = $1`, tg.ID, end); err != nil {
		t.Fatal(err)
	}
	d := authorize(t, e.c, taAliceTok, e.appID)
	g := d.GetGrant()
	if g == nil {
		t.Fatalf("denied: %v", d)
	}
	if !g.ExpiresAt.AsTime().Equal(end.Truncate(time.Second)) || !g.RenewAfter.AsTime().Equal(g.ExpiresAt.AsTime()) {
		t.Errorf("exp %v renew_after %v, want both %v", g.ExpiresAt.AsTime(), g.RenewAfter.AsTime(), end.Truncate(time.Second))
	}
	v := &grant.Verifier{Keys: e.h.signer.keys(), ExpectedGroup: func(app string) (string, bool) { return exGroup, app == e.appID }}
	c, err := v.Verify(g.Token, e.h.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if c.DGR != nil && c.EXP.Add(*c.DGR).After(end) {
		t.Errorf("exp %v + dgr %v ends after the temporary grant %v", c.EXP, *c.DGR, end)
	}
	// Less than one second left: deny without a dependent grant.
	if _, err := e.owner.Exec(ctx, `UPDATE temporary_grants SET not_after = $2 WHERE id = $1`, tg.ID, e.h.clock.Now().Add(400*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if d := authorize(t, e.c, taAliceTok, e.appID); d.GetGrant() != nil {
		t.Errorf("allowed with %v left", 400*time.Millisecond)
	}
}

// TestRevokeRacesAuthorize proves that no dependent grant stays unrevoked
// when a revocation or the expiry job runs concurrently with Authorize
// calls (FR-POL-10).
func TestRevokeRacesAuthorize(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	ctx := context.Background()
	for round := 0; round < 6; round++ {
		expire := round%2 == 1 // odd rounds end the grant by the expiry job
		tg := e.mustApprove(t, e.mustCreate(t, taAliceTok, time.Hour))
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 5; j++ {
					_, _ = e.c.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: taAliceTok, ApplicationId: e.appID, Context: reqCtx()})
				}
			}()
		}
		time.Sleep(20 * time.Millisecond)
		if expire {
			if _, err := e.owner.Exec(ctx, `UPDATE temporary_grants SET not_before = $2, not_after = $3 WHERE id = $1`, tg.ID, e.h.clock.Now().Add(-time.Hour), e.h.clock.Now()); err != nil {
				t.Fatal(err)
			}
			if err := e.h.svc.ExpireTemporaryGrants(ctx); err != nil {
				t.Fatal(err)
			}
		} else if _, err := e.h.svc.revoke(carolCtx, tg.ID, nil, fmt.Sprintf("round %d", round)); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		var open int
		if err := e.pg.Pool.QueryRow(ctx, `SELECT count(*) FROM access_grants g WHERE g.temporary_grant_id = $1
			AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.kind = 'grant' AND r.target = g.jti::text)`, tg.ID).Scan(&open); err != nil {
			t.Fatal(err)
		}
		if open != 0 {
			t.Fatalf("round %d: %d dependent grants without revocation", round, open)
		}
	}
}

// TestApproveRacesCreate runs an approval and two creations for the same
// user and application at the same time (FR-POL-09, FR-ADM-05, FR-AUD-05,
// #142). Both paths take the user and application lock before any row
// lock; with the opposite order on one side, the creation that expires a
// stale pending request and the approval that locks it would deadlock.
//
// Even rounds race against a stale request: still stored as pending but
// past its decision deadline, so the approval is refused, one creation
// records the expiry once and stores the new request, and the other is
// refused because that one is pending. Odd rounds race against a pending
// request: the approval issues the grant and both creations are refused
// (pending before the commit, active grant after it).
func TestApproveRacesCreate(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	ctx := context.Background()
	var stale []string
	for round := 0; round < 10; round++ {
		expired := round%2 == 0
		id := e.mustCreate(t, taAliceTok, time.Hour)
		if expired {
			e.h.clock.Add(DefaultPendingTimeout)
			stale = append(stale, id)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		var approved AccessRequestRecord
		var approveErr error
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			approved, approveErr = e.h.svc.approve(carolCtx, id, nil, nil, nil)
		}()
		type created struct {
			r   *edgev1.CreateAccessRequestResponse
			err error
		}
		results := make(chan created, 2)
		for _, tok := range []string{taAliceTok, taAliceT2} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				r, err := e.ar.CreateAccessRequest(ctx, &edgev1.CreateAccessRequestRequest{
					SessionToken: tok, Context: reqCtx(), ApplicationId: e.appID,
					RequestedDuration: durationpb.New(time.Hour), Justification: "Incident 4711",
				})
				results <- created{r, err}
			}()
		}
		close(start)
		wg.Wait()
		close(results)
		var stored, refusedPending, refusedActive int
		for res := range results {
			switch {
			case res.err != nil:
				t.Fatalf("round %d: CreateAccessRequest: %v", round, res.err)
			case res.r.GetAccessRequest() != nil:
				stored++
			case refusalOf(res.r) == edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_REQUEST_PENDING:
				refusedPending++
			case refusalOf(res.r) == edgev1.AccessRequestRefusal_ACCESS_REQUEST_REFUSAL_ACCESS_ACTIVE:
				refusedActive++
			default:
				t.Fatalf("round %d: unexpected refusal %v", round, refusalOf(res.r))
			}
		}
		var status string
		var pending, active int
		if err := e.pg.Pool.QueryRow(ctx, `SELECT status FROM access_requests WHERE id = $1`, id).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if err := e.pg.Pool.QueryRow(ctx, `SELECT count(*) FROM access_requests WHERE user_id = $1 AND application_id = $2
			AND status = 'pending'`, taAlice, e.appID).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if err := e.pg.Pool.QueryRow(ctx, `SELECT count(*) FROM temporary_grants WHERE user_id = $1 AND application_id = $2
			AND ended_at IS NULL`, taAlice, e.appID).Scan(&active); err != nil {
			t.Fatal(err)
		}
		if expired {
			if code := opCode(approveErr); code != "request_not_pending" {
				t.Fatalf("round %d: approve of a stale request: %q, want request_not_pending", round, code)
			}
			if stored != 1 || refusedPending != 1 {
				t.Fatalf("round %d: %d stored, %d refused as pending, %d as active; want 1, 1, 0", round, stored, refusedPending, refusedActive)
			}
			if status != RequestExpired || pending != 1 || active != 0 {
				t.Fatalf("round %d: stale request %s, %d pending, %d active grants; want expired, 1, 0", round, status, pending, active)
			}
			// The new request goes stale too, so the next round starts
			// without an effective pending request.
			e.h.clock.Add(DefaultPendingTimeout)
			continue
		}
		if approveErr != nil || approved.TemporaryGrant == nil {
			t.Fatalf("round %d: approve: %v", round, approveErr)
		}
		if stored != 0 || refusedPending+refusedActive != 2 {
			t.Fatalf("round %d: %d stored, %d refused as pending, %d as active; want 0 stored", round, stored, refusedPending, refusedActive)
		}
		if status != RequestApproved || pending != 0 || active != 1 {
			t.Fatalf("round %d: request %s, %d pending, %d active grants; want approved, 0, 1", round, status, pending, active)
		}
		if _, err := e.h.svc.revoke(carolCtx, approved.TemporaryGrant.ID, nil, fmt.Sprintf("round %d", round)); err != nil {
			t.Fatal(err)
		}
	}
	// Each stale request is expired exactly once, with one event.
	perRequest := map[string]int{}
	for _, ev := range e.outbox(t) {
		if ev["class"] != "access" || ev["action"] != "request_expire" {
			continue
		}
		if d, ok := ev["details"].(map[string]any); ok {
			if rid, ok := d["access_request_id"].(string); ok {
				perRequest[rid]++
			}
		}
	}
	for _, id := range stale {
		if perRequest[id] != 1 {
			t.Errorf("request_expire events for stale request %s: %d, want 1", id, perRequest[id])
		}
	}
}

// TestExpiryJobsMultiInstance runs the expiry jobs of two control plane
// instances concurrently: each grant and request ends once, with one event
// (ADR-0069 decision 7, FR-POL-10, FR-AUD-05).
func TestExpiryJobsMultiInstance(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	e := newTAEnv(t)
	ctx := context.Background()
	tg := e.mustApprove(t, e.mustCreate(t, taAliceTok, time.Hour))
	if d := authorize(t, e.c, taAliceTok, e.appID); d.GetGrant() == nil {
		t.Fatal("denied")
	}
	e.mustCreate(t, taBobTok, time.Hour)
	other := newHarnessWith(t, e.pg, func(c *Config) {
		c.Persons = pgPersons{pool: e.pg.Pool}
		c.Identities, c.Settings = e.ids, e.settings
		c.Applications = e.h.apps
	})
	run := func(job func(*Service) error) {
		t.Helper()
		var wg sync.WaitGroup
		errs := make(chan error, 4)
		for _, s := range []*Service{e.h.svc, other.svc, e.h.svc, other.svc} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs <- job(s)
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	// The temporary grant ends while its dependent grant is still valid.
	if _, err := e.owner.Exec(ctx, `UPDATE temporary_grants SET not_before = $2, not_after = $3 WHERE id = $1`,
		tg.ID, e.h.clock.Now().Add(-time.Hour), e.h.clock.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	run(func(s *Service) error { return s.ExpireTemporaryGrants(ctx) })
	e.h.clock.Add(DefaultPendingTimeout + time.Hour)
	other.clock.Add(DefaultPendingTimeout + time.Hour)
	run(func(s *Service) error { return s.ExpireAccessRequests(ctx) })
	evs := e.outbox(t)
	if got := countAction(evs, "access", "grant_expire"); got != 1 {
		t.Errorf("grant_expire events %d, want 1", got)
	}
	if got := countAction(evs, "access", "request_expire"); got != 1 {
		t.Errorf("request_expire events %d, want 1", got)
	}
	// FR-MON-05: each end is counted once over both instances (ADR-0077).
	if got := testutil.ToFloat64(e.h.svc.metrics.temporaryGrants.WithLabelValues("expired")) +
		testutil.ToFloat64(other.svc.metrics.temporaryGrants.WithLabelValues("expired")); got != 1 {
		t.Errorf("temporary_grants_total{reason=expired} over both instances %v, want 1", got)
	}
	if got := testutil.ToFloat64(e.h.svc.metrics.accessRequests.WithLabelValues("expired")) +
		testutil.ToFloat64(other.svc.metrics.accessRequests.WithLabelValues("expired")); got != 1 {
		t.Errorf("access_requests_total{reason=expired} over both instances %v, want 1", got)
	}
	var reason string
	if err := e.pg.Pool.QueryRow(ctx, `SELECT coalesce(ended_reason, '') FROM temporary_grants WHERE id = $1`, tg.ID).Scan(&reason); err != nil || reason != "expired" {
		t.Errorf("ended_reason %q %v", reason, err)
	}
	var open int
	_ = e.pg.Pool.QueryRow(ctx, `SELECT count(*) FROM access_grants g WHERE g.temporary_grant_id = $1
		AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.kind = 'grant' AND r.target = g.jti::text)`, tg.ID).Scan(&open)
	if open != 0 {
		t.Errorf("%d dependent grants not revoked at expiry", open)
	}
}

// TestRevocationReachesDataPlane proves that revoking or expiring a
// temporary grant revokes its dependent grant on a data plane's stream
// within 10 seconds, while a grant that does not depend on it stays
// (FR-POL-10, FR-POL-07).
func TestRevocationReachesDataPlane(t *testing.T) {
	for _, end := range []string{"revoke", "expire"} {
		t.Run(end, func(t *testing.T) {
			pgMu.Lock()
			defer pgMu.Unlock()
			e := newTAEnv(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			// Bob's access to another application does not depend on a grant.
			pid := e.h.createPolicy(t, "Ops plain", KindPolicy, groupRule("grp-ops"))
			plain := newAppID()
			e.h.apps.put(app(plain, "wiki", pid))
			bob := authorize(t, e.c, taBobTok, plain).GetGrant()
			tg := e.mustApprove(t, e.mustCreate(t, taAliceTok, time.Hour))
			dep := authorize(t, e.c, taAliceTok, e.appID).GetGrant()
			if bob == nil || dep == nil {
				t.Fatal("denied")
			}
			stream, err := e.c.WatchRevocations(ctx, &edgev1.WatchRevocationsRequest{})
			if err != nil {
				t.Fatal(err)
			}
			got := make(chan *edgev1.WatchRevocationsResponse, 16)
			go func() {
				defer close(got)
				for {
					m, err := stream.Recv()
					if err != nil {
						return
					}
					got <- m
				}
			}()
			if first := <-got; first == nil || !first.ReplayComplete {
				t.Fatalf("replay %v", first)
			}
			deadline := time.Now().Add(10 * time.Second)
			if end == "revoke" {
				if _, err := e.h.svc.revoke(carolCtx, tg.ID, nil, "done"); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := e.owner.Exec(ctx, `UPDATE temporary_grants SET not_before = $2, not_after = $3 WHERE id = $1`, tg.ID, e.h.clock.Now().Add(-time.Hour), e.h.clock.Now()); err != nil {
					t.Fatal(err)
				}
				if err := e.h.svc.ExpireTemporaryGrants(ctx); err != nil {
					t.Fatal(err)
				}
			}
			var seen []string
			for !slices.Contains(seen, dep.Jti) {
				select {
				case m, ok := <-got:
					if !ok {
						t.Fatal("stream ended")
					}
					for _, r := range m.GetRevocations() {
						seen = append(seen, r.GetGrantJti())
					}
				case <-time.After(time.Until(deadline)):
					t.Fatal("dependent grant not revoked within 10 seconds")
				}
			}
			if slices.Contains(seen, bob.Jti) {
				t.Error("an independent grant was revoked")
			}
		})
	}
}

// TestDryRunTemporaryAccess checks the dry-run fields of section 4.3 and
// 4.4 (FR-POL-08).
func TestDryRunTemporaryAccess(t *testing.T) {
	h := newHarness(t, nil)
	pid := h.createPolicy(t, "Ops on request", KindPolicy, `{"all":[`+groupRule("grp-ops")+`,{"rule":"temporary_access","max_hours":4}]}`)
	run := func(active bool) adminapi.EvaluationResult {
		body := adminapi.EvaluationRequest{TemporaryAccessActive: ptr(active)}
		body.Subject.IdpId = uuid.MustParse(exIDP)
		body.Subject.Subject = "alice"
		body.Subject.Groups = &[]string{"grp-ops"}
		resp, err := h.svc.EvaluatePolicy(carolCtx, adminapi.EvaluatePolicyRequestObject{Id: uuid.MustParse(pid), Body: &body})
		if err != nil {
			t.Fatal(err)
		}
		r, ok := resp.(adminapi.EvaluatePolicy200JSONResponse)
		if !ok {
			t.Fatalf("%#v", resp)
		}
		return adminapi.EvaluationResult(r)
	}
	off := run(false)
	if off.Decision != adminapi.EvaluationResultDecisionDeny || off.RequestableByPolicy == nil || !*off.RequestableByPolicy ||
		off.MaxDurationHours == nil || *off.MaxDurationHours != 4 || off.DependsOnTemporaryGrant != nil {
		b, _ := json.Marshal(off)
		t.Errorf("without grant: %s", b)
	}
	on := run(true)
	if on.Decision != adminapi.EvaluationResultDecisionAllow || on.DependsOnTemporaryGrant == nil || !*on.DependsOnTemporaryGrant {
		b, _ := json.Marshal(on)
		t.Errorf("with grant: %s", b)
	}
}
