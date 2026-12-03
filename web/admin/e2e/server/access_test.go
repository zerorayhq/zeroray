package server

// Time-limited access in the admin e2e fake (FR-ADM-05, FR-POL-08 to
// FR-POL-10, priority L, ADR-0069): seed requests and grants relative to
// the current time, derived status and allowed_actions per caller, the
// approve, reject and revoke actions with the refusals the UI shows, and
// a dry-run that reports the temporary access fields.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/oas"
)

const (
	seedIdP      = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a71"
	appFinance   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a90"
	appDatabase  = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a91"
	requestAlice = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e01"
	grantAlice   = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9f01"
)

var deciders = []string{"Policy Administrator", "Access Approver"}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func e2eUser(role string) item {
	short := strings.ToLower(strings.Fields(role)[0])
	return item{"id": principalID(role), "idp_id": seedIdP, "subject": "e2e-" + short, "display_name": "E2E " + role, "email": short + "@example.com"}
}

func pendingRequest(id string, user item, app, appName string, seconds int, justification string, created, deadline time.Time) item {
	return item{
		"id": id, "user": user, "application_id": app, "application_name": appName, "status": "pending",
		"requested_duration_seconds": seconds, "approved_duration_seconds": nil, "justification": justification,
		"created_at": ts(created), "decision_deadline": ts(deadline), "decided_at": nil, "decided_by": nil,
		"decision_comment": nil, "temporary_grant_id": nil, "allowed_actions": []any{}, "etag": `"seed"`,
	}
}

// seedTimeLimitedAccess moves the contract examples to the current time and
// adds requests and grants for the e2e principals: own requests of the
// Policy Administrator and the Access Approver (no buttons for them), more
// pending requests for the queue order, and grants in every state.
func seedTimeLimitedAccess(w *world, now time.Time) {
	reqs, grants := w.colls["access-requests"], w.colls["temporary-grants"]
	if reqs == nil || grants == nil {
		return
	}
	if i := find(reqs, requestAlice); i >= 0 {
		reqs.items[i]["created_at"] = ts(now.Add(-2 * time.Hour))
		reqs.items[i]["decision_deadline"] = ts(now.Add(22 * time.Hour))
	}
	carol := item{"id": "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7d", "idp_id": seedIdP, "subject": "4c2e8a10-7b3d-4e5f-9a1b-2c3d4e5f6a7b", "display_name": "Carol Svoboda", "email": "carol@example.com"}
	reqs.items = append(reqs.items,
		pendingRequest("0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e04", e2eUser("Policy Administrator"), appFinance, "Finance ledger", 7200,
			"Check the ledger import myself.", now.Add(-time.Hour), now.Add(23*time.Hour)),
		pendingRequest("0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e05", e2eUser("Access Approver"), appDatabase, "Production database host", 3600,
			"Look at the replication lag.", now.Add(-4*time.Hour), now.Add(20*time.Hour)),
		pendingRequest("0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e06", carol, appDatabase, "Production database host", 28800,
			"Database migration for release 4.2.\nTicket OPS-1450.", now.Add(-3*time.Hour), now.Add(21*time.Hour)),
	)
	if i := find(grants, grantAlice); i >= 0 {
		grants.items[i]["not_before"] = ts(now.Add(-10 * time.Minute))
		grants.items[i]["not_after"] = ts(now.Add(110 * time.Minute))
	}
	approver := item{"type": "admin_user", "id": "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7b", "name": "bob@example.com"}
	grant := func(id, request string, user item, app, appName string, from, to time.Time, status string) item {
		return item{
			"id": id, "access_request_id": request, "user": user, "application_id": app, "application_name": appName,
			"not_before": ts(from), "not_after": ts(to), "status": status, "approved_by": approver,
			"revoked_at": nil, "revoked_by": nil, "revoke_reason": nil, "allowed_actions": []any{}, "etag": `"seed"`,
		}
	}
	petr := item{"id": "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7a", "idp_id": seedIdP, "subject": "2b7d9e10-55aa-4c3e-8f21-0a9b8c7d6e5f", "display_name": "Petr Dvorak", "email": "petr@example.com"}
	grants.items = append(grants.items,
		grant("0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9f03", "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e07", carol, appFinance, "Finance ledger", now.Add(-26*time.Hour), now.Add(-24*time.Hour), "expired"),
		grant("0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9f04", "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e08", petr, appDatabase, "Production database host", now.Add(-30*time.Minute), now.Add(30*time.Minute), "active"),
	)
}

// sortNewestFirst orders access requests as the Admin API lists them:
// newest first by created_at (the UI sorts the pending queue itself).
func sortNewestFirst(items []item) {
	slices.SortStableFunc(items, func(a, b item) int { return parseTime(b["created_at"]).Compare(parseTime(a["created_at"])) })
}

// seedPendingRequests adds n pending requests of a generated user, all
// created before the seeded ones (so they come last in the API's order) and
// with deadlines after them; the i-th is created i minutes earlier and has
// a deadline i minutes later.
func seedPendingRequests(w *world, n int, now time.Time) {
	reqs := w.colls["access-requests"]
	if reqs == nil {
		return
	}
	for i := 1; i <= n; i++ {
		w.seq++
		user := item{"id": fmt.Sprintf("0193b2c0-0000-7000-8000-%012d", w.seq), "idp_id": seedIdP, "subject": fmt.Sprintf("bulk-%d", i),
			"display_name": fmt.Sprintf("Bulk User %03d", i), "email": fmt.Sprintf("bulk%d@example.com", i)}
		reqs.items = append(reqs.items, pendingRequest(fmt.Sprintf("0193b1c1-0000-7000-8000-%012d", w.seq), user, appFinance, "Finance ledger", 3600,
			"Bulk request.", now.Add(-5*time.Hour-time.Duration(i)*time.Minute), now.Add(23*time.Hour+time.Duration(i)*time.Minute)))
	}
}

// accessView derives the status as the control plane reports it and the
// actions the caller may take: nobody decides their own request (by user
// ID here; ADR-0069 decision 5), and nobody decides while a caller-wide
// rule refuses them (blocked, see decisionsBlocked). Revocation is not
// affected by that rule.
func accessView(name string, it item, role string, blocked string, now time.Time) item {
	out := clone(it).(item)
	decider := slices.Contains(deciders, role)
	actions := []any{}
	switch name {
	case "access-requests":
		if out["status"] == "pending" && !now.Before(parseTime(out["decision_deadline"])) {
			out["status"] = "expired"
		}
		own := str(obj(out["user"])["id"]) == principalID(role)
		if out["status"] == "pending" && decider && !own && blocked == "" {
			actions = []any{"approve", "reject"}
		}
	case "temporary-grants":
		if out["status"] == "active" && !now.Before(parseTime(out["not_after"])) {
			out["status"] = "expired"
		}
		if out["status"] == "active" && decider {
			actions = []any{"revoke"}
		}
	}
	out["allowed_actions"] = actions
	return out
}

func (s *server) decideAccessRequest(wd *world, r *fakes.RESTRequest, approve bool) fakes.RESTResponse {
	const name = "access-requests"
	it, resp := s.lookup(wd, name, r)
	if it == nil {
		return resp
	}
	role := r.Header.Get(roleHeader)
	// Order of admin.yaml: 404, role (guard), the approver identity provider
	// rule (ADR-0069 decision 5, amendment #147), self-decision and person
	// identifier, and only then the 412, 409 and 422 checks.
	if code := approverIdpRefusal(wd); code != "" {
		return problemCode(http.StatusForbidden, "forbidden", code, approverIdpDetail[code])
	}
	if str(obj(it["user"])["id"]) == principalID(role) {
		return problemCode(http.StatusForbidden, "forbidden", "self_decision_forbidden", "You cannot decide your own access request.")
	}
	if wd.personKeyMissing {
		return problemCode(http.StatusForbidden, "forbidden", "person_key_missing", "Your sign-in carries no person identifier.")
	}
	if r.Header.Get("If-Match") != "" {
		if resp, bad := precondition(r, it); bad {
			return resp
		}
	}
	if accessView(name, it, role, "", time.Now())["status"] != "pending" {
		return problemCode(http.StatusConflict, "conflict", "request_not_pending", "The access request is not pending.")
	}
	var b struct {
		Duration *int    `json:"duration_seconds"`
		Comment  *string `json:"comment"`
	}
	if len(r.Body) > 0 {
		if err := r.Decode(&b); err != nil {
			return problem(http.StatusBadRequest, "invalid-argument", err.Error())
		}
	}
	now := time.Now().UTC()
	next := clone(it).(item)
	next["decided_at"] = ts(now)
	next["decided_by"] = item{"type": "admin_user", "id": principalID(role), "name": str(e2eUser(role)["email"])}
	next["decision_comment"] = nil
	if b.Comment != nil && *b.Comment != "" {
		next["decision_comment"] = *b.Comment
	}
	if approve {
		requested := int(num(it["requested_duration_seconds"]))
		duration := requested
		if b.Duration != nil {
			duration = *b.Duration
		}
		if duration%60 != 0 || duration < 900 || duration > requested {
			out := problemCode(http.StatusUnprocessableEntity, "validation-failed", "duration_out_of_range", "The approved duration may not exceed the requested duration.")
			out.Body.(item)["errors"] = []any{item{"pointer": "/duration_seconds", "detail": fmt.Sprintf("must be a multiple of 60 from 900 to %d", requested)}}
			return out
		}
		wd.seq++
		grantID := fmt.Sprintf("0193b000-0000-7000-8000-%012d", wd.seq)
		grants := wd.colls["temporary-grants"]
		grants.items = append([]item{{
			"id": grantID, "access_request_id": it["id"], "user": clone(it["user"]), "application_id": it["application_id"],
			"application_name": it["application_name"], "not_before": ts(now), "not_after": ts(now.Add(time.Duration(duration) * time.Second)),
			"status": "active", "approved_by": clone(next["decided_by"]), "revoked_at": nil, "revoked_by": nil, "revoke_reason": nil,
			"allowed_actions": []any{}, "etag": fmt.Sprintf(`"g%d"`, wd.seq),
		}}, grants.items...)
		next["status"] = "approved"
		next["approved_duration_seconds"] = duration
		next["temporary_grant_id"] = grantID
	} else {
		next["status"] = "rejected"
	}
	return s.ok(http.StatusOK, accessView(name, s.store(wd, name, next), role, decisionsBlocked(wd, role), time.Now()))
}

func (s *server) revokeTemporaryGrant(wd *world, r *fakes.RESTRequest) fakes.RESTResponse {
	const name = "temporary-grants"
	it, resp := s.lookup(wd, name, r)
	if it == nil {
		return resp
	}
	role := r.Header.Get(roleHeader)
	if r.Header.Get("If-Match") != "" {
		if resp, bad := precondition(r, it); bad {
			return resp
		}
	}
	if accessView(name, it, role, "", time.Now())["status"] != "active" {
		return problemCode(http.StatusConflict, "conflict", "grant_not_active", "The temporary grant is not active.")
	}
	var b struct {
		Reason string `json:"reason"`
	}
	if err := r.Decode(&b); err != nil || strings.TrimSpace(b.Reason) == "" {
		return problem(http.StatusUnprocessableEntity, "validation-failed", "A reason is required.")
	}
	next := clone(it).(item)
	next["status"] = "revoked"
	next["revoked_at"] = ts(time.Now())
	next["revoked_by"] = item{"type": "admin_user", "id": principalID(role), "name": str(e2eUser(role)["email"])}
	next["revoke_reason"] = b.Reason
	return s.ok(http.StatusOK, accessView(name, s.store(wd, name, next), role, decisionsBlocked(wd, role), time.Now()))
}

// store replaces an item with a new entity tag and returns it.
func (s *server) store(wd *world, name string, next item) item {
	c := wd.colls[name]
	wd.seq++
	next["etag"] = fmt.Sprintf(`"u%d"`, wd.seq)
	c.items[find(c, str(next["id"]))] = next
	return next
}

// evaluate is the dry-run: the contract example, and for a document with
// a temporary_access rule (or an assumed grant) the fields of ADR-0069.
func evaluate(op *oas.Operation, r *fakes.RESTRequest) fakes.RESTResponse {
	var b struct {
		Document        any  `json:"document"`
		TemporaryAccess bool `json:"temporary_access_active"`
	}
	_ = r.Decode(&b)
	maxHours, found := 0, false
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if x["rule"] == "temporary_access" {
				found = true
				h := 8
				if n, ok := x["max_hours"].(float64); ok {
					h = int(n)
				}
				maxHours = max(maxHours, h)
			}
			for _, e := range x {
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(b.Document)
	if !found && !b.TemporaryAccess {
		return exampleResponse(op)
	}
	result := clone(example(op)).(item)
	result["requestable_by_policy"] = found && !b.TemporaryAccess
	if found {
		result["max_duration_hours"] = maxHours
	} else {
		result["max_duration_hours"] = nil
	}
	result["depends_on_temporary_grant"] = b.TemporaryAccess && found
	if b.TemporaryAccess && found {
		result["decision"], result["reason"], result["deciding_path"] = "allow", "allowed", "/root"
	}
	return fakes.RESTResponse{Status: http.StatusOK, Body: result}
}

func problemCode(status int, kind, code, detail string) fakes.RESTResponse {
	return fakes.RESTResponse{Status: status, Body: item{
		"type": "urn:zeroray:problem:" + kind, "title": http.StatusText(status), "status": status, "detail": detail,
		"code": code, "request_id": "req-e2e-" + strings.ReplaceAll(code, "_", "-"),
	}}
}

func obj(v any) item {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return item{}
}

func num(v any) float64 {
	switch n := v.(type) {
	case int:
		return float64(n)
	case float64:
		return n
	case json.Number:
		f, _ := n.Float64()
		return f
	}
	return 0
}

func parseTime(v any) time.Time {
	t, err := time.Parse(time.RFC3339, str(v))
	if err != nil {
		return time.Unix(1<<40, 0)
	}
	return t
}

// approverIdpDetail is the English detail of the approver identity provider
// refusals; the UI shows its own text for the code.
var approverIdpDetail = map[string]string{
	"approver_idp_not_configured": "No approver identity provider can be determined.",
	"approver_idp_mismatch":       "You signed in through an identity provider that may not decide access requests.",
}

// canApprove reports whether admin users can log in through an identity
// provider: enabled and with an admin client (contracts.EffectiveApproverIdp).
func canApprove(p item) bool {
	_, hasClient := p["admin_client"].(map[string]any)
	return p["enabled"] == true && hasClient
}

// effectiveApproverIdp mirrors contracts.EffectiveApproverIdp over this
// world's identity providers and settings: the configured provider while
// it can approve, or with the setting unset the only provider that can.
func effectiveApproverIdp(wd *world) string {
	configured := str(obj(wd.settings["policy"])["access_approver_idp_id"])
	idps := wd.colls["identity-providers"]
	if idps == nil {
		return ""
	}
	if configured != "" {
		if i := find(idps, configured); i >= 0 && canApprove(idps.items[i]) {
			return configured
		}
		return ""
	}
	only := ""
	for _, p := range idps.items {
		if !canApprove(p) {
			continue
		}
		if only != "" {
			return ""
		}
		only = str(p["id"])
	}
	return only
}

// approverIdpRefusal is the code that refuses a decision by an e2e principal
// (every principal logs in through seedIdP), or "" (contracts.ApproverIdpRefusal).
func approverIdpRefusal(wd *world) string {
	switch effective := effectiveApproverIdp(wd); {
	case effective == "":
		return "approver_idp_not_configured"
	case effective != seedIdP:
		return "approver_idp_mismatch"
	}
	return ""
}

// decisionsBlocked is AccessRequestList.decisions_blocked_reason for a role:
// the first caller-wide refusal of approve and reject, only for the roles
// that decide requests.
func decisionsBlocked(wd *world, role string) string {
	if !slices.Contains(deciders, role) {
		return ""
	}
	if code := approverIdpRefusal(wd); code != "" {
		return code
	}
	if wd.personKeyMissing {
		return "person_key_missing"
	}
	return ""
}

// seedIdentityProvider adds an identity provider built from the contract
// example, with or without an admin client.
func (s *server) seedIdentityProvider(wd *world, id, name string, enabled, adminClient bool) {
	p := clone(s.templates["identity-providers"]).(item)
	p["id"], p["display_name"], p["enabled"] = id, name, enabled
	p["issuer"] = "https://sso.example.com/realms/" + strings.ToLower(strings.ReplaceAll(name, " ", "-"))
	if !adminClient {
		delete(p, "admin_client")
	}
	wd.seq++
	p["etag"] = fmt.Sprintf(`"i%d"`, wd.seq)
	wd.colls["identity-providers"].items = append(wd.colls["identity-providers"].items, p)
}
