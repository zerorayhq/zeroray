package server

import (
	"fmt"
	"net/http"
	"time"

	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
)

// Time-limited access requests (FR-POL-09, priority L, ADR-0069) in the
// IF-6 fake: two requestable applications, and per session a history with
// an approved request whose grant is active (the Wiki tile shows its end),
// a rejected and an expired request, and a pending request that an approver
// decides while the user tries to cancel it (409 request_not_pending).
//
// Scenarios: "policy-changed" lowers the server-side maximum of the finance
// ledger below the advertised one (422 duration_out_of_range);
// "no-requestable" offers nothing.

const (
	appLedger   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a78"
	appDBHost   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a79"
	appExpenses = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7a"

	requestApproved = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e01"
	requestRace     = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e02"
	requestRejected = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e03"
	requestExpired  = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e04"
	newRequestIDFmt = "0193b1c0-4a2e-7c11-8f3d-%012d"

	wikiAccessUntil = "2026-12-03T10:12:00Z"
)

func requestableApps(scenario string) []map[string]any {
	if scenario == "no-requestable" {
		return []map[string]any{}
	}
	return []map[string]any{
		{"id": appLedger, "name": "Finance ledger", "description": "General ledger, month-end close", "kind": "http", "min_duration_seconds": 900, "max_duration_seconds": 28800},
		{"id": appDBHost, "name": "Production database host", "description": "", "kind": "remote", "protocol": "ssh", "min_duration_seconds": 900, "max_duration_seconds": 14400},
	}
}

func seedRequests() []map[string]any {
	return []map[string]any{
		{"id": requestRace, "application_id": appExpenses, "application_name": "Expense reports", "status": "pending", "duration_seconds": 3600,
			"justification": "Approve the travel expenses of my team.", "created_at": "2026-12-03T09:00:00Z", "decision_deadline": "2026-12-04T09:00:00Z",
			"decided_at": nil, "decision_comment": nil, "grant": nil},
		{"id": requestApproved, "application_id": appWiki, "application_name": "Wiki", "status": "approved", "duration_seconds": 7200,
			"justification": "Update the on-call runbook (ticket OPS-118).", "created_at": "2026-12-03T08:00:00Z", "decision_deadline": "2026-12-04T08:00:00Z",
			"decided_at": "2026-12-03T08:12:00Z", "decision_comment": "Approved for two hours; ask again if you need more time.",
			"grant": map[string]any{"not_before": "2026-12-03T08:12:00Z", "not_after": wikiAccessUntil, "status": "active", "revoked_at": nil}},
		{"id": requestRejected, "application_id": appPayroll, "application_name": "Payroll", "status": "rejected", "duration_seconds": 28800,
			"justification": "Look around.", "created_at": "2026-11-28T09:00:00Z", "decision_deadline": "2026-11-29T09:00:00Z",
			"decided_at": "2026-11-28T09:30:00Z", "decision_comment": "Please name the ticket you are working on.", "grant": nil},
		{"id": requestExpired, "application_id": appFinance, "application_name": "Finance", "status": "expired", "duration_seconds": 900,
			"justification": "Check one invoice.", "created_at": "2026-11-20T09:00:00Z", "decision_deadline": "2026-11-21T09:00:00Z",
			"decided_at": "2026-11-21T09:00:00Z", "decision_comment": nil, "grant": nil},
	}
}

// requestsOf returns the session's requests, seeding them on first use.
// st.mu is held.
func requestsOf(s *session) []map[string]any {
	if s.requests == nil {
		s.requests = seedRequests()
	}
	return s.requests
}

func programAccessRequests(fake *fakes.REST, st *state,
	problem func(status int, code, title string, extra map[string]any, header ...string) fakes.RESTResponse,
	sessionOf func(r *fakes.RESTRequest) (string, *session),
) {
	var next int64
	fake.On("listRequestableApplications", func(r *fakes.RESTRequest) fakes.RESTResponse {
		_, s := sessionOf(r)
		if s == nil {
			return problem(401, "unauthenticated", "Login required", nil)
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		pending := map[string]bool{}
		for _, req := range requestsOf(s) {
			if req["status"] == "pending" {
				pending[req["application_id"].(string)] = true
			}
		}
		items := []map[string]any{}
		for _, a := range requestableApps(s.scenario) {
			if !pending[a["id"].(string)] {
				items = append(items, a)
			}
		}
		return fakes.RESTResponse{Status: 200, Body: map[string]any{"items": items}}
	})
	fake.On("listAccessRequests", func(r *fakes.RESTRequest) fakes.RESTResponse {
		_, s := sessionOf(r)
		if s == nil {
			return problem(401, "unauthenticated", "Login required", nil)
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		return fakes.RESTResponse{Status: 200, Body: map[string]any{"items": requestsOf(s)}}
	})
	fake.On("createAccessRequest", func(r *fakes.RESTRequest) fakes.RESTResponse {
		id, s := sessionOf(r)
		if s == nil {
			return problem(401, "unauthenticated", "Login required", nil)
		}
		if r.Header.Get("X-Zeroray-Csrf") != "csrf-"+id {
			return problem(403, "csrf_token_invalid", "CSRF token invalid", nil)
		}
		var body struct {
			ApplicationID   string `json:"application_id"`
			DurationSeconds int    `json:"duration_seconds"`
			Justification   string `json:"justification"`
		}
		if err := r.Decode(&body); err != nil {
			return problem(400, "invalid_body", "Bad request", nil)
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		// The refusal order of ADR-0069 decision 4 after validation.
		var app map[string]any
		for _, a := range requestableApps(s.scenario) {
			if a["id"] == body.ApplicationID {
				app = a
			}
		}
		if app == nil {
			return problem(404, "not_found", "Not found", nil)
		}
		for _, req := range requestsOf(s) {
			if req["application_id"] == body.ApplicationID && req["status"] == "pending" {
				return problem(409, "request_pending", "Request already pending", nil)
			}
		}
		limit := app["max_duration_seconds"].(int)
		if s.scenario == "policy-changed" && body.ApplicationID == appLedger {
			limit = 14400
		}
		if body.DurationSeconds < 900 || body.DurationSeconds%60 != 0 || body.DurationSeconds > limit {
			return problem(422, "duration_out_of_range", "Duration out of range", nil)
		}
		next++
		now := time.Now().UTC().Truncate(time.Second)
		req := map[string]any{"id": fmt.Sprintf(newRequestIDFmt, next), "application_id": body.ApplicationID, "application_name": app["name"],
			"status": "pending", "duration_seconds": body.DurationSeconds, "justification": body.Justification,
			"created_at": now.Format(time.RFC3339), "decision_deadline": now.Add(24 * time.Hour).Format(time.RFC3339),
			"decided_at": nil, "decision_comment": nil, "grant": nil}
		s.requests = append([]map[string]any{req}, requestsOf(s)...)
		return fakes.RESTResponse{Status: http.StatusCreated, Body: req}
	})
	fake.On("cancelAccessRequest", func(r *fakes.RESTRequest) fakes.RESTResponse {
		id, s := sessionOf(r)
		if s == nil {
			return problem(401, "unauthenticated", "Login required", nil)
		}
		if r.Header.Get("X-Zeroray-Csrf") != "csrf-"+id {
			return problem(403, "csrf_token_invalid", "CSRF token invalid", nil)
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		for _, req := range requestsOf(s) {
			if req["id"] != r.PathParams["id"] {
				continue
			}
			if req["status"] != "pending" {
				return problem(409, "request_not_pending", "Request not pending", nil)
			}
			now := time.Now().UTC().Truncate(time.Second)
			if req["id"] == requestRace {
				// An approver decided the request a moment earlier.
				req["status"], req["decided_at"], req["decision_comment"] = "approved", now.Format(time.RFC3339), "Approved."
				req["grant"] = map[string]any{"not_before": now.Format(time.RFC3339), "not_after": now.Add(time.Hour).Format(time.RFC3339), "status": "active", "revoked_at": nil}
				return problem(409, "request_not_pending", "Request not pending", nil)
			}
			req["status"], req["decided_at"] = "cancelled", now.Format(time.RFC3339)
			return fakes.RESTResponse{Status: 200, Body: req}
		}
		return problem(404, "not_found", "Not found", nil)
	})
}
