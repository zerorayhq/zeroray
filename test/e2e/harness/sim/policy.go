package sim

import (
	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/policy/useragent"
)

// simAMR is the amr claim of every simulated login: password and TOTP, as
// the harness logs in (harness.Login).
var simAMR = []string{"pwd", "otp"}

// authorize decides and audits like the control plane's Authorize (flow A
// step 6, FR-AUD-01). It returns the deny reason or "". Callers hold s.mu.
func (s *System) authorize(sess *session, app *adminapi.Application, rc *edgev1.RequestContext) string {
	reason := s.decide(sess, app, rc)
	target := map[string]any{"type": "application", "id": app.Id.String(), "name": app.Slug}
	if reason != "" {
		s.appendAudit(adminapi.AuditEventClassAccess, "deny", "failure", sess, target, map[string]any{"reason": reason})
	} else {
		s.appendAudit(adminapi.AuditEventClassAccess, "allow", "success", sess, target, map[string]any{"policy_id": app.PolicyId.String()})
	}
	return reason
}

// decide evaluates the application's policy for the session: default deny
// (FR-POL-01) with user, group, browser and mfa rules and all/any/not nodes
// (FR-POL-02, FR-POL-03, FR-IDN-04). rc is the request context the edge sent
// (client address and user agent); the browser rule reads its user agent.
func (s *System) decide(sess *session, app *adminapi.Application, rc *edgev1.RequestContext) string {
	if !app.Enabled {
		return "application_disabled"
	}
	if app.PolicyId == nil {
		return "no_policy"
	}
	p := s.policies[*app.PolicyId]
	if p == nil || !p.Enabled {
		return "policy_invalid"
	}
	ua := useragent.Parse(rc.GetUserAgent(), rc.GetClientHints())
	if s.eval(p.Document.Root, sess.user, ua, false, true) {
		return ""
	}
	// Counterfactual of api/spec/policy-evaluation.md section 4.2: when
	// taking every positive mfa rule as true would allow, only the second
	// factor is missing (FR-IDN-04, ADR-0065).
	if s.eval(p.Document.Root, sess.user, ua, true, true) {
		return "second_factor_required"
	}
	return "policy_denied"
}

// eval evaluates node. With flipMFA set, an mfa rule under positive polarity
// (an even number of enclosing not nodes) counts as true.
func (s *System) eval(node map[string]any, u *user, ua useragent.Result, flipMFA, positive bool) bool {
	if all, ok := node["all"].([]any); ok {
		for _, n := range all {
			if m, ok := n.(map[string]any); !ok || !s.eval(m, u, ua, flipMFA, positive) {
				return false
			}
		}
		return len(all) > 0
	}
	if anyOf, ok := node["any"].([]any); ok {
		for _, n := range anyOf {
			if m, ok := n.(map[string]any); ok && s.eval(m, u, ua, flipMFA, positive) {
				return true
			}
		}
		return false
	}
	if not, ok := node["not"].(map[string]any); ok {
		return !s.eval(not, u, ua, flipMFA, !positive)
	}
	in, _ := node["in"].([]any)
	switch node["rule"] {
	case "browser":
		for _, v := range in {
			if ua.Browser != nil && v == ua.Browser.Family {
				return true
			}
		}
		return false
	case "mfa":
		// The simulation reads the constant simAMR, not the session, and
		// ignores acr: simulated runs are not evidence for FR-IDN-04. Only
		// the live run against an identity provider that sends amr counts
		// (docs/security/threat-model.md, finding F7).
		if flipMFA && positive {
			return true
		}
		methods, _ := node["methods"].([]any)
		for _, v := range methods {
			for _, m := range simAMR {
				if v == m {
					return true
				}
			}
		}
		return false
	}
	if node["idp"] != s.idpID.String() {
		return false
	}
	switch node["rule"] {
	case "user":
		for _, v := range in {
			if v == u.subject {
				return true
			}
		}
	case "group":
		for _, v := range in {
			for _, g := range u.groups {
				if v == g {
					return true
				}
			}
		}
	}
	return false // unknown rules deny
}
