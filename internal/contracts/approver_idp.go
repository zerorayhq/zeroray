package contracts

import (
	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// Approver identity provider rule for access request decisions (FR-ADM-05,
// ADR-0069 decision 5, amendment of issue #147).
//
// Admin users approve and reject access requests only when they logged in
// through one identity provider: the one named by
// Settings.policy.access_approver_idp_id, or, while that setting is unset,
// the only identity provider that is enabled and allows admin login. WS3
// applies the rule to approve, reject, allowed_actions and
// AccessRequestList.decisions_blocked_reason; API tokens and revocation are
// not subject to it.

// Problem codes of the approver identity provider rule (IF-1 approve and
// reject, 403).
const (
	ProblemApproverIdpNotConfigured = "approver_idp_not_configured"
	ProblemApproverIdpMismatch      = "approver_idp_mismatch"
)

// EffectiveApproverIdp returns the ID of the identity provider through which
// approvers must have logged in, or "" when there is none, in which case
// every decision by an admin user is refused with
// ProblemApproverIdpNotConfigured.
//
// configured is Settings.policy.access_approver_idp_id ("" when null) and
// providers are all identity providers (IdentityReader). When configured is
// set, the result is that provider while it exists and is enabled, and ""
// otherwise: the setting is never replaced implicitly, so a disabled or
// deleted approver provider fails closed. When configured is unset, the
// result is the only provider that is enabled and has an admin_client, and
// "" when there is none or more than one.
func EffectiveApproverIdp(configured string, providers []adminapi.IdentityProvider) string {
	if configured != "" {
		for _, p := range providers {
			if p.Id != nil && p.Id.String() == configured {
				if p.Enabled {
					return configured
				}
				return ""
			}
		}
		return ""
	}
	only := ""
	for _, p := range providers {
		if p.Id == nil || !p.Enabled || p.AdminClient == nil {
			continue
		}
		if only != "" {
			return ""
		}
		only = p.Id.String()
	}
	return only
}

// ApproverIdpRefusal returns the problem code that refuses a decision by an
// admin user who logged in through deciderIdpID (PersonIdentity.IdpID of the
// admin user's users record), or "" when the rule allows the decision.
// effective is the result of EffectiveApproverIdp.
func ApproverIdpRefusal(effective, deciderIdpID string) string {
	switch {
	case effective == "":
		return ProblemApproverIdpNotConfigured
	case deciderIdpID != effective:
		return ProblemApproverIdpMismatch
	}
	return ""
}
