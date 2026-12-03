package policy

import (
	"context"
	"fmt"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
)

// Approver identity provider rule for access request decisions (FR-ADM-05,
// ADR-0069 decision 5, amendment #147): admin users approve and reject
// only when they logged in through the provider that
// Settings.policy.access_approver_idp_id names, or, while it is unset, the
// only enabled provider with an admin_client. The rule itself is
// contracts.EffectiveApproverIdp and contracts.ApproverIdpRefusal; this
// file reads its inputs. API tokens and revocation are not subject to it.

// approverIdPDetail are the problem details of the rule's 403 codes.
var approverIdPDetail = map[string]string{
	contracts.ProblemApproverIdpNotConfigured: "No identity provider is set for approvers: several identity providers allow admin login, " +
		"or the one set for approvers is disabled, has no admin client or no longer exists. A System Administrator must choose it " +
		"before access requests can be decided.",
	contracts.ProblemApproverIdpMismatch: "Access requests can only be decided by administrators who log in through the identity provider set for approvers.",
}

// effectiveApproverIdP returns the approver identity provider, or "" when
// there is none. It reads the setting (unset without a SettingsReader) and
// every page of the identity providers (none without an IdentityReader,
// which fails closed); one page could hide a second provider that allows
// admin login.
func (s *Service) effectiveApproverIdP(ctx context.Context) (string, error) {
	configured := ""
	if s.settings != nil {
		st, err := s.settings.GetSettings(ctx)
		if err != nil {
			return "", fmt.Errorf("policy: read the approver identity provider setting: %w", err)
		}
		if id := st.Policy.AccessApproverIdpId; id != nil {
			configured = id.String()
		}
	}
	var providers []adminapi.IdentityProvider
	if s.identities != nil {
		all, err := contracts.AllIdentityProviders(ctx, s.identities)
		if err != nil {
			return "", fmt.Errorf("policy: list identity providers for the approver rule: %w", err)
		}
		providers = all
	}
	return contracts.EffectiveApproverIdp(configured, providers), nil
}

// requestDecider is the decider for access request decisions: decider
// plus the approver identity provider rule, evaluated for admin users who
// hold a deciding role (the only principals it can refuse). A failure to
// read the setting or the providers is an error, so no decision is made
// on a read failure.
func (s *Service) requestDecider(ctx context.Context) (decider, error) {
	return s.ruleDecider(ctx, false)
}

// readDecider is the decider for reads of access requests (list, get and
// the bodies of approve and reject). A failure to read the setting or the
// providers does not fail the read: it is logged and the rule fails
// closed with approver_idp_not_configured, which empties allowed_actions
// and sets decisions_blocked_reason.
func (s *Service) readDecider(ctx context.Context) (decider, error) {
	return s.ruleDecider(ctx, true)
}

func (s *Service) ruleDecider(ctx context.Context, read bool) (decider, error) {
	d, err := s.decider(ctx)
	if err != nil {
		return d, err
	}
	if d.principal.Type != adminapi.PrincipalTypeAdminUser || !d.canWrite() {
		return d, nil
	}
	effective, err := s.effectiveApproverIdP(ctx)
	if err != nil {
		if !read {
			return d, err
		}
		s.log.WarnContext(ctx, "approver identity provider rule unavailable; access request decisions shown as blocked", "err", err)
		d.approverRefusal = contracts.ProblemApproverIdpNotConfigured
		return d, nil
	}
	// The provider of the admin user's users record; without a record
	// (for example break-glass) it is empty and never matches.
	d.approverRefusal = contracts.ApproverIdpRefusal(effective, d.person.IdpID)
	return d, nil
}
