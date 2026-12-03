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

// requestDecider is the decider for access request operations: decider
// plus the approver identity provider rule, evaluated for admin users who
// hold a deciding role (the only principals it can refuse).
func (s *Service) requestDecider(ctx context.Context) (decider, error) {
	d, err := s.decider(ctx)
	if err != nil {
		return d, err
	}
	if d.principal.Type != adminapi.PrincipalTypeAdminUser || !d.canWrite() {
		return d, nil
	}
	effective, err := s.effectiveApproverIdP(ctx)
	if err != nil {
		return d, err
	}
	// The provider of the admin user's users record; without a record
	// (for example break-glass) it is empty and never matches.
	d.approverRefusal = contracts.ApproverIdpRefusal(effective, d.person.IdpID)
	return d, nil
}
