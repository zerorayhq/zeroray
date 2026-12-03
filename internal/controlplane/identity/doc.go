// Package identity is the identity and session service of the control plane
// (workstream WS2; specification sections 4.3, 5.2, 5.9, 7.1, 8.2 and 8.3).
//
// It implements:
//
//   - the Edge API AuthService (IF-2): the OpenID Connect authorization code
//     flow with PKCE, state and nonce on behalf of the data plane, ID token
//     validation, group resolution from claims, shadow users and groups, and
//     opaque sessions with idle and absolute lifetimes (FR-IDN-01, FR-IDN-03,
//     FR-IDN-04, FR-IDN-05, FR-IDN-06);
//   - claim refresh with the encrypted refresh token, which ends the session
//     when the refresh fails;
//   - the Admin API areas owned by WS2 (IF-1): identity providers, sessions,
//     API tokens, admin role mappings (FR-ADM-02) and admin authentication:
//     admin login through the provider's admin client, the local break-glass
//     account (Argon2id password plus TOTP) and logout (ADR-0044);
//   - the authentication of Admin API callers by API token, the configured
//     break-glass bootstrap token or the admin session cookie with its CSRF
//     token (AdminRequestMiddleware, section 8.3);
//   - the read and terminate interfaces of internal/contracts that other
//     workstreams use: IdentityReader, SessionReader, SessionTerminator;
//   - for time-limited access requests (priority L, FR-ADM-05, ADR-0069
//     decision 5): the Access Approver role in role mappings and API tokens,
//     the stable person identifier users.person_key (Entra ID "<tid>/<oid>",
//     Keycloak IdentityProvider.person_id_claim, default sub) written at
//     every login and claim refresh, and UserReader, NormalizeIdentifier and
//     SamePerson, which give WS3 the data and the rule for refusing a
//     decision on one's own request; and the refusal to delete the identity
//     provider that Settings.policy.access_approver_idp_id names (409
//     in_use, read through the SettingsReader), while disabling it stays
//     allowed (amendment #147).
//
// Every session end writes an IF-8 audit event and a grant revocation into a
// transactional outbox in the same database transaction; Service.Run
// delivers them to the AuditSink (WS9) and the GrantRevoker (WS3) at least
// once (ADR-0018). The data plane never receives an identity provider
// secret, token or refresh token: it sees only the opaque session token and
// the session description (section 6.2).
package identity
