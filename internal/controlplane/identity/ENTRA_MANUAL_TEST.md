# Manual test protocol: Microsoft Entra ID

Covers the WS2 criterion "a manual test protocol against a real Entra tenant is documented" (FR-IDN-01
Entra ID part, FR-IDN-03 group overage, FR-IDN-04 MFA claims, FR-ADM-02 admin login). The automated
counterpart is `TestEntraGroupOverage` and `TestEntraTenantCheck` with the synthetic fixture in
`testdata/entra/`. Run this protocol before a release and after changes to `entra.go`, `login.go`,
`refresh.go` or `oidc.go`. Record the date, tenant (by alias, never its ID in shared notes), ZeroRay
commit and the result of each step.

## Prerequisites

- A test tenant you control, with two test users: `user-small` (member of 2 groups) and `user-large`
  (member of more than 200 groups, so that the ID token reports group overage; nested groups count).
- Conditional Access policy or per-user setting that requires MFA for `user-small`.
- An ZeroRay deployment with a public portal URL and `identity.admin_url` set.

## 1. App registrations

1. Portal app: platform Web, redirect URI `https://portal.<base_domain>/api/portal/v1/auth/callback`
   (exact match). Create a client secret (shortest practical lifetime).
2. Token configuration: add the optional claim `groups` (Security groups, emit as group IDs) to the ID
   token. Add `email` and `preferred_username`.
3. API permissions (delegated): `openid`, `profile`, `email`, `offline_access`, `User.Read`,
   `GroupMember.Read.All`; grant admin consent. `GroupMember.Read.All` is what the overage lookup
   (`GET /v1.0/me/transitiveMemberOf/microsoft.graph.group`) needs.
4. Admin app (optional, for admin login): a second registration with redirect URI
   `<admin_url>/api/admin/v1/auth/callback`, same claims and permissions.

## 2. Identity provider in ZeroRay

Create it through the Admin API or admin UI: type `entra`, issuer
`https://login.microsoftonline.com/<tenant-id>/v2.0`, `entra.tenant_id` = tenant ID,
`entra.resolve_group_overage` = true, scopes `openid profile email offline_access
https://graph.microsoft.com/GroupMember.Read.All`, claims mapping `groups` = `groups`, `username` =
`preferred_username`. Add the admin client if step 1.4 was done.

## 3. Steps and expected results

| # | Step | Expected |
| --- | --- | --- |
| 1 | Log in to the portal as `user-small`. | Login succeeds after MFA. `GET /sessions` lists the session; the user's two groups appear as shadow groups with Entra object IDs. |
| 2 | Inspect the session through the Admin API. | `amr` contains `mfa` (or `acr` reflects the authentication context), so a policy requiring MFA (WS3) matches. |
| 3 | Log in as `user-large`. | Login succeeds. The control plane log shows no overage warning; the user has all transitive groups (compare the count with the Entra portal). |
| 4 | In Entra, remove `user-large` from one group; wait one refresh interval (15 minutes by default). | The group disappears from the user; an `auth.refresh` event has `groups_changed: true`; the user's grants are revoked. |
| 5 | Disable `user-small` in Entra; wait one refresh interval. | The refresh is rejected, the session ends with reason `refresh_failed`, a revocation is emitted. |
| 6 | Revoke `GroupMember.Read.All` consent; log in as `user-large`. | Login fails (`auth.login` failure with reason `group_resolution_failed`); no session is created. Restore consent afterwards. |
| 7 | Try a login with a token from another tenant (set `entra.tenant_id` to a different tenant temporarily). | Login fails with reason `tenant_mismatch`. |
| 8 | Log out from the portal. | Session ends with reason `logout`; the browser is sent to the Entra end-session endpoint. |
| 9 | Admin login through the admin app as a user in a group mapped to `Auditor`. | Admin UI opens with the Auditor role only; a user in no mapped group gets 403. |
| 10 | Scan the control plane logs of the run for the client secret, `eyJ` (JWTs) and refresh tokens. | No match. |
| 11 | (Priority L, ADR-0069.) Log in to the portal and, with the same Entra user, to the admin UI through the admin app; then read `SELECT subject, person_key FROM users WHERE idp_id = '<idp-id>'`. | Two rows with different `subject` values (pairwise per app registration) and the same `person_key`, `<tenant-id>/<object-id of the user>`. |
| 12 | (Priority L, ADR-0069.) `PATCH` the provider with `scopes` without `profile`. | 422, the problem names `/scopes`; the provider is unchanged. |

## 4. Clean up

Delete the client secrets, remove the test users' sessions (`POST /sessions/{id}:terminate`) and, if the
tenant is shared, the app registrations.
