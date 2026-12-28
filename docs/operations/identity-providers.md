# Identity providers: Keycloak and Microsoft Entra ID

Sources: specification sections 4.3 (flow A) and 5.2, FR-IDN-01 to FR-IDN-06, IF-1 identity providers,
ADR-0018, the bundled realm fixture `test/fixtures/keycloak/realm-zeroray-dev.json.tmpl`.

ZeroRay signs users in with OpenID Connect (authorization code flow with PKCE, `state` and `nonce`). It stores
no passwords. Users and groups are kept as shadow records keyed by provider and subject or group ID, so policies
can name them before the first login.

## What every provider needs

| Item | Value |
| --- | --- |
| Client type | Confidential web client, authorization code flow, PKCE with `S256` |
| Redirect URI | `https://portal.<base-domain>/api/portal/v1/auth/callback` |
| Post-logout redirect URI | `https://portal.<base-domain>/logged-out` (the portal's signed-out page, which does not sign in again) |
| Scopes | `openid profile email` (the default) |
| Groups | A `groups` claim in the ID token (claim name configurable) |
| Network | The control plane reaches the issuer's discovery document and token endpoint over TCP 443 (`controlplane.networkPolicy.externalEgressPorts`) |

Register the provider with the Admin API (System Administrator) or in the admin UI under identity providers.
Read the client secret from a file so it stays out of shell history:

```sh
jq -n --arg secret "$(cat client-secret.txt)" '{
  display_name: "Company login", type: "keycloak",
  issuer: "https://sso.example.com/realms/company",
  client_id: "zeroray", client_secret: $secret,
  email_domains: ["example.com"]
}' | curl -sS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d @- "$ADMIN/identity-providers"
```

The secret is stored sealed and never returned (`client_secret_set: true`). `email_domains` drives home realm
discovery (FR-IDN-02): a user who enters an address of that domain goes straight to this provider. Without it,
the login page lists every enabled provider by `display_name`.

Claim mapping defaults: `preferred_username` for the user name, `email`, `name` for the display name, and
`groups` for the groups. Change them with `claims` if your provider uses other names.

## Admin login through the provider

Administrators sign in to the admin UI through an identity provider too (section 5.2, ADR-0044). That needs a
second client at the provider, separate from the portal client, and two settings in ZeroRay:

1. The admin origin in the chart, `controlplane.identity.adminURL` (for example `https://admin.example.com`, an
   origin without a path). Without it, admin login through OIDC is off; API tokens and the break-glass token keep
   working.
2. At the provider, a confidential client (for example `zeroray-admin`) with the same settings as the portal client
   and the redirect URI `<adminURL>/api/admin/v1/auth/callback`. It needs no post-logout redirect URI: admin
   logout returns to the provider's own signed-out page. The groups claim and, for Keycloak, the person identifier
   (step 5 below) must be configured on this client as well.
3. In ZeroRay, add the client to the provider (`admin_client` with `client_id` and `client_secret`, or *Admin
   client ID* and *Admin client secret* in the provider form) and map provider groups to administrator roles:

   ```sh
   curl -sS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"idp_id":"<provider ID>","group_id":"zeroray-admins","role":"System Administrator"}' \
     "$ADMIN/admin-role-mappings"
   ```

   `role` is `System Administrator`, `Policy Administrator`, `Auditor` or `Access Approver`. A user whose groups
   map to no role is refused after the sign-in ([admin guide, section 6](../manuals/admin-guide.md#6-administrator-role-mappings-and-api-tokens)).

## Several providers and access request approvals

Administrators approve and reject access requests only when they signed in through the **approver identity
provider** (ADR-0069 decision 5, amendment #147). While the setting is not set, that is the only enabled provider
with an `admin_client`. As soon as a second enabled provider gets an `admin_client`, nobody can approve or reject
until a System Administrator chooses one (`PATCH $ADMIN/settings` with
`{"policy": {"access_approver_idp_id": "<provider ID>"}}`, or *System > Settings*, *Approver identity provider*).
Set it whenever you register more than one provider. Disabling the chosen provider is allowed and stops all
decisions until it is enabled again or another is chosen; deleting it is refused with 409 `in_use` while the
setting names it. Details: [admin guide, section 22](../manuals/admin-guide.md#approver-identity-provider).

## Keycloak

1. In the realm, create a client `zeroray`: client authentication on, standard flow on, direct access
   grants off, PKCE method `S256` (*Advanced > Proof Key for Code Exchange Code Challenge Method*), the redirect
   URI above as "Valid redirect URIs", and the post-logout
   redirect URI above (or the pattern `https://portal.<base-domain>/*`) as "Valid post logout redirect URIs".
   Without it, Keycloak refuses the logout redirect with "Invalid redirect uri".
2. Add a **Group Membership** mapper to the client (or a dedicated client scope) with claim name `groups`,
   "Full group path" off, and "Add to ID token" on. Policies then refer to groups by name, for example
   `engineering`.
3. For MFA rules (FR-IDN-04), the ID token must carry `amr`. Keycloak needs an **Authentication Method
   Reference (AMR)** mapper on the client, and the authenticators in the browser flow need reference values
   (`pwd` for the password form, `otp` for the OTP form). The chart's bundled realm shows a working setup
   (`keycloak.bundled.amr.enabled`, described in the chart README). A TOTP login then yields
   `amr: ["pwd","otp"]`. A login that only enrolls a factor through a required action (`CONFIGURE_TOTP`,
   `webauthn-register`) yields `["pwd"]`: Keycloak reports only authenticators that completed, and a required
   action adds nothing. A policy requiring `otp` then denies the user's first session. The realms ZeroRay ships
   avoid this (ADR-0072): the browser flow runs a setup subflow for a login that used no second factor, with
   the factor's authenticator REQUIRED (which adds the required action) followed by a REQUIRED *Allow access*
   step whose authenticator config sets `default.reference.value` to the factor (`otp` or `hwk`) and
   `default.reference.maxAge` to the SSO session maximum. Keycloak issues the code only after the required
   action succeeded, so that login reports the factor. In your own realm, add *Allow access* only in that
   position: inside a subflow that runs only when no second factor was used (condition *Condition -
   credential*, credentials `otp` and `webauthn` not included) and directly after the factor's REQUIRED
   authenticator. Anywhere else it would report a factor that was never used.
4. Register the provider with `type: "keycloak"` and `issuer` set to the realm URL
   (`https://<keycloak>/realms/<realm>`). The issuer must be the exact URL that browsers see. If the control
   plane reaches Keycloak under another name, as in the k3d profile, make that name resolve inside the
   cluster rather than changing the issuer.

5. **Person identifier for access requests** (ADR-0069). Approvers sign in through the admin client, users
   through the portal client, and nobody may decide their own request. ZeroRay recognises the same person by the
   claim in `person_id_claim` (default `sub`). `sub` is right only while neither client has a *Pairwise subject
   identifier* mapper. With pairwise subjects, add a mapper to both clients that writes the same stable value
   into the ID token (for example a *User Property* mapper for `id` into a claim `zeroray_person`, "Add to ID
   token" on) and set `person_id_claim` to that claim name (`PATCH $ADMIN/identity-providers/{id}` or the
   provider form, *Person identifier claim*). A user whose ID token lacks the claim still signs in, but cannot
   request access, and an administrator without it cannot approve or reject. Changing the claim clears the stored
   identifiers of the provider's users until their next claim refresh or login.

The bundled Keycloak of the chart (`keycloak.bundled.enabled`) is a test dependency with a seeded realm and a
second factor enforced: a security key (WebAuthn, `amr` `hwk`) by default and TOTP (`otp`) as the alternative
(`keycloak.bundled.secondFactor`, chart README). Use your own Keycloak in production.

## Microsoft Entra ID

1. In the Entra admin center, register an application (single tenant) for the portal. Add a **Web** platform with
   the redirect URI above and the front-channel logout URL `https://portal.<base-domain>/`. Add the post-logout
   redirect URI `https://portal.<base-domain>/logged-out` as a second redirect URI of the same Web platform: Entra
   accepts a `post_logout_redirect_uri` only when it is one of the registered redirect URIs, and otherwise stays
   on its own signed-out page. For admin login, register a second application with the admin redirect URI
   (section "Admin login through the provider") and the same token configuration and permissions.
2. Create a client secret and note its expiry. ZeroRay does not warn before an IdP client secret expires,
   so put the date in your calendar.
3. Under **Token configuration**, add the groups claim: "Security groups", emitted in the ID token as Group ID.
   Entra puts group object IDs (GUIDs) in the token, so policies refer to Entra groups by object ID. Add two
   optional claims to the ID token as well: `amr`, which MFA rules need (below), and `login_hint`, so that
   signing out does not ask which account to use (ADR-0062). If the portal does not list `amr`, add
   `{"name": "amr"}` to the existing `idToken` list in the app **Manifest**, which then reads
   `"optionalClaims": {"idToken": [{"name": "groups"}, {"name": "amr"}, {"name": "login_hint"}]}`.
4. API permissions: `openid`, `profile`, `email` and `offline_access` (delegated), and `User.Read` and
   `GroupMember.Read.All` (delegated, Microsoft Graph) for group overage (below). Grant admin consent. Do not
   remove `User.Read`, which Entra adds to a new registration by default: `GroupMember.Read.All` alone is not
   enough to read the signed-in user's groups.
5. Register the provider with `type: "entra"`, `issuer` `https://login.microsoftonline.com/<tenant id>/v2.0`, and
   `entra.tenant_id` set to the tenant ID, and `scopes` `["openid","profile","email","offline_access"]`, so that
   Entra issues the refresh token that the claim refresh every 15 minutes needs (section 5.2). The Microsoft Graph
   permissions need no scope here: the consent of step 4 is enough.

**Person identifier.** Entra ID issues a different `sub` for each app registration, so ZeroRay identifies a
person for access requests by `tid` and `oid` from the ID token (ADR-0069). Keep `profile` in the scopes: ZeroRay
refuses to save an Entra ID provider without it, because the ID token would lack `oid`. `person_id_claim` is
Keycloak only and is refused for Entra ID.

**Group overage.** If a user is in more groups than fit into the token (about 200 for the ID token), Entra
sends a reference to Microsoft Graph instead of the groups. ZeroRay then reads the user's groups, nested ones
included, from Microsoft Graph (`GET /v1.0/me/transitiveMemberOf`) with the access token of the same login, at
login and at every claim refresh (section 5.2, FR-IDN-03). For this:

- add the delegated Microsoft Graph permissions `User.Read` and `GroupMember.Read.All` to the app registration
  and grant admin consent (step 4); without `User.Read`, Graph answers 403 and such a user cannot sign in;
- let the control plane reach `graph.microsoft.com` on TCP 443.

If Microsoft Graph cannot be reached or refuses the call, the login fails (audited with its reason); a claim
refresh keeps the previous groups and tries again every minute, and the session ends when no refresh has
succeeded for 30 minutes. Resolution is on by default (`entra.resolve_group_overage`, *Resolve group overage*
in the provider form). With it off, ZeroRay logs a warning and the user has no groups, so group rules deny
them. Limiting the claim to the groups assigned to the application ("Groups assigned to the application" in
token configuration) keeps most users under the limit and saves the Graph call.

**MFA.** Entra leaves `amr` out of the ID token unless the app registration requests it as an optional claim
(step 3); without it, every MFA rule that checks `amr` denies. With it, `amr` carries `pwd` for a password and
`mfa` once the user completed a second factor; values for the method, such as `totp` or `fido`, can come on
top. Entra asks for the second factor when Conditional Access, the security defaults or the per-user setting
require it. Write MFA rules with the values your tenant sends: check a test session with `GET
$ADMIN/sessions/{id}`, which shows the session's `amr`. For most tenants that is `mfa`: the values that the
admin UI fills in by default, `otp` and `hwk`, do not match it.

**Blocked users and group changes.** ZeroRay learns about them at the next claim refresh, so a user who is
blocked in Entra ID or removed from a group can keep access for up to 15 minutes, or up to 30 minutes while
Entra ID or Microsoft Graph cannot be reached. This needs the refresh token of `offline_access` (step 5);
without it, access lasts until the session ends. Terminate the user's sessions in the admin UI to cut it at
once.

## Check a provider

1. `GET $ADMIN/identity-providers` shows it `enabled`.
2. Log in at `https://portal.<base-domain>/`. The audit log has an `auth` / `login` event with the provider, and
   `GET $ADMIN/sessions?user_id=<user id>` shows the session with its `amr`. The `auth` / `refresh`
   event of the next claim refresh carries the number of groups (`groups_count`).
3. A failed login is audited with its reason (`auth` / `login` with outcome `failure`). The browser only sees a
   generic error. When the provider's ID token was already verified and comes from the configured tenant
   (reasons `reauthentication_failed`, `group_resolution_failed`, `no_admin_role`), the event names the user:
   `actor.name` is the email or user name, `actor.id` the user ID if the user has signed in before through the
   same client (Entra ID subjects differ per app registration; otherwise `unknown`), and `details.subject` the
   provider's subject. A token from a foreign tenant (`tenant_mismatch`) names nobody, since that tenant chooses
   its names. Failure events therefore hold personal data for the audit retention period, as success events do. When Microsoft Graph refuses the group query, the control plane log
   line `identity: login failed` carries Graph's error code, for example
   `Microsoft Graph answered 403 (error code Authorization_RequestDenied)`.

## Status

- Microsoft Graph group resolution on overage is implemented and tested against a recorded Entra ID fixture
  (`internal/controlplane/identity` `TestEntraGroupOverage`); no live Entra ID tenant runs in CI.
  The test against a real tenant is a [manual protocol](../testing/manual-protocols.md).
- Admin login through the identity provider (`admin_client`) and IdP group to role mappings
  (`/admin-role-mappings`, admin guide section 6) are on `main` (`TestAdminOIDCLogin`, `TestAdminRoleMappings`;
  tour feature `admin-roles.role-mappings`).
- Claims are refreshed every 15 minutes with the session's refresh token (section 5.2). A provider that issues
  no refresh token leaves the session's groups as they were at login until it ends, so group changes and
  disabled accounts take effect only at the next login. Keycloak issues refresh tokens by default. Entra ID
  issues them only with the `offline_access` scope, so add it to `scopes` for Entra providers.
