# ADR-0072: The sign-in that sets up a second factor counts as a second factor

- **Status:** accepted
- **Date:** 2026-12-04
- **Workstream:** WS2 (identity), with WS0 (test realm, `make dev`) and WS12 (chart and installer realms)
- **Issue:** #169 (release blocker of v0.1.0, #155)

## Context

ADR-0065 noted that a first sign-in that registers a security key reports `amr: ["pwd"]`, and answered it
with the `second_factor_required` denial and a button for a fresh sign-in. On a fresh single-node install of
v0.1.0-rc.2 that is the first thing every new user sees: the sign-in that sets up TOTP or a security key is
followed at once by "Your sign-in did not use a second factor" on the first application with an `mfa` rule.

The cause is in Keycloak, not in ZeroRay. Keycloak's AMR protocol mapper (`oidc-amr-mapper`) reports the
`default.reference.value` of every authenticator execution that **completed** in the login. In the realms that
ZeroRay ships, a login that used no second factor runs the setup subflow (*zeroray browser second factor
setup*). Its REQUIRED authenticator (`webauthn-authenticator` or `auth-otp-form`) is not configured for the user,
so Keycloak marks it `SETUP_REQUIRED` and adds the required action (`webauthn-register` or `CONFIGURE_TOTP`)
instead of running it. The required action registers the key, or accepts a code from the new authenticator,
after the flow has finished; required actions never add to `amr`. The token therefore says `["pwd"]`, although
the user has just proved possession of the new factor.

The specification does not say whether such a sign-in counts. The options were:

- (a) **Automatic forced re-authentication** (ADR-0065 variant a): the control plane or the data plane sends the
  browser back to the provider with `prompt=login`. It needs a contract change (IF-2, IF-6), and the user types
  the password a second time right after the setup.
- (b) **Count the setup sign-in in the realm.** The realm records the factor's `amr` value for the login that
  set it up, so the token carries it.
- (c) **Treat a login without a second factor as one with it in the control plane** when it "looks like" a setup.
  Nothing in the ID token tells a setup apart from a plain password login, so this would weaken the `mfa` rule.

## Decision

Variant (b), in every realm configuration that ZeroRay ships:

1. After the factor's authenticator in each setup subflow (*zeroray second factor setup default* and
   *zeroray second factor setup alternative*), a REQUIRED `allow-access-authenticator` step carries an
   authenticator configuration with the factor's reference value: `amr setup default` and
   `amr setup alternative` (`hwk` for the security key, `otp` for TOTP, maximum age the SSO session's maximum
   lifespan as for the other reference values). *Allow access* always succeeds, so Keycloak records it as a
   completed execution and the AMR mapper reports the value.
2. The step runs only inside the setup subflow, that is only when the login used no second factor
   (`conditional-credential`, `no second factor used`) and the user has none to use (a user with a factor goes
   through *zeroray browser otp* and must pass it). Keycloak issues the authorization code only after the
   pending required action has succeeded: the key is registered, or a valid code from the new authenticator is
   entered. A wrong code keeps the user on the setup page, and a new login of that user runs the setup
   subflow again. A `kc_action` parameter cannot skip it either: Keycloak enforces (offers no cancel for) a
   requested action that is also pending for the login.
3. The same pieces are in the chart's realm (`zeroray.kc.withSecondFactor`, `zeroray.kc.withAMR`), the
   realm scripts (`deploy/single-node/install.sh`, `deploy/kubernetes/keycloak-realm-setup.sh`,
   `test/fixtures/dev/dev.sh`, which also bring realms of earlier versions in line) and the test realm
   (`test/fixtures/keycloak/realm-zeroray-dev.json.tmpl`, whose TOTP-only setup subflow has the same aliases, so
   the chart and the scripts reuse it).

ZeroRay's control plane and policy engine do not change: they keep reading `amr` as the provider sends it.

## Consequences

- A new user's first sign-in opens applications whose `mfa` rule lists the factor just set up. ADR-0065's
  denial and fresh sign-in remain for the cases that still have no second factor in `amr`, such as an SSO
  session of the provider from a login without one.
- Security is unchanged. A login reaches the setup subflow only for an account without a second factor, and
  for such an account the password already allows setting one up; the token is issued only after the new factor
  has been proved. A login without a real second factor still reports no `hwk` or `otp` and is still denied.
- A provider other than the shipped Keycloak realms (Entra ID, an operator's own Keycloak realm with
  `keycloak.bundled.secondFactor=realm`) reports what it reports; an operator's own realm can add the same step.
- The Keycloak integration test of the control plane (`TestKeycloakEndToEnd`) runs a real setup login against
  the test realm and requires `amr` `["pwd","otp"]`, and that a wrong setup code does not complete the login.
