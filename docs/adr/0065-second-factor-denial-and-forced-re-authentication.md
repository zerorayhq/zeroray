# ADR-0065: Second-factor denial and forced re-authentication

- **Status:** accepted
- **Date:** 2026-12-02
- **Workstream:** WS2 (identity), with WS3 (decision reason), WS4 (data plane), WS7 (admin dry-run label),
  WS8 (portal)
- **Issue:** #90 (contract change #100, PR #102)

## Context

FR-IDN-04 captures the `amr` and `acr` claims of the login, and `mfa` policy rules read them. When a user's
first login registers a security key as a Keycloak required action, the registration is not an
authentication, so the ID token says `amr: ["pwd"]`. The same happens when the identity provider reuses an
SSO session from a login without a second factor. A policy with an `mfa` rule then denies every application
with reason `policy_denied`, and nothing tells the user that signing in again with the key would help.

The specification does not say what ZeroRay does in that case. #90 offered two variants:

- (a) **Automatic re-authentication.** `CompleteLogin` sees a login without a second-factor `amr` value
  and sends the browser back to the identity provider with `prompt=login`, at most once per login
  transaction, driven by a per-provider setting with the accepted values. This changes the `CompleteLogin`
  result from a session to a redirect (IF-2, IF-6) and needs a per-provider setting (IF-1).
- (b) **Explained denial with a fresh login on request.** The policy engine reports that the denial came
  only from second-factor rules, and the portal offers a button that starts a new identity provider login.
  This needs only additive contract changes.

## Decision

Variant (b), with the additive contract change #100 (merged as PR #102):

1. **Deny reason.** The policy engine produces `second_factor_required` exactly by
   `api/spec/policy-evaluation.md` section 4.2: on the expanded tree, every `mfa` occurrence with positive
   polarity whose value is false is taken as true, all non-webhook rules are computed whether or not
   short-circuiting skipped them, and webhooks keep the value the decision used; the reason applies when at
   least one rule was flipped and the counterfactual root is not false. No webhook call is started for the
   check. The value goes to the Edge API (`DENY_REASON_SECOND_FACTOR_REQUIRED`), the IF-8 access event and the
   admin dry-run.
2. **Denied page.** The data plane passes the reason through to the denied page and the Portal API. The
   portal's denied page shows "Your sign-in did not use a second factor. Sign in again with your security key
   or one-time code." with a button that opens `/auth/start?prompt=login` and returns to the application's
   launch page.
3. **Forced login.** `/auth/start?prompt=login` starts an identity provider login even with a portal
   session. The control plane adds the OIDC parameters `prompt=login` and `max_age=0`, stores the flag with the
   login transaction (`login_transactions.prompt_login`, migration 0025) and uses the transaction's
   `created_at` as its start time.
4. **Proof of a new login.** For such a transaction `CompleteLogin` requires the ID token's `auth_time` to be
   no earlier than the start time minus 30 seconds. A missing or older `auth_time` fails with
   `FAILED_PRECONDITION`: no session is created, the previous session stays, an `auth` `login` failure with
   reason `reauthentication_failed` is audited, and the data plane shows the portal error page
   `reauthentication_failed`. A provider that ignores both parameters therefore cannot loop the browser.
5. **Replacing the session.** The data plane sends the browser's portal session cookie as
   `previous_session_token`. Only after the new session is committed does the control plane end that session
   with logout semantics (application sessions end, `logout` revocations, `auth` `logout` event). A failure
   there is logged and does not undo the login.

The automatic variant (a) stays a possible follow-up. It would reuse the forced-login machinery of items 3
to 5, and needs its own contract change.

## Consequences

- Users get an explanation and a one-click fix instead of a silent denial. The extra click is the cost of
  not changing the `CompleteLogin` result.
- On an application host the denied page cannot start `/auth/start?prompt=login` itself. A return to an
  application host needs the handoff binding, which only the data plane knows (ADR-0043), and IF-6 has no
  reserved path that starts a login. The application-host page shows the message, and its button leads to
  the portal. There, launching the application again shows the portal's denied page with the sign-in
  button. Closing this gap needs an IF-6 change, for example a reserved `/.zeroray/login?prompt=login`.
- The shared suite in `api/spec/testdata/policy-evaluation.json` still records `policy_denied` for the
  cases section 4.2 refines (`mfa_method_absent`, `mfa_no_claims` and also
  `spec_example_outside_office_without_mfa`). Until a contract-change issue updates the suite and its oracle
  in `api/spec_policy_test.go`, the WS3 suite test expects the refined reason for exactly these cases, and
  WS3's own vectors cover the cases section 4.2 asks the suite to add.
- Consumers that do not know the value keep treating it as `policy_denied`, as section 4.2 requires.
