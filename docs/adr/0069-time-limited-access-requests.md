# ADR-0069: Time-limited access with an approval workflow

- **Status:** proposed
- **Date:** 2026-12-03
- **Workstream:** WS0 (contracts); implemented by WS3 (policy engine), with WS1, WS2, WS4, WS7, WS8, WS9 and WS13
- **Issue:** #54 (contract change #134; amendment for open question 9: contract change #147)
- **Requirements:** FR-POL-08, FR-POL-09, FR-POL-10, FR-ADM-05, FR-AUD-05 (all priority L)

## Context

The owner asked for time-limited access with an approval workflow (#54): a user asks for access to an
application for a limited time, an approver accepts or rejects, and access ends on its own.

Version 1 has the building blocks but not the workflow. `date_range` and `time_period` rules (FR-POL-02, section
7.3) limit when a policy allows access, but they are written by Policy Administrators into the policy and apply
to everyone the policy names. Policy changes reach running sessions within 10 seconds (FR-POL-07), so the end
of access can be enforced. There is no request, no approver, no per-user temporary grant and no notification.
The specification is silent on all of them, and section 5.9 has exactly three administration roles.

The owner decided to build the feature after release 1.0, with minimal scope that fits the version 1 policy
model. This ADR records the design so that WS1, WS2, WS3, WS4, WS7, WS8, WS9 and WS13 can implement it in
separate pull requests against the contract change that comes with it.

## Decision

### 1. Priority and scope

The new requirements FR-POL-08 to FR-POL-10, FR-ADM-05 and FR-AUD-05 have priority **L** (section 3: designed
for, not built in version 1). They are not part of gates M1 to M3 and the V1 traceability gate ignores them.
Out of scope: email, chat or webhook notifications; a second-factor re-check of the approver; scheduled start
times; extending an active grant; per-application approver scoping. Each is an open question below.

### 2. The policy says which applications are requestable: the `temporary_access` rule

A twelfth rule type, `temporary_access`, with one optional parameter `max_hours` (1 to 720, default 8):

```json
{ "all": [
  { "rule": "group", "idp": "<idp>", "in": ["grp-finance"] },
  { "rule": "mfa", "methods": ["otp", "hwk"] },
  { "any": [
    { "rule": "group", "idp": "<idp>", "in": ["grp-finance-close"] },
    { "rule": "temporary_access", "max_hours": 4 }
  ] }
] }
```

- **Value.** True while the user holds an approved, unexpired, unrevoked temporary grant for the application
  being decided (`not_before <= now < not_after`), false otherwise. It is an ordinary leaf: the rest of the tree
  is evaluated as always.
- **Why a rule and not a flag or a new effect.** The policy model has one effect (allow when the root is true)
  and no per-policy flags besides `timezone`. A rule fits the existing editor, schema, traces, dry-run and
  sub-policies without a second concept, and its position in the tree states exactly which other conditions
  still apply. A policy-level flag "requestable" would have to say where in the tree a grant counts, which is
  what a rule does anyway.
- **Grants never bypass other rules.** Because the rule is one leaf of the tree, a grant cannot override a NOT
  rule that denies, an `mfa` rule, a time window, an IP range or a webhook verdict that the author put next to
  it. Second-factor denials keep reason `second_factor_required` (`api/spec/policy-evaluation.md` section 4.2,
  where `temporary_access` is a pure rule). The shared temporary access suite has a case for each.
- **Maximum duration.** Defined per user, and only when the application is offered to them (decision 3). An
  occurrence with positive polarity is *relevant* for the user when the eligibility root stays true with that
  occurrence true, the other positive occurrences false and the negative ones true; the maximum is the largest
  `max_hours` of the relevant occurrences, or, when no occurrence is relevant on its own (several are needed
  together, for example two in one AND), the smallest `max_hours` of all positive occurrences. A branch the user
  cannot reach (another group's branch) therefore never raises their limit. The hard limit is 720 hours (30
  days), the minimum 15 minutes, in whole minutes (`api/spec/policy-evaluation.md` section 4.3).

### 3. Eligibility: who may request

An application is requestable for a user when (`api/spec/policy-evaluation.md` section 4.3):

1. its expanded policy holds a `temporary_access` occurrence with positive polarity;
2. the **eligibility root** is true: `user` and `group` rules take their real values, every `temporary_access`
   occurrence takes true (all of them together, whatever their polarity, as an approved grant would), every other
   rule takes the value most favourable to allow (true at positive polarity, false at negative polarity), and no
   webhook is called. A policy that needs `not temporary_access` to allow is thus never requestable, because a
   grant could not allow access there;
3. the application is not allowed for the session in its current context; and
4. the user has neither a pending request nor an active temporary grant for it.

Eligibility thus depends on identity only. A user excluded by a `user` or `group` rule never sees the
application; second factor, time windows, network, country, browser and webhooks are checked when the grant is
used. A user who has standing access in some contexts (for example from the office) can still request access
from another context (from home). An application without a policy, with an invalid policy or disabled is never
requestable. A grant has effect only through a `temporary_access` rule, so it can never widen access beyond what
the policy allows.

**When the application changes while a request is pending.** Approval re-checks, at the time of the approval,
that the application still exists and is enabled and that its policy still offers the request to the requester
(steps 1 and 2); otherwise it fails with 409 `request_not_requestable`. Approval also re-computes the current
maximum duration and fails with 422 `duration_out_of_range` when the approved duration is above it, and it
re-checks eligibility with the requester's groups as saved when the request was created, while the grant still
evaluates `user` and `group` rules live whenever it is used. Such a request stays pending until an approver
rejects it, the user cancels it or its deadline passes; nothing else changes it. The request keeps a snapshot of
the application name for display after the application is deleted.

### 4. Requests

- Filed in the portal with an application, a duration and a justification: 1 to 1000 characters, at least one
  that is not a space, no-break space or control character, no control characters except line feed (U+000A).
  The justification is shown to approvers, written to the audit log and exported to SIEM, so the portal page
  tells the user not to enter secrets there.
- At most one open request per user and application: creating a request while one is pending, while a grant is
  active, or while the application is allowed anyway is refused (IF-6 409 `request_pending`, `access_active`,
  `access_allowed`). An application the user may not request answers 404 like an unknown one, so ineligible
  users learn nothing about it.
- **Refusal order.** Creation returns the first refusal that applies: malformed fields (422
  `validation_failed`), then not requestable or unknown (404 `not_found`), then an active grant (409
  `access_active`), then a pending request (409 `request_pending`), then already allowed (409
  `access_allowed`), and last the duration (422 `duration_out_of_range`). Checking eligibility before the
  duration means the maximum of an application the user may not request cannot be probed; an active grant or a
  pending request is reported before `access_allowed` because it is the cause of the allow, or the thing the
  user should look at.
- A pending request expires when nobody decides it within `Settings.policy.access_request_pending_timeout_seconds`
  (default 86,400 s = 24 hours, 1 hour to 7 days); the value is copied into the request as `decision_deadline`
  when it is created. **The deadline is authoritative, not the job.** A pending request whose
  `decision_deadline` has passed is reported as `expired` by every read (admin, portal, Edge API), and approve,
  reject and cancel check `now() < decision_deadline` inside their transaction, after locking the request row,
  and otherwise fail with 409 `request_not_pending` (Edge API `FAILED_PRECONDITION`). The request expiry job (every
  60 seconds, leader-safe like the grant expiry job of decision 7) only records the state and writes
  `access.request_expire`.
- The requester can cancel a pending request. There is no user action on an approved request.
- Request creation is rate limited per user, across all of the user's sessions and client addresses, in addition to the per-IP limit of portal calls (section 8.3); like every rate limit it is kept per data plane replica.

### 5. Approvers and RBAC: a fourth role, Access Approver

| Area | System Administrator | Policy Administrator | Auditor | Access Approver |
| --- | --- | --- | --- | --- |
| Access requests: list, read | read | read | read | read |
| Access requests: approve, reject | none | write | none | write |
| Temporary grants: list, read | read | read | read | read |
| Temporary grants: revoke | none | write | none | write |
| `GET /me`, `POST /auth/logout` | yes | yes | yes | yes |
| Everything else | as section 5.9 | as section 5.9 | as section 5.9 | none |

- **Why a new role.** Approving is granting access, which section 5.9 gives to Policy Administrators and denies
  to System Administrators; Policy Administrators can therefore approve. Organisations usually want team leads
  or application owners to approve without letting them write policies, so the Access Approver role can decide
  requests and nothing else. It is assigned like the other roles: by IdP group mapping or role-scoped API token
  (section 5.9).
- **Global scope.** The role is not scoped to applications in this version: ZeroRay has no application groups
  and adding an approver list per application is a second permission model. Per-application scoping is an open
  question.
- **Nobody decides their own request.** Comparing `users.id` is not enough. Admin and portal log in through
  separate OIDC clients (section 5.2, `IdentityProvider.admin_client`), and the `users` shadow record is keyed by
  identity provider and `sub`. Entra ID issues a pairwise `sub` per app registration, and Keycloak does the same
  with a pairwise subject mapper, so one person can have two `users` records, one per client. Therefore:
  - **Stable person identifier.** WS2 stores a `person_key` with every `users` record at each login: for an
    Entra ID provider the pair `tid` and `oid` (`<tid>/<oid>`, the same for every app registration in the
    tenant); for a Keycloak provider the value of the claim `IdentityProvider.person_id_claim` (default `sub`,
    which is right only while neither client uses a pairwise mapper; with pairwise subjects the administrator
    names a claim that both clients emit). WS2 rewrites `person_key` at every login and at every claim refresh
    (section 5.2, every 15 minutes).
  - **Fail closed at the feature, never at login.** A missing claim does not change version 1 login: the login
    succeeds and `person_key` is NULL (for example a Keycloak claim that only one client emits, or an Entra ID
    provider whose ID token lacks `oid`). A user with a NULL `person_key` cannot file a request: no application
    is requestable for them (`ListRequestableApplications` leaves all out, `CreateAccessRequest` answers
    `NOT_REQUESTABLE`). An admin user with a NULL `person_key` cannot approve or reject (403
    `person_key_missing`); revoking only reduces access and stays allowed. To keep `oid` in the ID token, WS2
    refuses to save an Entra ID provider whose `scopes` lack `profile` (422).
  - **Amendment (WS2 implementation, #136): which answer may change `person_key`.** The rules above are silent
    on claim refreshes that return no ID token and on changes of `person_id_claim`; WS2 implements:
    - Only a verified ID token (at login or from a refresh) is authoritative: it sets the key, and sets it to
      NULL when it lacks the identifier.
    - For Keycloak, a refresh answered by userinfo only (no ID token) may fill or replace the key from the
      claim, but never clears it.
    - For Entra ID, a userinfo answer never touches the key: Microsoft Graph userinfo carries neither `tid` nor
      `oid`, and such claims there would not be the verified identifiers.
    - Residual risk: while a provider refreshes through userinfo only, a stale key can persist (for example
      after the identifier claim was removed from a Keycloak user) until the next login or ID token refresh.
      Such a key can only make the self-decision rule match or miss on an outdated value; both providers
      normally return an ID token on refresh with the `openid` scope.
    - Changing a provider's effective `person_id_claim` sets `person_key` to NULL for all its users in the same
      transaction. Users with an active session get the new key at their next claim refresh (at most 15
      minutes); users without one stay NULL until they next log in, which fails closed.
    - Race: a login whose ID token was verified under the old claim and that commits just after the change
      stores a key read from the old claim. It is replaced at that session's next claim refresh, so it lasts at
      most one refresh interval.
  - **The rule.** Approve and reject refuse with 403 `self_decision_forbidden` when the deciding admin user and
    the requester have the same `users.id`, **or** the same identity provider and the same `person_key`, **or**,
    as defence in depth against a misconfigured claim, the same identity provider and the same normalised email
    or the same normalised username (Unicode NFC, then simple case folding, surrounding white space removed;
    empty values never match). The requester cancels instead. `allowed_actions` applies the same rule.
  - **Residual risk: email or username collisions.** In a realm where users can edit their own email or
    username, a user can set the value of a given approver and so make that approver unable to decide their
    requests. This only blocks a decision, never grants one: other approvers can still decide. The threat model
    (WS13) records it.
  - **Residual risk.** One person with accounts in two different identity providers (for example a cloud and an
    on-premises directory) is not recognised: there is no identifier shared across providers, and matching email
    across providers would let any provider that asserts an email block decisions for another provider's users.
    Organisations that configure several providers should give approvers accounts in one provider only; the
    threat model (WS13) records this risk. *Narrowed by the amendment below (#147): approvers can now be held to
    one identity provider by the product, not only by organisation.*
- **Amendment (#147): approvals only through one identity provider.** The owner answered open question 9 on
  2026-12-03: only one identity provider may approve, so that one person with accounts in two providers cannot use
  an approver account of a second provider. The rule:
  - **Setting.** `Settings.policy.access_approver_idp_id` (IF-1): the ID of an identity provider, or null (the
    default, unset). WS1 stores it with the other settings; its generic merge already persists the field once the
    contract merges, so only the validation below is new work for WS1. A merge patch that sets an ID that names no identity
    provider fails with 422 `validation_failed` (pointer `/policy/access_approver_idp_id`); `null` clears it.
    Only existence is checked when it is saved: a disabled provider or one without `admin_client` is accepted
    and makes every decision fail closed (below), and the admin UI warns about it. The setting applies to every
    decision made after the change, including decisions on requests that are already pending.
  - **The approver provider.** A provider *can approve* while it exists, is enabled and has an `admin_client`.
    The approver provider is the configured provider while it can approve, and none otherwise; no other
    provider takes its place. While the setting is unset it is the only identity provider that can approve, and
    none when there is no such provider or more than one (`contracts.EffectiveApproverIdp`). The rule needs
    every identity provider: `IdentityReader.ListIdentityProviders` is paginated, so the caller collects all
    pages (`contracts.AllIdentityProviders`); one page could hide a second provider that allows admin login.
  - **Fail closed when ambiguous.** Approve and reject by an admin user are refused with 403
    `approver_idp_not_configured` when there is no approver provider: the setting is unset and more than one
    enabled provider allows admin login, or the configured provider is disabled, has no `admin_client` or no
    longer exists. They are
    refused with 403 `approver_idp_mismatch` when the deciding admin user logged in through another provider
    (the `idp_id` of their `users` record, `contracts.PersonIdentity.IdpID`). Position, as in WS3's current
    `approve`: after the request is loaded (404 for an unknown request), then the role check and
    `approval_requires_user`, then this rule (`contracts.ApproverIdpRefusal`), then the self-decision and
    `person_key_missing` checks, and only then the 422, 409 and 412 checks. It precedes the self-decision checks
    because it depends on the caller alone. The issue proposed counting all enabled
    providers; counting only those that allow admin login is the same protection, because approvers can log in
    only through a provider with an `admin_client`: with one such provider, approvers already come from one
    provider, which is what the setting would say. An installation with one company provider and a portal-only
    provider (for example for contractors) therefore needs no configuration step, and as soon as a second
    provider allows admin login, decisions stop until a System Administrator chooses.
  - **Who is not affected.** API tokens: they still cannot approve (`approval_requires_user`) and may still
    reject, because they are tied to no provider and a rejection only reduces access. Revocation of temporary
    grants stays allowed for every principal with the role, like with `person_key_missing`, because it only
    reduces access. Reads are unchanged. The break-glass account is a System Administrator and decides nothing.
  - **Why reject too.** The self-decision rule already applies to both decisions; keeping the provider rule
    symmetric means an account of an excluded provider cannot steer the queue either, and the admin UI has one
    rule for both buttons.
  - **The designated provider is deleted or disabled.** The setting is never changed implicitly. Deleting the
    provider is refused with 409 `in_use` while the setting names it (WS2, like the existing refusal while admin
    role mappings or active sessions reference it), so a System Administrator first chooses another provider or
    clears the setting, which is audited. Disabling it is allowed and keeps the setting; decisions then fail
    closed with `approver_idp_not_configured` until it is enabled again or the setting changes. Reasons:
    disabling a provider is the response to a compromised or misbehaving directory and must never be blocked by
    a dependent setting; clearing the setting instead would fall back to the unset rule, which with one
    remaining provider that allows admin login would open approvals through a provider nobody chose, a
    security-relevant change without an actor; and deletion is irreversible, so refusing it is consistent with
    the other references. This guarantee holds only while the setting is set: with the setting unset, the
    approver provider follows whichever single provider allows admin login, so the setting is recommended
    whenever more than one identity provider is configured. The settings table (WS1) and the provider table (WS2) are written in separate
    transactions, so a save and a delete that race can leave an ID that names no provider; that fails closed
    like a deleted provider, and the next save of the field validates it again.
  - **allowed_actions** never contains `approve` or `reject` while the rule refuses the caller. New
    `AccessRequestList.decisions_blocked_reason` (optional, nullable) carries the caller-wide refusal for the
    notice above the queue: `approver_idp_not_configured`, `approver_idp_mismatch` or `person_key_missing`, set
    only for an admin user with a deciding role, null otherwise. The list carries it because an Access Approver
    cannot read the settings.
  - **Audit.** A change of the setting is the usual IF-8 `admin.update` of the settings with `before` and
    `after` (WS1). Refused decisions and the refused delete write no IF-8 event, like the other 403 and 409
    refusals of this decision (the events of decision 9 are success only); they appear in the request log with
    the request ID and the problem code. The `access.request_approve` and `access.request_reject` events are
    unchanged.
  - **What remains.** The rule guarantees that every decision by a person comes from one provider the
    organisation chose, so a second provider (for example a partner or less protected directory) cannot produce
    an approver. It does not recognise a person whose approver account is in the approver provider and who files
    the request through a portal account in another provider: there is still no identifier shared across
    providers. That case is auditable, not automatically detectable: the decision events and the request's
    `user.idp_id` let an auditor review it, but a requester in another provider than the approver is normal
    (for example contractors), so a differing `idp_id` is no alarm by itself. It stays an organisational
    control: approvers should hold no portal account in another provider.
    The threat model (WS13) records it as the residual part of row TA3.
- **Only a person approves.** API tokens cannot approve (403 `approval_requires_user`): an API token is not tied
  to a user, so the self-approval rule could not be enforced. API tokens may reject and revoke, which only reduce
  access. The break-glass account is a System Administrator (section 5.2) and therefore can only read requests
  and grants, like every System Administrator; it is for IdP outages and decides nothing.
- The admin UI shows only the Access requests and Temporary grants pages to an Access Approver.

### 6. Temporary grants and policy evaluation

- Approval creates one temporary grant: user, application, `not_before` = approval time, `not_after` =
  `not_before` + approved duration (the requested duration, or a shorter one the approver chose), the request ID
  and the approver. It is bound to the user, not to a session: it survives logout and is used by every session of
  that user.
- The PDP (WS3) gives the engine the user's unrevoked grants for the application being decided as context
  `temporary_grants`; the engine compares the times (section 4.1 of the evaluation document). `Authorize`,
  `RenewGrant` and `ListApplications` all use it, and the admin dry-run can assume an active grant
  (`EvaluationRequest.temporary_access_active`).
- **Dependence.** An allow depends on a temporary grant when the root is true and would not be true with every
  `temporary_access` rule false (section 4.4 of the evaluation document). For such an allow the PDP records the
  temporary grant ID with the issued IF-5 grant (`access_grants.temporary_grant_id`), caps the IF-5 `dgr` so that
  `exp + dgr <= not_after` (`api/spec/access-grant.md` section 2.3), writes `temporary_grant_id` into
  `access.allow`, writes `access.grant_use` at the first such allow of a session, and returns
  `temporary_access_until` in `ListApplications`.
- The PDP also caps the IF-5 `exp` at `not_after`: `exp = min(iat + 300 s, floor(not_after))`, truncated to
  whole seconds; when that is not after `iat` it denies instead of issuing. Verifiers accept the shorter lifetime
  unchanged (`api/spec/access-grant.md` sections 2.3 and 4). IF-5 gets no new claim.
- **No renewal loop.** For a capped grant the Edge API `AccessGrant.renew_after` equals `expires_at`, and the
  data plane never calls `RenewGrant` before `renew_after` (normative for every grant). Without this rule a
  data plane that renews 60 seconds before `exp` would renew a capped grant again and again in its last minute,
  receiving the same `exp` each time. The single renewal at `exp` denies unless the user has access without the
  temporary grant.
- **One grant satisfies every branch.** A grant makes every `temporary_access` occurrence true, so it also
  satisfies a branch with a lower `max_hours` than the one the duration was approved under. When the longer
  branch is reachable only through context rules (for example a network rule), a grant approved for its maximum
  also opens the shorter branch for that whole time. The maximum of decision 2 bounds the request, not the
  branch; an author who needs strictly different limits uses separate applications.

### 7. Ending access within 10 seconds

- **Serialisation with new decisions.** Revoking by `grant_jti` is a snapshot, so an `Authorize` or `RenewGrant`
  that read the grant as active could otherwise commit a new `access_grants` row after the revocation collected
  its `jti` values. To close the race, the PDP locks the `temporary_grants` row `FOR SHARE` in the transaction
  that inserts the dependent `access_grants` row, re-reads `revoked_at` and `not_after` there, and evaluates as
  if the grant did not exist when it was revoked or `not_after <= now()`. Revocation and the expiry job lock the
  row `FOR UPDATE` before they set `revoked_at` or `ended_at` and collect the `grant_jti` values. Each dependent
  IF-5 grant is thus committed before the collection or never issued; the `exp` cap of decision 6 bounds any
  grant that a lost revocation message misses.
- **Revocation.** `POST /temporary-grants/{id}:revoke` sets `revoked_at` in the transaction that writes
  `access.grant_revoke`, then revokes by `grant_jti` every unexpired IF-5 grant recorded with that temporary grant,
  with the new Edge API reason `REVOCATION_REASON_TEMPORARY_ACCESS_ENDED` (IF-8 `temporary_access_ended`). The
  data plane closes the streams within 2 seconds of receipt and rays get the tunnel `Revoke`, so access ends
  within the 10 seconds of FR-POL-07. Revoking by `grant_jti` leaves sessions alone whose access does not depend
  on the grant.
- **Expiry.** A leader-safe job (WS1 job runner, advisory lock) runs every 5 seconds, marks grants with
  `not_after <= now()` as ended, writes `access.grant_expire` and revokes the dependent IF-5 grants the same way.
  `RenewGrant` and every new `Authorize` already deny after `not_after`, so the job only shortens the life of
  live IF-5 grants.
- **Control plane outage.** No revocation can be sent then. Data planes serve cached grants until `exp + dgr`,
  and the `exp` and `dgr` caps of decision 6 keep that inside `not_after` (plus the 30 s clock skew of IF-5). A
  revocation before `not_after` that cannot be delivered lasts until the IF-5 `exp`, at most 5 minutes, which is
  the version 1 bound for every revocation (section 8.1).
- **Approval** takes effect on the next `Authorize` or `ListApplications`; the data plane caches no denial, so
  the user can open the application at once.
- A policy or application change revokes as in version 1. A policy that loses its `temporary_access` rule makes
  active grants useless, but they stay visible until they expire or are revoked.

### 8. Notifications: in-app only

- Admin UI: a badge with the number of pending requests (`AccessRequestList.pending_count`, polled every 30
  seconds while the UI is open) for principals who may decide, and the Access requests page with the pending
  queue.
- Portal: a page with the user's requests and their status, the approver's comment, and on the launcher the time
  access ends (`temporary_access_until`).
- All events reach SIEM through the audit export (decision 9). Email, chat or webhook notifications are a
  follow-up.

### 9. Audit

Eight new actions of class `access`, all with outcome `success`, target type `application` and
`details.access_request_id` (`api/schema/audit-event.json`, `api/spec/audit-cef-mapping.md` section 6):

| Action | Actor | Required details |
| --- | --- | --- |
| `request_create` | user (session) | `requested_duration_s`, `justification`, `decision_deadline` |
| `request_approve` | admin | `user_id`, `temporary_grant_id`, `not_before`, `not_after`, `before`, `after`; `comment` |
| `request_reject` | admin or api_token | `user_id`, `before`, `after`; `comment` |
| `request_cancel` | user (session) | none besides the request ID |
| `request_expire` | system | `user_id` |
| `grant_revoke` | admin or api_token | `user_id`, `temporary_grant_id`, `reason`, `before`, `after` |
| `grant_expire` | system | `user_id`, `temporary_grant_id`, `not_after` |
| `grant_use` | user (session) | `temporary_grant_id`, `decision_id`, `grant_jti` |

- The approver decisions carry `before` and `after` (FR-AUD-02); no separate `admin.*` event is written.
- `access.allow` gets an optional `details.temporary_grant_id`; `access.revoke` gets reason
  `temporary_access_ended`.
- `grant_use` is written once per session and grant, at the first dependent allow, so the log shows who used an
  approval without one event per renewal.

### 10. Staging of the contract files

Consumers of the examples and the shared suite read their directories in tests: WS7's policy editor test reads
every file of `api/schema/examples/policy/`, WS9's SIEM tests render every top-level audit example, WS3's engine
runs `api/spec/testdata/policy-evaluation.json`. New files there would break those tests before the
implementations land. So:

- policy examples with `temporary_access` are in `api/schema/examples/policy/temporary-access/`;
- audit examples are in `api/schema/examples/audit-event/temporary-access/` and continue the hash chain of the
  top-level examples (the `api` contract tests check both);
- the evaluation cases are in `api/spec/testdata/policy-evaluation-temporary-access.json`.

Each consuming workstream extends its own test to read the new location in its implementation pull request. A
later contract change may fold the files into the main locations once all consumers read them.

## Data model sketch

All tables are WS3's (section 7.1); the migration is WS3's (next free number in `db/migrations/SEQUENCE.md`).
There are no foreign keys to other workstreams' tables.

`access_requests`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | uuid PK | UUIDv7 |
| `user_id` | uuid | requester, `users.id` (WS2) |
| `user_idp_id`, `user_subject`, `user_display_name`, `user_email` | uuid, text, text, text | snapshot from the session for display (`SessionReader.SessionByTokenHash` returns the `UserRef`) |
| `session_id` | uuid | requesting session (audit) |
| `application_id` | uuid | `applications.id` (WS1) |
| `application_name` | text | snapshot at creation, shown when the application no longer exists |
| `status` | text | `pending`, `approved`, `rejected`, `cancelled`, `expired`; reads report `expired` for `pending` past `decision_deadline` |
| `requested_duration_s` | integer | 900 to 2,592,000, multiple of 60 |
| `approved_duration_s` | integer null | |
| `justification` | text | 1 to 1000 characters |
| `created_at`, `decision_deadline`, `decided_at` | timestamptz | |
| `decided_by_type`, `decided_by_id`, `decided_by_name` | text, uuid, text | `admin_user` or `api_token`; null for cancelled and expired |
| `decision_comment` | text null | at most 500 characters |
| `version` | bigint | for the ETag |

Indexes: unique `(user_id, application_id) WHERE status = 'pending'`; `(status, created_at)` for the queue;
`(user_id, created_at)` for the portal list.

`temporary_grants`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | uuid PK | UUIDv7 |
| `access_request_id` | uuid unique | FK to `access_requests` (same workstream) |
| `user_id`, `application_id` | uuid | copied from the request |
| `not_before`, `not_after` | timestamptz | |
| `approved_by_type`, `approved_by_id`, `approved_by_name` | text, uuid, text | |
| `revoked_at`, `revoked_by_type`, `revoked_by_id`, `revoked_by_name`, `revoke_reason` | | null unless revoked |
| `ended_at`, `ended_reason` | timestamptz, text | set by the expiry job (`expired`) or by revocation (`revoked`) |
| `version` | bigint | for the ETag |

Index `(user_id, application_id, not_after)` for the PDP lookup, `(not_after) WHERE ended_at IS NULL` for the
expiry job. At most one active grant per user and application is enforced in the approving transaction (row lock
on the request plus `pg_advisory_xact_lock` on the user and application), because a partial unique index cannot
express a time window.

`access_grants` (existing, WS3): new nullable column `temporary_grant_id`.

`users` (existing, WS2): new nullable column `person_key` (text, index on `(idp_id, person_key)`), written at
every login and claim refresh (decision 5). The backfill copies `sub` for Keycloak providers without
`person_id_claim` (where `sub` is the configured identifier) and leaves NULL for Entra ID providers, whose `sub`
is pairwise and is not the identifier; the next login or refresh fills it.

## State machine

```text
                 cancel (user)
            +-----------------------> cancelled
            |    reject (approver)
 create --> pending ----------------> rejected
            |    deadline passed (reads derive it; the job records it)
            +-----------------------> expired
            |    approve (person, not the requester)
            +-----------------------> approved --> temporary grant: active
                                                     |  not_after reached (job) --> expired
                                                     |  revoke (approver)        --> revoked
```

Only `pending` and an active grant change. The grant's status is derived: `revoked` when `revoked_at` is set,
otherwise `expired` when `now >= not_after`, otherwise `active`; the API reports the derived value even before
the job has run.

## API summary

**IF-1 Admin API** (`api/openapi/admin.yaml`, tags "Access requests" and "Temporary grants", owned by WS3):

| Operation | Roles |
| --- | --- |
| `GET /access-requests` (`status`, `user_id`, `application_id`; `pending_count`) | SA, PA, AU, AA |
| `GET /access-requests/{id}` | SA, PA, AU, AA |
| `POST /access-requests/{id}:approve` (`duration_seconds`, `comment`) | PA, AA |
| `POST /access-requests/{id}:reject` (`comment`) | PA, AA |
| `GET /temporary-grants` (`status`, `user_id`, `application_id`) | SA, PA, AU, AA |
| `GET /temporary-grants/{id}` | SA, PA, AU, AA |
| `POST /temporary-grants/{id}:revoke` (`reason`) | PA, AA |

Also: role `Access Approver` in every role enumeration and on `GET /me` and `POST /auth/logout`;
`Settings.policy.access_request_pending_timeout_seconds`; `Settings.policy.access_approver_idp_id`, the 403 codes
`approver_idp_not_configured` and `approver_idp_mismatch` on approve and reject,
`AccessRequestList.decisions_blocked_reason`, and 409 `in_use` on deleting the approver provider (amendment #147);
dry-run `EvaluationRequest.temporary_access_active`
and `EvaluationResult.requestable_by_policy`, `max_duration_hours`, `depends_on_temporary_grant`. Resources carry
`allowed_actions` so the UI can show the buttons the caller may use.

**IF-6 Portal API** (`api/openapi/portal.yaml`, served by WS4): `GET /requestable-applications`,
`GET /access-requests`, `POST /access-requests`, `POST /access-requests/{id}:cancel`, and
`PortalApplication.temporary_access_until`.

**IF-2 Edge API** (`api/proto/zeroray/edge/v1/access_request.proto`, served by WS3): `AccessRequestService`
with `ListRequestableApplications`, `CreateAccessRequest` (result or `AccessRequestRefusal`),
`ListAccessRequests`, `CancelAccessRequest`. `PortalApplication.temporary_access_until` and
`REVOCATION_REASON_TEMPORARY_ACCESS_ENDED` in `access.proto`. `contracts.EdgeImplementations.AccessRequests`
names the implementation WS1 registers.

**IF-9** (`api/schema/policy.json`, `api/spec/policy-evaluation.md` sections 2, 4.1, 4.3, 4.4, 7): the rule,
the context field, eligibility, dependence, and the separate suite.

**IF-8** (`api/schema/audit-event.json`, `api/spec/audit-cef-mapping.md`): decision 9.

**IF-5** (`api/spec/access-grant.md` sections 2 and 2.3): the `exp` and `dgr` caps.

**IdP configuration** (IF-1 `IdentityProvider.person_id_claim`): the person identifier claim for Keycloak
providers (decision 5).

## UI flows

**Portal (WS8).**

1. The launcher gets a "Request access" entry that opens a page listing `GET /requestable-applications`.
2. The user picks an application, a duration (presets 1, 2, 4 and 8 hours within the application's maximum, or
   a custom value in whole minutes from 15 minutes) and enters a justification, then submits
   (`POST /access-requests`). 409 and 422 problems are shown inline. The justification field says not to enter
   passwords or other secrets, because approvers and the SIEM see the text.
3. "My requests" lists `GET /access-requests` with status, decision deadline, the approver's comment and, for
   approved requests, the grant window; pending requests have a "Cancel" button.
4. While a grant is active, the launcher tile shows "Access until <time>" from `temporary_access_until`.
5. All texts in the seven languages of FR-UI-01.

**Admin UI (WS7).**

1. Navigation gets "Access requests" with a badge from `pending_count` for principals that may decide, and
   "Temporary grants". An Access Approver sees only these two pages.
2. Access requests opens filtered to `pending`, oldest decision deadline first; each row shows requester,
   application, requested duration, justification and deadline. "Approve" opens a dialog with the duration
   (default the requested one, may be shortened) and an optional comment; "Reject" asks for an optional comment.
   Buttons follow `allowed_actions`, so a requester never sees them on their own request. When
   `decisions_blocked_reason` is set, a notice above the queue explains it (no approver provider chosen, wrong
   provider with the name of the approver provider when the caller may read it, or no person identifier).
3. Temporary grants lists active grants first with time remaining; "Revoke" asks for a reason.
4. The policy editor offers the `temporary_access` rule with `max_hours`; the dry-run can assume an active grant
   and shows `requestable_by_policy`, `max_duration_hours` and `depends_on_temporary_grant`.
5. Settings show the pending timeout and the approver identity provider (a choice of the identity providers, or
   "not set", with a hint that unset works only while one provider allows admin login, and a warning when the
   chosen provider is disabled or has no admin client); help pages for the new pages in every shipped language.

## Implementation breakdown

Every pull request names the requirement IDs below in its tests and adds or activates the feature tour entries
in `test/e2e/tour/catalogue/access-requests.yaml` (added by this change with `status: planned`).

| WS | Work | Acceptance criteria |
| --- | --- | --- |
| WS3 | `internal/policy`: rule `temporary_access`, context `temporary_grants`, eligibility with every occurrence true (section 4.3), maximum duration over relevant occurrences, dependence (section 4.4); save-time validation of `max_hours`. `internal/controlplane/policy`: migration with `access_requests` (including the `application_name` snapshot), `temporary_grants`, `access_grants.temporary_grant_id`; `AccessRequestService`; `AccessRequestsHandlers` and `TemporaryGrantsHandlers`; PDP reads grants in `Authorize`, `RenewGrant`, `ListApplications`; `exp` cap (whole seconds, deny when not after `iat`), `renew_after = exp` for capped grants and `dgr` cap; `FOR SHARE` / `FOR UPDATE` serialisation of decision 7; audit events of decision 9; expiry jobs (grants every 5 s, requests every 60 s); revocation by `grant_jti`; dry-run fields | The engine passes `policy-evaluation-temporary-access.json` and the main suite (FR-POL-08); requestable list, maximum duration and refusals, in the order of decision 4, follow section 4.3 against a test database (FR-POL-09); self-decision is refused for the same `users.id`, for two `users` records with the same identity provider and `person_key`, and for the same identity provider with the same normalised email or username, and allowed for the same email in two different identity providers (FR-ADM-05); a user with a NULL `person_key` sees no requestable application and is refused creation, and an admin user with a NULL `person_key` gets 403 `person_key_missing` on approve and reject; API-token approval is refused; approve, reject and cancel of a pending request past `decision_deadline` fail with `request_not_pending` before the job runs, and reads report it as `expired`; approve of a request whose application was deleted or disabled or whose policy dropped `temporary_access` fails with `request_not_requestable` (FR-ADM-05); a concurrency test that revokes (and one that expires) a grant while `Authorize` calls run in parallel finds no committed dependent `access_grants` row whose `jti` was not revoked (FR-POL-10); a revoked and an expired grant close the user's streams on a fake data plane within 10 seconds while a session that does not depend on the grant stays (FR-POL-10); every action writes its IF-8 event in the same transaction and validates against the schema (FR-AUD-05); a dependent IF-5 grant has `exp <= not_after`, whole-second `exp` and `exp + dgr <= not_after`, a capped grant has `renew_after = exp`, and a decision less than a second before `not_after` denies; approver identity provider rule (amendment #147) with `contracts.EffectiveApproverIdp` and `ApproverIdpRefusal`: with the setting unset and two enabled providers with `admin_client`, approve and reject by an admin user get 403 `approver_idp_not_configured`, and with one such provider plus a portal-only one they succeed; with the setting set, an admin user of another provider gets 403 `approver_idp_mismatch` on approve and reject; a disabled, missing or admin-client-less configured provider gets `approver_idp_not_configured` and never falls back to the unset rule; with more identity providers than one `ListIdentityProviders` page and a second provider with `admin_client` on a later page, the unset rule fails closed (all pages are read); the checks sit after the 404 and before the 422, 409 and 412 checks; the codes come before `self_decision_forbidden` and `person_key_missing`; an API token still rejects and revokes, and revoke is allowed for an admin user the rule refuses; `allowed_actions` is empty and `decisions_blocked_reason` carries the code for a refused admin user, and is null for an Auditor and an API token (FR-ADM-05) |
| WS1 | `rbac`: role Access Approver in `Roles` and the matrix test (the table of decision 5); register `EdgeImplementations.AccessRequests`; wire the two handler areas from WS3 and add them to `provided`; store and validate `access_request_pending_timeout_seconds`; run WS3's jobs leader-safe; validate `access_approver_idp_id` (amendment #147): the generic settings merge already persists it, so add the check that a patch setting it names an existing identity provider (`IdentityReader`); this validation lands no later than WS3's enforcement of the rule | For each new operation and each of the four roles a test proves allow or deny as decision 5 states, and an Access Approver is refused on every other operation (FR-ADM-05); `AccessRequestService` is reachable over the edge link; the setting round-trips with 412 on a stale ETag; `access_approver_idp_id` round-trips, `null` clears it, an absent field leaves it alone, an unknown ID fails with 422 `validation_failed` at `/policy/access_approver_idp_id`, a disabled provider is accepted, and every change writes `admin.update` with `before` and `after` (FR-ADM-05, FR-AUD-02) |
| WS2 | Role Access Approver in `admin_role_mappings` and `api_tokens` (migration widening the role checks), in `allRoles` and in the principal; keep `Principal.ID` equal to `users.id` for admin sessions; nullable `users.person_key` (Entra ID `<tid>/<oid>`, Keycloak `IdentityProvider.person_id_claim`, default `sub`) written at every portal and admin login and at every claim refresh, NULL when the claim is missing, backfill as in the data model; store and validate `person_id_claim` (rejected for Entra ID) and refuse an Entra ID provider whose `scopes` lack `profile`; expose `person_key`, normalised email and username to WS3 through the user reader; refuse to delete the identity provider that `Settings.policy.access_approver_idp_id` names (409 `in_use`, read through `SettingsReader`), while disabling it stays allowed (amendment #147) | An IdP group mapped to Access Approver yields a principal with that role and no other permission; an API token with the role can reject and revoke and is refused approval (FR-ADM-05); against a fake Entra ID issuing a different `sub` per client, a portal login and an admin login of the same person (same `tid` and `oid`) yield the same `person_key`; a Keycloak provider with `person_id_claim` set does the same with pairwise subjects; a login without the claim succeeds with `person_key` NULL, and a later refresh that carries the claim fills it; saving an Entra ID provider without the `profile` scope fails with 422 (FR-ADM-05); deleting the approver provider fails with 409 `in_use` and succeeds after the setting is cleared or changed, and disabling it succeeds and leaves the setting unchanged (FR-ADM-05) |
| WS4 | The four IF-6 endpoints relayed to `AccessRequestService`, refusal-to-problem mapping, CSRF, per-user rate limit on creation; `temporary_access_until` passed through; the PEP never calls `RenewGrant` before a grant's `renew_after` | Contract conformance of the four operations against the fake Edge API, including 404, 409 and 422 mappings in the refusal order of decision 4 (FR-POL-09); Edge API `FAILED_PRECONDITION` on cancel maps to 409 `request_not_pending`; a cross-user cancel answers 404; against the fake Edge API, a grant with `renew_after = expires_at` 30 seconds after issue is renewed exactly once, at `renew_after` (FR-POL-10) |
| WS7 | Pages Access requests and Temporary grants, approve, reject and revoke dialogs, `pending_count` badge, role-aware navigation for Access Approver, `temporary_access` in the policy editor (`model.test.ts` also reads `examples/policy/temporary-access/`), dry-run fields, setting, help in every language; approver identity provider (amendment #147): the setting on the access request settings with the hint and warning of UI flow 5, the queue notice from `decisions_blocked_reason`, texts for `approver_idp_not_configured` and `approver_idp_mismatch` in every language | Playwright against the fake Admin API: approve with a shortened duration, reject with a comment, revoke with a reason; buttons absent on the user's own request; an Access Approver sees only the two pages (FR-ADM-05); the editor round-trips the temporary access examples (FR-POL-08); the approver provider can be chosen and cleared, and a list with `decisions_blocked_reason` shows the notice and no decision buttons for each of the three codes (FR-ADM-05) |
| WS8 | Request access page (with the hint not to enter secrets in the justification), My requests page with cancel, launcher end time, i18n | Playwright against the fake Portal API: request with a valid and an out-of-range duration, cancel, statuses and the approver's comment shown, end time on the launcher (FR-POL-09) |
| WS9 | CEF names of the eight actions in the SIEM formatter; SIEM and chain tests read `examples/audit-event/temporary-access/` | The CEF and key-value vectors `14` to `23` in `api/spec/testdata/audit-export/` match the formatter (FR-AUD-05) |
| WS13 | Feature tour scenarios for the catalogue entries; end-to-end flow request, approve, use, revoke on k3d; threat model rows for self-approval (including a second login through the admin client with a pairwise subject), self-approval across two identity providers (row TA3: mitigated by the approver identity provider rule of amendment #147, with the residual case of an approver who files the request through a portal account in another provider), approver escalation, the revocation race, and a user who edits their email or username to match an approver and so blocks that approver from deciding their requests (denial of a decision only); admin guide chapter, including the `person_id_claim` setting for Keycloak with pairwise subjects and, in section 22, the approver identity provider (when it is needed, the fail-closed rule, deleting and disabling the provider); a tour scenario and an end-to-end case for the rule | The tour entries are active and pass; the threat model names a test for each new row, and row TA3 names the WS3 tests of the approver identity provider rule as the mitigation, the owner's decision of 2026-12-03 (#147) and the residual case; an end-to-end run with two providers that allow admin login shows `approver_idp_not_configured`, then a successful approval after the setting is saved (FR-ADM-05) |

WS5, WS6 and WS10 have no work: rays and the data plane apply the new revocation reason like any other, and a
metric for pending requests is a possible follow-up.

## Open questions for the owner

1. **API-token approval.** Should automation (for example a ticket system) be able to approve? The default is no,
   because a token is not tied to a person and the self-approval rule cannot be enforced for it.
2. **Approver scope.** Is a global Access Approver role enough, or should a rule name approver groups per
   application (for example `"approvers": {"idp": ..., "in": [...]}` on `temporary_access`)?
3. **Eligibility and context.** Eligibility ignores context rules (time, network, country, browser, second
   factor, webhooks), so a user can request outside office hours and use the grant later in the window. Should
   context rules hide the request option instead?
4. **Extension and early end.** Should a user be able to ask for an extension of an active grant, or end their
   own grant early?
5. **Scheduled start.** Access starts at approval. Should a request carry a future start time?
6. **Notifications.** Which channel comes first after in-app: email (needs an SMTP setting), a chat webhook, or
   a generic outbound webhook reusing the IF-9 webhook infrastructure?
7. **Denied page.** Should the access-denied page offer "Request access" when the application is requestable
   (a new deny reason refinement, like `second_factor_required`)?
8. **Limits.** Are the defaults right: maximum 8 hours per rule unless set, hard limit 30 days, pending timeout 24
   hours (1 hour to 7 days)?
9. **Several identity providers.** Is the residual risk of decision 5 acceptable (one person with accounts in two
   identity providers can approve their own request), or should approvers be restricted to one configured
   provider? *Resolved 2026-12-03 (#147): the owner chose to restrict approvers to one identity provider; see the
   amendment in decision 5. The residual case (one person approving through accounts in two providers that both
   allow admin login, caught only by the manual check of threat model section 7.1) was accepted in writing by
   the owner on 2026-12-10 (#146).*

## Consequences

- The feature reuses the policy model, the PDP, the revocation stream and the audit chain; no new component,
  service or storage is introduced, and IF-5 keeps its claims.
- WS3 carries most of the work. The other workstreams have bounded, independent pieces against generated fakes.
- Section 5.9 gains a fourth role. FR-ADM-02 (three roles, V1) stays true for version 1; FR-ADM-05 adds the
  fourth with priority L.
- Until WS1 and WS3 wire the new areas, the Admin API answers 501 for them and the Edge API answers
  `UNIMPLEMENTED` for `AccessRequestService`. Until WS2 widens its role checks, a role mapping or API token for
  Access Approver is refused by the database.
- Revisit decision 5 when per-application approvers are requested, and decision 8 when a notification channel
  is chosen.
- Amendment #147: installations where more than one identity provider allows admin login must choose the
  approver provider before access requests can be decided again. WS1's generic settings merge persists
  `access_approver_idp_id` as soon as the contract merges, without the existence check; until WS1 adds that
  validation an unknown ID can be saved, which fails closed once WS3 enforces the rule. WS1's validation
  therefore lands no later than WS3's enforcement. Until WS3 applies the rule, decisions are not restricted.
