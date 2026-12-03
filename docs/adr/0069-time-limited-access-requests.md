# ADR-0069: Time-limited access with an approval workflow

- **Status:** proposed
- **Date:** 2026-12-03
- **Workstream:** WS0 (contracts); implemented by WS3 (policy engine), with WS1, WS2, WS4, WS7, WS8, WS9 and WS13
- **Issue:** #54 (contract change #134)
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
- **Maximum duration.** The largest `max_hours` of the `temporary_access` occurrences with positive polarity in
  the expanded tree (sub-policies included), whichever branch they are in; the hard limit is 720 hours (30
  days), the minimum 15 minutes, in whole minutes. Per-branch maxima would need a relevance analysis per user;
  an author who needs different limits uses separate applications or one rule per policy.

### 3. Eligibility: who may request

An application is requestable for a user when (`api/spec/policy-evaluation.md` section 4.3):

1. its expanded policy holds a `temporary_access` occurrence with positive polarity;
2. the **eligibility root** is true: `user` and `group` rules take their real values, every other rule takes
   the value most favourable to allow (true at positive polarity, false at negative polarity), and no webhook is
   called;
3. the application is not allowed for the session in its current context; and
4. the user has neither a pending request nor an active temporary grant for it.

Eligibility thus depends on identity only. A user excluded by a `user` or `group` rule never sees the
application; second factor, time windows, network, country, browser and webhooks are checked when the grant is
used. A user who has standing access in some contexts (for example from the office) can still request access
from another context (from home). An application without a policy, with an invalid policy or disabled is never
requestable. Approval does not re-check eligibility: a grant has effect only through a `temporary_access`
rule, so it can never widen access beyond what the policy allows.

### 4. Requests

- Filed in the portal with an application, a duration and a justification (1 to 1000 characters, shown to
  approvers and written to the audit log).
- At most one open request per user and application: creating a request while one is pending, while a grant is
  active, or while the application is allowed anyway is refused (IF-6 409 `request_pending`, `access_active`,
  `access_allowed`). An application the user may not request answers 404 like an unknown one, so ineligible
  users learn nothing about it.
- A pending request expires when nobody decides it within `Settings.policy.access_request_pending_timeout_seconds`
  (default 86,400 s = 24 hours, 1 hour to 7 days); the value is copied into the request as `decision_deadline`
  when it is created.
- The requester can cancel a pending request. There is no user action on an approved request.
- Request creation is rate limited per user like launches (section 8.3).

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
- **Nobody decides their own request.** The control plane compares the admin principal's user ID with the
  requester's user ID. Both come from the same `users` shadow record keyed by identity provider and subject
  (section 5.2; an admin session's `Principal.ID` is `users.id`), so an administrator who is also the requester
  is recognised. Approve and reject answer 403 `self_decision_forbidden`; the requester cancels instead.
- **Only a person approves.** API tokens and the break-glass account cannot approve (403
  `approval_requires_user`): an API token is not tied to a user, so the self-approval rule could not be enforced,
  and the break-glass account is for IdP outages. API tokens may reject and revoke, which only reduce access.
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
- IF-5 is otherwise unchanged: no new claim, `exp` stays `iat + 300 s`.

### 7. Ending access within 10 seconds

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
  and the `dgr` cap of decision 6 keeps that inside `not_after`; at worst access lasts until the IF-5 `exp`, at
  most 5 minutes after `not_after`, which is the version 1 bound for every revocation (section 8.1).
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
| `status` | text | `pending`, `approved`, `rejected`, `cancelled`, `expired` |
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

## State machine

```text
                 cancel (user)
            +-----------------------> cancelled
            |    reject (approver)
 create --> pending ----------------> rejected
            |    deadline passed (job)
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
`Settings.policy.access_request_pending_timeout_seconds`; dry-run `EvaluationRequest.temporary_access_active`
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

**IF-5** (`api/spec/access-grant.md` section 2.3): the `dgr` cap.

## UI flows

**Portal (WS8).**

1. The launcher gets a "Request access" entry that opens a page listing `GET /requestable-applications`.
2. The user picks an application, a duration (presets 1, 2, 4 and 8 hours within the application's maximum, or
   a custom value in whole minutes from 15 minutes) and enters a justification, then submits
   (`POST /access-requests`). 409 and 422 problems are shown inline.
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
   Buttons follow `allowed_actions`, so a requester never sees them on their own request.
3. Temporary grants lists active grants first with time remaining; "Revoke" asks for a reason.
4. The policy editor offers the `temporary_access` rule with `max_hours`; the dry-run can assume an active grant
   and shows `requestable_by_policy`, `max_duration_hours` and `depends_on_temporary_grant`.
5. Settings show the pending timeout; help pages for the new pages in every shipped language.

## Implementation breakdown

Every pull request names the requirement IDs below in its tests and adds or activates the feature tour entries
in `test/e2e/tour/catalogue/access-requests.yaml` (added by this change with `status: planned`).

| WS | Work | Acceptance criteria |
| --- | --- | --- |
| WS3 | `internal/policy`: rule `temporary_access`, context `temporary_grants`, eligibility (section 4.3), maximum duration, dependence (section 4.4); save-time validation of `max_hours`. `internal/controlplane/policy`: migration with `access_requests`, `temporary_grants`, `access_grants.temporary_grant_id`; `AccessRequestService`; `AccessRequestsHandlers` and `TemporaryGrantsHandlers`; PDP reads grants in `Authorize`, `RenewGrant`, `ListApplications`; `dgr` cap; audit events of decision 9; expiry jobs (grants every 5 s, requests every 60 s); revocation by `grant_jti`; dry-run fields | The engine passes `policy-evaluation-temporary-access.json` and the main suite (FR-POL-08); requestable list and refusals follow section 4.3 against a test database (FR-POL-09); self-approval, API-token approval and approval of a non-pending request are refused (FR-ADM-05); a revoked and an expired grant close the user's streams on a fake data plane within 10 seconds while a session that does not depend on the grant stays (FR-POL-10); every action writes its IF-8 event in the same transaction and validates against the schema (FR-AUD-05); `dgr` never passes `not_after` |
| WS1 | `rbac`: role Access Approver in `Roles` and the matrix test (the table of decision 5); register `EdgeImplementations.AccessRequests`; wire the two handler areas from WS3 and add them to `provided`; store and validate `access_request_pending_timeout_seconds`; run WS3's jobs leader-safe | For each new operation and each of the four roles a test proves allow or deny as decision 5 states, and an Access Approver is refused on every other operation (FR-ADM-05); `AccessRequestService` is reachable over the edge link; the setting round-trips with 412 on a stale ETag |
| WS2 | Role Access Approver in `admin_role_mappings` and `api_tokens` (migration widening the role checks), in `allRoles` and in the principal; keep `Principal.ID` equal to `users.id` for admin sessions | An IdP group mapped to Access Approver yields a principal with that role and no other permission; an API token with the role can reject and revoke and is refused approval (FR-ADM-05) |
| WS4 | The four IF-6 endpoints relayed to `AccessRequestService`, refusal-to-problem mapping, CSRF, per-user rate limit on creation; `temporary_access_until` passed through | Contract conformance of the four operations against the fake Edge API, including 404, 409 and 422 mappings (FR-POL-09); a cross-user cancel answers 404 |
| WS7 | Pages Access requests and Temporary grants, approve, reject and revoke dialogs, `pending_count` badge, role-aware navigation for Access Approver, `temporary_access` in the policy editor (`model.test.ts` also reads `examples/policy/temporary-access/`), dry-run fields, setting, help in every language | Playwright against the fake Admin API: approve with a shortened duration, reject with a comment, revoke with a reason; buttons absent on the user's own request; an Access Approver sees only the two pages (FR-ADM-05); the editor round-trips the temporary access examples (FR-POL-08) |
| WS8 | Request access page, My requests page with cancel, launcher end time, i18n | Playwright against the fake Portal API: request with a valid and an out-of-range duration, cancel, statuses and the approver's comment shown, end time on the launcher (FR-POL-09) |
| WS9 | CEF names of the eight actions in the SIEM formatter; SIEM and chain tests read `examples/audit-event/temporary-access/` | The CEF and key-value vectors `14` to `23` in `api/spec/testdata/audit-export/` match the formatter (FR-AUD-05) |
| WS13 | Feature tour scenarios for the catalogue entries; end-to-end flow request, approve, use, revoke on k3d; threat model rows for self-approval and approver escalation; admin guide chapter | The tour entries are active and pass; the threat model names a test for each new row |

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
