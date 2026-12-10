# IF-9 Policy document and evaluation

- **Contract:** IF-9 (specification sections 6.9 and 7.2 to 7.5). The webhook API half of IF-9 is
  `api/openapi/webhook.yaml`.
- **Schema:** [`../schema/policy.json`](../schema/policy.json), examples per rule type in
  [`../schema/examples/policy/`](../schema/examples/policy/)
- **Shared evaluation suite:** [`testdata/policy-evaluation.json`](testdata/policy-evaluation.json), checked by
  [`../spec_policy_test.go`](../spec_policy_test.go)
- **Parties:** Admin API (WS1 stores, WS3 validates), admin UI policy editor (WS7), policy engine and PDP
  (WS3), external webhook systems
- **Requirements:** FR-POL-01 to FR-POL-07, NFR-PERF-03; FR-POL-08 to FR-POL-10 (priority L, time-limited
  access, [ADR-0069](../../docs/adr/0069-time-limited-access-requests.md))
- **Temporary access suite:** [`testdata/policy-evaluation-temporary-access.json`](testdata/policy-evaluation-temporary-access.json)

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Document

A policy document is a JSON object:

| Member | Required | Meaning |
| --- | --- | --- |
| `schema` | yes | The constant `zeroray.policy/v1`. |
| `timezone` | no | IANA time zone name for `date_range` and `time_period` rules in this document. Default `UTC`. |
| `root` | yes | The root node. |

Policies and sub-policies use the same document. Whether a document is a policy (assignable to
applications) or a sub-policy (referable by `ref`) is metadata of the Admin API `policies` resource, as is
its enabled state and version.

### 1.1 Nodes

Every node is an object with exactly one of these shapes, plus an optional `label` (at most 200 characters,
shown in the editor and traces, ignored by evaluation):

| Node | Shape | Value |
| --- | --- | --- |
| AND | `{"all": [node, ...]}` (1 to 64 children) | false if any child is false, else pending if any child is pending, else true |
| OR | `{"any": [node, ...]}` (1 to 64 children) | true if any child is true, else pending if any child is pending, else false |
| NOT | `{"not": node}` | inverts true and false, keeps pending |
| Reference | `{"ref": "<sub-policy ID>"}` | the value of the referenced sub-policy's root |
| Rule | `{"rule": "<type>", ...parameters}` | section 2 |

## 2. Rules

The parameters of each rule are fixed by the schema; unknown parameters are invalid. The context fields are
those of section 4.

| Rule | Parameters | True when | False also when |
| --- | --- | --- | --- |
| `user` | `idp`, `in` (IdP subjects) | the session's IdP is `idp` and the user's subject is in `in` | |
| `group` | `idp`, `in` (group IDs) | the session's IdP is `idp` and the user is in at least one listed group | the user has no groups |
| `browser` | `in` (`chrome`, `firefox`, `edge`, `safari`) | the parsed browser family is listed | the browser is not recognized |
| `browser_min_version` | `min`: map of family to minimum major version | the browser family is a key of `min` and its major version is at least the value | the family is not a key; the browser is not recognized |
| `os` | `in` (`windows`, `macos`, `linux`, `ios`, `android`, `chromeos`) | the parsed OS family is listed | the OS is not recognized |
| `date_range` | `from`, `to` (`YYYY-MM-DD`) | the current date in the document's time zone is between `from` and `to`, both inclusive | |
| `time_period` | `days`, `from`, `to` (`HH:MM`, `to` may be `24:00`) | see 2.1 | |
| `country` | `in` (ISO 3166-1 alpha-2, uppercase) | the client IP geolocates to a listed country | the location is unknown |
| `ip_range` | `in` (IPv4 and IPv6 CIDR) | the client IP is inside a range; an IPv4-mapped IPv6 client address is compared as IPv4 | |
| `mfa` | `methods` (accepted `amr` values) and/or `acr` (accepted `acr` values) | the session's `amr` contains a listed method, or its `acr` equals a listed value | the session has neither claim |
| `webhook` | `endpoint`, `on_pending` (`pending` default, `allow`, `deny`), `on_error` (`allow`, `deny` default) | see 2.2 | |
| `temporary_access` | `max_hours` (1 to 720, default 8) | `temporary_grants` in the context holds a grant with `not_before <= time < not_after` | the user holds no temporary grant for the application |

Browser and OS come from the User-Agent header and Client Hints, which a client can forge. The admin UI
labels them as hygiene signals.

`temporary_access` (priority L, ADR-0069) is an ordinary leaf: it is true only while the user holds an approved,
unexpired, unrevoked temporary grant for the application being decided, and the rest of the tree is evaluated
as always. A grant therefore never overrides a NOT rule, an `mfa` rule, a time rule or any other condition the
policy author put next to it. The rule also makes the application requestable from the portal (section 4.3),
and `max_hours` bounds the duration a user may request.

### 2.1 Time periods

Let `t` be the current time in the document's time zone, at minute resolution, and `day(t)` its weekday.

- `from < to`: true when `day(t)` is listed and `from <= t < to`.
- `from > to` (the window wraps midnight): the window belongs to the day it starts on. True when `day(t)` is
  listed and `t >= from`, or the previous day is listed and `t < to`.
- `from == to`: a full 24-hour window starting at `from` on each listed day. True when `day(t)` is listed and
  `t >= from`, or the previous day is listed and `t < from`.
- `to = "24:00"` means the end of the day.
- "Previous day" is the previous calendar day. On a daylight-saving change the local wall clock is used as
  is: a skipped hour never matches, a repeated hour matches twice.

### 2.2 Webhook rules

A webhook rule's value comes from the verdict cache (`webhook_verdicts`) for this user and endpoint and the
request inputs the call sends (application and request context; `webhook.yaml` lists them), so a verdict
given for one application or context does not answer another:

| Cache state | Value |
| --- | --- |
| verdict `allow` | true |
| verdict `deny` | false |
| no verdict | a call is started if the rule is relevant (section 3); the value is pending for `on_pending: pending`, true for `allow`, false for `deny` |
| the call failed or timed out (default timeout 10 seconds) | true for `on_error: allow`, false for `on_error: deny` |

The verdict cache, TTLs, call format, callbacks and pushed verdicts are specified in
`api/openapi/webhook.yaml` and section 6.9 of the specification.

## 3. Evaluation order and webhook calls

The value of a tree does not depend on the order of children; only the cost and the side effects do.

1. Non-webhook rules are evaluated first, cheapest first. Implementations MAY short-circuit any way they
   like, because the result is order-independent.
2. Webhook rules with a cached verdict or a recorded failure are evaluated next.
3. A webhook rule without a verdict is **relevant** when some combination of values (true, false or pending)
   of the other webhook rules without a verdict makes the root's value depend on it. A call is started for
   every relevant webhook rule, and only for those. If the root's value is the same for every combination,
   no call is started.
4. The final value uses the `on_pending` value for every webhook rule without a verdict.

The suite lists the expected calls per case under `webhook_calls`, sorted by endpoint ID.

## 4. Decision

| Root value | Decision | Reason category |
| --- | --- | --- |
| true | allow | none |
| false | deny | `policy_denied`, or `second_factor_required` (section 4.2) |
| pending | deny | `pending`; the user sees a waiting page that retries until the webhook answers or times out |
| not evaluated: invalid document set (section 5) | deny | `policy_invalid` |
| not evaluated: application has no policy | deny | `no_policy` |
| not evaluated: policy disabled | deny | `policy_invalid` |
| not evaluated: application disabled | deny | `application_disabled` |

The reason categories are the same values as the Edge API `Authorize` deny reasons and the audit event
`details.reason` of `access.deny` (IF-8).

### 4.1 Evaluation context

The engine evaluates against this context (the suite uses the same shape):

| Field | Meaning |
| --- | --- |
| `time` | Evaluation time, RFC 3339. |
| `user.idp`, `user.subject` | Session's identity provider ID and the user's subject at that IdP. |
| `user.groups` | Group IDs from the latest login or refresh (FR-IDN-03). |
| `user.amr`, `user.acr` | Authentication method references and context class from the ID token; `acr` may be null. |
| `client.ip` | Client IP as seen by the data plane. |
| `client.country` | ISO 3166-1 alpha-2 from the GeoIP database, or null when unknown. |
| `client.browser` | `{family, major}` parsed from User-Agent and Client Hints, or null when not recognized. |
| `client.os` | OS family, or null when not recognized. |
| `webhooks` | Per endpoint: `allow` or `deny` (cached verdict), `none` (no verdict; absent means the same) or `error` (the call failed or timed out). Suite only; the engine reads its cache. |
| `temporary_grants` | The user's temporary grants for the application being decided that are approved and not revoked, each `{id, not_before, not_after}` (RFC 3339). The PDP selects them by user and application; the engine compares the times with `time`. Empty or absent means none. |

### 4.2 Second factor required

`second_factor_required` (FR-IDN-04) is a refinement of `policy_denied` that lets the portal tell the user
that their sign-in did not use a second factor and offer a fresh login (IF-6: `/auth/start?prompt=login` on
the portal host, `/.zeroray/login?prompt=login` on an application host).
It is computed only for a deny whose root value is false; every other outcome keeps its reason from the
table above. The rule is independent of evaluation order and short-circuiting (section 3 item 1):

1. **Expanded tree.** The policy is expanded into a tree in which every `ref` node is replaced by a copy of
   the referenced sub-policy's root, recursively. A rule of a sub-policy referenced from several places is a
   separate occurrence at each place.
2. **Pure values.** Every rule occurrence other than `webhook` has its value computed from the evaluation
   context, whether or not the engine evaluated it while deciding. These rules have no side effects.
3. **Polarity.** An occurrence has positive polarity when the path from the root to it, references followed,
   passes through an even number of NOT nodes (zero included).
4. **Counterfactual root.** Every `mfa` occurrence with positive polarity and pure value false is taken as
   true. Every other non-webhook rule takes its value from the evaluation context. Every webhook rule takes
   the value section 2.2 gives for the cache state the decision saw, with the `on_pending` value when there
   is no verdict (section 3 item 4), whether or not the engine evaluated it. AND, OR and NOT nodes are
   recomputed as in section 1.1. No webhook call is started for the counterfactual.
5. **Reason.** If at least one occurrence was taken as true in step 4 and the counterfactual root is not
   false (true or pending), the reason is `second_factor_required`; otherwise it is `policy_denied`.

Examples: `{"rule":"mfa","methods":["hwk"]}` alone, false, gives `second_factor_required`;
`{"all":[group, mfa]}` with the group rule false gives `policy_denied`; `{"all":[mfa, webhook]}` with the
`mfa` rule false and the webhook pending gives `second_factor_required` (counterfactual pending); an `mfa`
rule under a NOT is never taken as true, so `{"all":[{"not":mfa(otp)}, mfa(hwk)]}` with `amr: ["otp"]` gives
`policy_denied`.

Every consumer of a deny reason (Edge API, portal API, audit events, admin dry-run) treats a value it does
not know as `policy_denied`, so producers and consumers can adopt the value independently. Consumers that
use generated code with closed enums or unions (for example the TypeScript types generated from the
OpenAPI documents) must be regenerated, and map the value to `policy_denied` until they handle it.

The shared suite (section 7) records `second_factor_required` for `mfa_method_absent`, `mfa_no_claims` and
`spec_example_outside_office_without_mfa` (an `mfa` rule inside an OR inside an AND; taken as true, the root
is true). Its `second_factor_*` cases cover an AND with a webhook without a verdict (each `on_pending` value),
with a cached verdict and with a failed call; an `mfa` rule under one and under two NOT nodes, and next to an
`mfa` rule of positive polarity; a sub-policy referenced at both polarities; an `mfa` rule that
short-circuiting skips, and a skipped non-`mfa` rule whose value is false; and a pending root, which keeps
reason `pending`.

### 4.3 Temporary access eligibility

An application is **requestable** for a user (priority L, FR-POL-09, ADR-0069) when all of these hold:

1. **Occurrence.** The expanded tree (section 4.2 step 1) holds at least one `temporary_access` occurrence with
   positive polarity (section 4.2 step 3).
2. **Eligibility root.** The root is true when every `user` and `group` occurrence takes its value from the
   evaluation context, **every `temporary_access` occurrence takes true** (whatever its polarity, as under an
   active grant), and every other rule occurrence (`mfa`, `webhook`, time, network and client rules) takes true
   at positive polarity and false at negative polarity. AND, OR and NOT nodes are computed as in section 1.1;
   no value is pending and no webhook call is started. Who may request thus depends on identity only: a user
   excluded by a `user` or `group` rule is never eligible, while context rules (second factor, time windows, IP
   ranges, country, browser, webhooks) are checked when the grant is used. Because a grant makes every
   occurrence true together, a policy whose root needs a `temporary_access` occurrence under NOT to be false
   (for example `all: [temporary_access, not: temporary_access]`, or a deciding branch `not: temporary_access`)
   is not requestable: a grant could never allow access there.
3. **Not allowed already.** The decision for the session and its current context is not allow.
4. **No open request.** The user has neither a pending request nor an active temporary grant for the
   application. This is state of the PDP, not of the engine, and the suite does not cover it.

An application without a policy, with an invalid policy set or disabled is never requestable.

The **maximum duration** a user may request is defined only when steps 1 and 2 hold (otherwise it is null).
An occurrence with positive polarity is **relevant** for the user when the eligibility root of step 2 is still
true with that occurrence true, every other positive-polarity `temporary_access` occurrence false and every
negative-polarity occurrence true. The maximum duration is the largest `max_hours` (default 8) of the relevant
occurrences; when no occurrence is relevant on its own (several are needed together, for example two in one
AND), it is the smallest `max_hours` of all positive occurrences. A branch the user cannot reach, such as a
branch for another group, therefore never raises the limit. The hard limit is 720 hours (30 days). The
minimum is 15 minutes, and durations are whole minutes.

### 4.4 Decisions that depend on a temporary grant

An allow **depends on** a temporary grant when the root is true and the **dependence root** is not true: the
same evaluation, with the same webhook values as the decision (section 3 item 4), but with every
`temporary_access` occurrence taken as false. No webhook call is started for it. When an allow depends on a
grant, the PDP:

- records the temporary grant ID with the IF-5 grant it issues, so that the grant's end revokes exactly these
  IF-5 grants (Edge API `REVOCATION_REASON_TEMPORARY_ACCESS_ENDED`, within 10 seconds, FR-POL-10). The record
  is serialised against revocation and expiry: in the transaction that inserts the `access_grants` row, the
  PDP locks the `temporary_grants` row `FOR SHARE`, re-reads `revoked_at` and `not_after`, and denies (as if
  the grant did not exist) when the grant was revoked or `not_after <= now`; revocation and the expiry job lock
  the row `FOR UPDATE` before they set `revoked_at` or the ended state and collect the `grant_jti` values to
  revoke. Every IF-5 grant that depends on a temporary grant is thus either committed before revocation
  collects its `jti` values, or never issued;
- caps the IF-5 `exp` at the temporary grant's `not_after`, truncated to whole seconds, and the degraded grace
  `dgr` so that `exp + dgr` does not pass it; when the capped `exp` is not after `iat` it denies instead, and a
  capped grant gets `renew_after = exp` so that the data plane renews it at most once
  (`api/spec/access-grant.md` sections 2.3 and 4);
- writes `temporary_grant_id` into the IF-8 `access.allow` event, and `access.grant_use` for the first such allow
  of a session;
- reports the grant's `not_after` as `temporary_access_until` in `ListApplications`.

A deny keeps its reason from section 4 and 4.2; `temporary_access` is a pure rule there like any other
non-webhook rule. A decision with a grant that is not active is evaluated as if the grant did not exist.

## 5. Structural rules

Checked over the whole document set before any evaluation, independent of short-circuiting:

- A `ref` to a missing sub-policy, to a disabled sub-policy, or to a policy that is not of kind sub-policy
  makes the referencing policy invalid.
- A reference cycle (including a sub-policy that references itself) is invalid.
- **Depth.** The root node has depth 1, and each child has its parent's depth plus 1. The root of a
  referenced sub-policy is a child of the `ref` node. A node at depth greater than 8 makes the policy
  invalid.
- **Size.** With every `ref` replaced by the referenced sub-policy's root, recursively, a policy may hold
  at most 1,024 nodes (rules, `all`, `any`, `not` and the `ref` nodes themselves). The per-array limit of 64
  and the depth limit of 8 alone still allow chains of references that expand to hundreds of thousands of
  nodes, each evaluated on every decision (NFR-PERF-03, ADR-0019 point 5). A larger set is invalid like any
  other structural error: saving answers 422 with `code: validation_failed` and evaluation denies with
  `policy_invalid`.
- Saving a policy or sub-policy through the Admin API rejects all of the above, plus checks the schema
  cannot express: a valid IANA `timezone`, `date_range` with `from <= to`, CIDR ranges with zero host bits,
  existing identity provider and webhook endpoint IDs. Saving a sub-policy re-checks every policy that
  references it.
- At evaluation time the same rules apply again, because a referenced sub-policy can change after a policy
  was saved; an invalid set denies with `policy_invalid` (section 7.4 item 5).
- Rules inside a sub-policy use the sub-policy's own `timezone`, not the referencing policy's.

## 6. Traces

Every decision produces a trace: an ordered list of evaluated nodes with their path and value. A path is a
JSON-Pointer-like string from the root (ADR-0019 point 4):

- it starts with `/root`;
- a child of `all` or `any` adds `/all/<index>` or `/any/<index>` (zero-based);
- the operand of `not` adds `/not`;
- a reference adds `/ref:<sub-policy ID>`, after which the path continues inside the sub-policy's root.

For example `/root/all/2/any/0`, or `/root/all/1/ref:0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a83/any/0` (sub-policy
and other resource IDs are UUIDv7, ADR-0005). Nodes skipped by
short-circuiting are absent from the trace. The trace is stored with the audit entry (`decision_id`) and is
what the dry-run endpoint returns (FR-POL-06). Its wire format is part of IF-1 and IF-2.

## 7. Shared evaluation suite

[`testdata/policy-evaluation.json`](testdata/policy-evaluation.json) is the conformance table every engine
implementation MUST pass. Structure:

```json
{
  "subpolicies": { "<id>": { "schema": "zeroray.policy/v1", "root": {} } },
  "cases": [
    {
      "name": "unique_case_name",
      "description": "optional",
      "policy": { "schema": "zeroray.policy/v1", "root": {} },
      "context": { "time": "...", "user": {}, "client": {}, "webhooks": {} },
      "expected": {
        "root": "true | false | pending | null",
        "decision": "allow | deny",
        "reason": "null | policy_denied | second_factor_required | pending | policy_invalid | no_policy",
        "webhook_calls": ["<endpoint id>"]
      }
    }
  ]
}
```

- `policy: null` stands for an application without a policy.
- `root` is null when the policy was not evaluated (invalid set or no policy).
- Every case covers at least one rule type, logical operator or structural rule; together they cover all
  eleven rule types, all three operators, pending propagation, short-circuited webhooks, references, cycles
  and the depth limit.
- `spec_policy_test.go` validates every document in the file against the schema and runs a small test-only
  reference evaluator over all cases, so the table and this document cannot drift apart. WS3 extends the
  table to its 200-case suite through contract changes, or keeps additional cases in its own tests.

[`testdata/policy-evaluation-temporary-access.json`](testdata/policy-evaluation-temporary-access.json) (priority
L, ADR-0069) has the same structure, plus `temporary_grants` in the context and three expected members:
`requestable_by_policy` (section 4.3 steps 1 to 3), `max_duration_hours` (null when step 1 or 2 fails) and
`depends_on_temporary_grant` (section 4.4). It is a separate file so that the main table keeps passing on
engines that do not implement `temporary_access` yet; WS3 adds it to its suite test together with the rule, and
a later contract change may merge the two files.
