# ADR-0036: Webhook worker, verdict cache and pushed verdicts

- **Status:** proposed
- **Date:** 2026-11-24
- **Workstream:** WS3
- **Issue:** #109

## Context

The `webhook` rule (FR-POL-05, section 7.4 item 2, `api/openapi/webhook.yaml`, IF-9) lets an external system
decide part of a policy. The control plane calls a configured endpoint with the user and the request
context; the endpoint answers with a verdict (200), or accepts the request (202) and pushes the verdict
later to the verdict API. A pushed `deny` revokes the user's grants (FR-POL-07). Policy evaluation is
synchronous and must not block on the network (section 7.4: an unanswered webhook evaluates to `pending`,
and the rule then takes its `on_pending` value). The specification and the contract leave open:

- how long a call may stay pending, and how long a failure is remembered before the next try;
- what `ttl: 0` means;
- how several control plane replicas avoid calling the same endpoint for the same user at once;
- which grants a pushed `deny` revokes;
- the minimum HMAC secret strength, and the answer to a push for an unknown endpoint;
- where the callback URL sent to endpoints comes from, and what happens on a control plane that cannot
  store endpoint secrets.

## Decision

1. **Verdict cache.** (Amended 2026-12-10, see below: also per request inputs.) Verdicts are cached per endpoint and user, the user being the identity provider ID and
   the subject (table `webhook_verdicts`, migration 0015). A row has a state: `allow`, `deny`, `pending` (a
   call is in flight) or `error`, and an expiry. An expired row counts as no verdict. Evaluation reads only
   the cache: `allow` and `deny` are the verdicts, `error` makes the rule take `on_error`, and `pending` or
   no row makes it take `on_pending` (three-valued logic of section 7.4).
2. **One call per user and endpoint across replicas.** A decision that finds no unexpired row claims one
   with a conditional upsert (`INSERT … ON CONFLICT … WHERE expires_at <= now`) that writes a `pending` row.
   Only the replica whose claim succeeded makes the call, in the background, after the decision returns.
3. **Pending timeout of 10 seconds.** A `pending` row expires after 10 seconds. A call answered with 202 waits
   for a push until then; if none arrives, the row becomes `error` with the reason "no verdict pushed in
   time". The HTTP call itself is bounded by the endpoint's `timeout_ms` (100 to 30000, default 3000).
4. **Error retention of 30 seconds.** Any failure (transport error, timeout, a status other than 200 or
   202, a malformed body, an unknown verdict, a negative `ttl`, a redirect) writes an `error` row kept for
   30 seconds, so a failing endpoint is retried at most twice a minute per user. Every outcome also
   updates the endpoint's health columns shown in the admin API.
5. **Verdict lifetime.** (Amended 2026-12-10, see below: `ttl: 0` is single use.) A verdict lives for the response's `ttl` seconds, or the endpoint's default
   (1 to 86400, default 300) when `ttl` is absent. `ttl: 0` means "do not cache": the verdict is kept only
   for the pending window (10 seconds), so the decision that started the call and those right after it
   still see it, and the next decision calls again. A push may set `ttl` from 0 to 86400 with the same
   meaning.
6. **A push wins.** Finishing a call replaces the row only while it is still `pending`; a verdict pushed
   meanwhile is kept. A push always replaces the row.
7. **Pushes.** The verdict API names either a `decision_id` (a decision that started a call, remembered for
   one hour in `webhook_decisions`) or a user. An endpoint ID the control plane does not know answers 401,
   like any authentication failure, so the API does not reveal which endpoint IDs exist. A `decision_id`
   that is unknown, expired or belongs to another endpoint answers 404. HMAC delivery IDs are recorded
   only after the signature verifies, so forged requests cannot use up IDs, and are kept for 10 minutes.
   With `mutual_tls`, the client certificate must chain to the endpoint's client CA and its URI or DNS SAN
   must equal the endpoint's configured client identity (ADR-0041).
8. **Revocation on a pushed deny.** A pushed `deny` revokes every unexpired grant of that user (IdP and
   subject) for the applications whose policy, directly or through a sub-policy, uses the endpoint, with
   reason `webhook_deny`. Grants of other applications stay valid. To find a user's grants, grants now
   store the IdP ID and subject of the session user (`access_grants.idp_id`, `access_grants.subject`).
   Grants issued before migration 0015 have neither and expire within their normal five minutes.
9. **Secrets.** Every endpoint has an HMAC secret, also with `mutual_tls` inbound authentication, because
   outbound calls are always signed. The secret must be at least 32 characters. It is sealed with the
   control plane's envelope encryption, bound to the endpoint ID, and is write-only in the admin API
   (`hmac_secret_set`). A control plane started without a secret sealer does not offer the `webhook` rule
   type: policies that use it are rejected at save time with a message naming the missing capability.
10. **Callback URL.** The `callback_url` sent with each call comes from the control plane configuration
   (`policy.webhook_callback_url`), the public URL at which the verdict API is mounted. It is omitted when
   not configured; endpoints then answer synchronously.
11. **Outbound calls.** HTTPS only, TLS 1.2 or later, the endpoint's own CA bundle when set, no redirects,
   no keep-alive connections, bodies limited to 64 KiB.

## Consequences

- Evaluation stays local and fast; the first request of a user against a slow endpoint takes the
  `on_pending` branch, and later requests see the verdict.
- A failing endpoint costs at most one call per user every 30 seconds.
- The cache and the claim live in PostgreSQL, so replicas share them without extra infrastructure.
- An administrator who wants a fresh verdict on every decision sets `ttl: 0`, at the price of one call per
  user every 10 seconds at most.
- Deployments that want the `webhook` rule must configure envelope encryption (WS1) and the callback URL.

## Amendment 2026-12-10: cache key per request inputs, `ttl: 0` is single use (issues #273, #274)

An external security review found two gaps in decisions 1, 2, 5 and 7.

**#273.** The cache key was endpoint and user only, so an `allow` that the external system gave for one
application, client IP or device was reused for another application or a changed context of the same user
until it expired. The external system receives the application and the request context precisely so that
it can decide on them.

1. The cache key is endpoint, user and `inputs_digest`: the lowercase hex SHA-256 of the decision-relevant
   inputs of the call, which is the whole `VerdictRequest` body except `decision_id`, `endpoint_id`,
   `context.time` and `callback_url`: user (ID, IdP, subject, display name, email), groups, application
   (ID, name, host name) and context (client IP, country, user agent, derived browser and operating
   system). A cached verdict answers only decisions with the same digest; any other input calls the
   endpoint again. `context.time` is left out because it differs on every call; the `ttl` bounds how long
   a verdict holds. The single-call claim of decision 2 is per endpoint, user and digest.
2. `webhook_decisions` records the digest of each call, and a push by `decision_id` answers only that
   decision's inputs.
3. A push by `user` applies, as `webhook.yaml` says, to every cached verdict of that user for the endpoint,
   whatever its inputs. A pushed `deny` with a `ttl` other than 0 is also stored user-wide (empty digest)
   so that it holds for inputs not seen yet; a pushed `allow` removes such a user-wide deny but never
   creates a user-wide allow, because the external system has not seen those inputs. For the same reason
   a pushed `allow` replaces only rows that hold a verdict of the external system (`allow` or `deny`):
   inputs whose call is still in flight stay `pending` and their call's own answer is stored, and failed
   calls stay `error`. A pushed `deny` replaces every row, `pending` and `error` included (fail closed).
   When both a verdict for the inputs and a user-wide deny exist, the newer counts, the deny on a tie; a
   newer single-use verdict that a decision cannot use is skipped, so the user-wide deny still counts.
4. Migration 0035 adds the columns and the new primary key and drops the cached rows of both tables
   rather than migrating them: they are caches. After the upgrade the next decision calls again, and a push
   for a `decision_id` of a call made before the upgrade answers 404 (that call then times out and takes
   `on_error`). A decision without a digest is never answered by push, so no old decision can become a
   user-wide verdict.

**#274.** Decision 5 kept a `ttl: 0` verdict for the 10-second pending window, so later decisions within
those 10 seconds reused it, contrary to the contract's "0 means do not cache".

5. A verdict with `ttl: 0`, answered or pushed, is stored as **single use** for at most the pending window
   (10 seconds) after it arrives. Evaluation is asynchronous (section 7.4), so the decision that started the
   call has already returned `pending`; the verdict is for the decision that waits on the call, which is the
   waiting page's retry. The first decision with the same inputs that reads it deletes it atomically
   (`DELETE … WHERE single_use AND updated_at = …`) and is the only one to use it. Other decisions that were
   waiting on the same call at the same time get no verdict from it and start a new call, and no later
   decision ever reuses it. Decisions that start no calls (the eligibility checks of ADR-0069) do not use
   single-use verdicts. A push by `user` with `ttl: 0` makes the cached verdicts of the user single use and
   stores no user-wide deny. Combined with `on_pending: allow`, `ttl: 0` therefore lets every decision
   through except the one that consumes a `deny`: all others find no verdict and take `on_pending`.
   Administrators who want a fresh check on every decision should keep `on_pending: pending` or `deny`.
6. **Upgrade.** Control plane replicas older than this amendment cannot read the new rows correctly:
   during a rolling upgrade an old replica may reuse a row of one set of inputs for other inputs, or its
   webhook rules fail with an error until it is replaced. Upgrade all control plane replicas together
   (scale to the new version at once rather than rolling one by one) when policies use webhook rules.

Consequences: an external system is called once per user, endpoint and distinct set of inputs per `ttl`
rather than once per user, so a user switching between applications or networks causes more calls; this is
the point of the fix. With `ttl: 0`, every decision after the waiting one calls again, which is what the
contract promised. The admin guide and `webhook.yaml` say so.
