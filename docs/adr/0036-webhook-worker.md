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

1. **Verdict cache.** Verdicts are cached per endpoint and user, the user being the identity provider ID and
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
5. **Verdict lifetime.** A verdict lives for the response's `ttl` seconds, or the endpoint's default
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
