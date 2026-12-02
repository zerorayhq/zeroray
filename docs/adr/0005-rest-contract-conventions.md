# ADR-0005: REST contract conventions and decisions for IF-1, IF-4, IF-6 and IF-9

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS0
- **Issue:** #7

## Context

Sections 6.1, 6.4, 6.6, 6.9 and 6.10 of the specification list the REST endpoints but leave conventions and
several behaviors open: how role permissions attach to operations (section 5.9, FR-ADM-02), how the admin UI
logs in, how policy assignment is split from application editing, how webhook calls are signed (FR-POL-05),
how an application host receives the session after a portal login (section 6.6), and where the identity
provider callback lives (section 4.3 and section 6.6 differ). The specification also does not say whether
resource IDs are chosen by clients or by the server, what a request ID looks like, or how problem types are
named, and section 5.12 asks for audited replay and export of recordings without separating the two.

## Decision

1. **Documents.** One self-contained OpenAPI 3.1 document per API in `api/openapi/` (`admin.yaml`,
   `enroll.yaml`, `portal.yaml`, `webhook.yaml`). Small shared components (problem details, headers) are
   duplicated rather than shared through cross-file `$ref`, so each document validates and generates alone.
   The IF-8 audit event and the IF-9 policy document are modeled as open objects in `admin.yaml` until
   `api/schema/audit-event.json` and `api/schema/policy.json` are referenced from them.
2. **Common conventions.** Errors are RFC 9457 problem details with the extension members `code` (stable
   snake_case) and `request_id`. Collections use `cursor`/`limit` with `items` and `next_cursor`. `PATCH`
   bodies are JSON merge patches. Every mutable admin resource returns `ETag` and an `etag` property;
   `PATCH`, `PUT` and `DELETE` require `If-Match` (412 stale, 428 missing); the emergency actions
   `:terminate`, `:revoke` and `:renew` accept it optionally. Secrets are `writeOnly` and replaced in
   responses by `*_set` booleans. Every JSON body carries an example, validated by
   `api/openapi_examples_test.go`.
3. **Roles.** Each admin operation lists its allowed roles in `x-zeroray-roles`, using the role names of
   section 5.9 verbatim (`System Administrator`, `Policy Administrator`, `Auditor`); the same strings are the
   `role` values in admin role mappings and API tokens. WS1 generates the RBAC matrix from these lists.
   Choices where section 5.9 is silent: webhook endpoints are written by Policy Administrators; API tokens
   are created and revoked by System Administrators and readable by Auditors; recordings are deleted by
   System Administrators only; policy dry-run is open to all roles. Policy assignment is a separate
   `PUT /applications/{id}/policy` for Policy Administrators.
4. **Admin and portal sessions.** Cookies `__Host-zeroray-admin` (admin UI) and `__Host-zeroray-portal`
   (portal); CSRF token from `GET /me`, sent in `X-Zeroray-CSRF` on every non-GET call made with a cookie.
   The admin API gains `/auth/login-options`, `/auth/start`, `/auth/callback`, `/auth/break-glass`,
   `/auth/logout` and `/me`.
5. **Application host handoff.** `GET /auth/start?return_to=<app URL>` on the portal host, with an existing
   portal session, authorizes the application and redirects to
   `https://<app>/.zeroray/auth?ticket=...` (one-time, 60 seconds, bound to session and application),
   which sets `__Host-zeroray-app`. The callback URI registered at identity providers is
   `https://portal.<base-domain>/api/portal/v1/auth/callback` (section 6.6 wins over section 4.3).
6. **Webhook signatures.** Headers `Zeroray-Webhook-Id`, `Zeroray-Webhook-Timestamp` and
   `Zeroray-Webhook-Signature: v1=<hex>`; HMAC-SHA256 over
   `zeroray-webhook-v1 LF timestamp LF delivery-id LF body`; 300-second window and 10-minute delivery ID
   deduplication; several `v1=` values during secret rotation. Inbound pushes name the endpoint in
   `Zeroray-Webhook-Endpoint`. A test vector sits in `webhook.yaml` and is verified by the tests.
7. **Join tokens.** Data plane join tokens are enrollment tokens with `kind: dataplane`. The join transport
   follows ADR-0003.
8. **Resource IDs.** Every resource ID in every contract (admin, portal, webhook and enrollment APIs, Edge
   API and tunnel Protobuf, policy documents, audit events, access grants) is a server-assigned UUIDv7 in
   canonical lowercase form, pattern `^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`
   (`ResourceId` in the OpenAPI documents, `$defs/resource_id` in the JSON Schemas). Clients never choose IDs.
   Resources keep a human-readable `name` (and applications a `slug` that forms their hostname); both are
   display values that can change without breaking references. Policy documents therefore reference
   sub-policies, identity providers and webhook endpoints by UUID and may add a `label` for readability.
   An earlier draft let administrators choose slug IDs; that was rejected because renaming then breaks
   policies, audit queries and grants, and because two kinds of identifier invite mix-ups.
   `api/cross_contract_test.go` checks that the patterns are identical across all contracts.
9. **Request IDs.** A request ID is an opaque token matching `^[A-Za-z0-9._:-]{1,128}$` (`RequestId`).
   ZeroRay generates it as a UUIDv7 at the first component that sees the request and adopts an incoming
   `X-Request-ID` only from a configured trusted proxy (`logging.TrustedMiddleware`); any other incoming value
   is replaced. Consumers treat it as opaque.
10. **Problem types.** `type` in problem details is a URN `urn:zeroray:problem:<name>` with `<name>` in
    lowercase kebab-case (for example `urn:zeroray:problem:not-found`), never a URL, so no documentation
    host has to exist and no client dereferences it. The generic names come from
    `internal/platform/problem`; specific problems may use their own name next to a stable `code`.
11. **Secret naming.** No secret is ever named `*_id`. The portal session secret is `session_token`;
    `session_id` always names the session record. The log redaction set in `internal/platform/logging`
    matches `token` and similar words in keys, so a secret named this way is redacted by default.
12. **Recording replay and export.** Replay and export are separate operations that write `admin.replay`
    and `admin.export` audit events respectively (FR-REC-04), so the audit log tells viewing from taking a
    copy. A replay starts with `POST /recordings/{id}:replay`, which writes `admin.replay` with
    `details.replay_id` and returns a replay token; `GET /recordings/{id}/stream` serves bytes only with that
    token in the `Zeroray-Replay-Token` header (amended by #125: before, a `Range` not starting at 0 was
    served without an audit entry). A start that fails with 404 or 409 is audited as `admin.replay` with
    outcome `failure`, without a token and without `replay_id`; a 403 from role enforcement is an ordinary RBAC
    denial, not an `admin.replay` entry. Export is `POST /recordings/{id}:export`.

## Consequences

- WS1 can drive RBAC, concurrency and error handling from the document instead of hand-written tables.
- The section 4.3 callback path should be corrected in the specification to match section 6.6, and the
  section 7.2 policy example still uses slug references; both are specification edits.
- Every workstream stores IDs as `uuid` columns and generates them with a UUIDv7 generator; WS1 rejects
  client-supplied IDs.
- When `policy.json` and `audit-event.json` are stable, `admin.yaml` switches to `$ref`s to them; that change
  is additive for clients as long as the schemas accept the current examples.
