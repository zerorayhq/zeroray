# ADR-0019: Grant signing keys, session lookup and token hashes in the policy engine

- **Status:** accepted (owner, 2026-11-23, for milestone M1); points 1 and 3 superseded by the revision below
- **Date:** 2026-11-23
- **Workstream:** WS3
- **Issue:** #32

## Context

WS3 signs access grants (IF-5), answers the Edge API `AccessService` (IF-2) and streams revocations. Three
points are open in the specification:

1. Section 5.14 keeps the grant signing key inside the PKCS#11 token and allows a software key wrapped by an
   HSM key as a fallback "selected by configuration and recorded in an ADR". The contracts do not yet offer an
   Ed25519 signing operation on the PKCS#11 token (`GrantKeySource` returns keys, not signatures), and the
   rotation in section 7 needs several replicas to agree on the active key.
2. `AuthorizeRequest` carries the session token, but the session contract (`SessionReader`) resolves sessions by
   record ID, not by token.
3. An IF-2 `Revocation` of a session must carry the SHA-256 of the session token, but a revocation is issued by
   session ID (logout, admin action), when the token is no longer at hand.

## Decision

1. **Grant keys.** For milestone M1 the policy engine uses the fallback of section 5.14 only: it generates an
   Ed25519 key in software every 24 hours, seals the private key with the platform envelope (AES-256-GCM under
   the PKCS#11 master key, additional data `zeroray/grant-key/v1:<kid>`) and stores it in `grant_keys` with a
   48-hour validity. One replica rotates under a PostgreSQL advisory lock; a new key starts signing 60 seconds
   after it is published, so data planes fetch it before the first grant. Signing goes through the
   `grant.Signer` interface, so in-token Ed25519 signing replaces the software signer without changing the PDP
   once WS0 adds a PKCS#11 signing contract. Selecting between the two by configuration arrives with that
   contract.
2. **Session lookup.** The PDP resolves the session token through `AuthService.GetSession` of WS2 (the
   `SessionResolver` interface is satisfied by `edgev1.AuthServiceServer`), in process. An invalid or expired
   session is `UNAUTHENTICATED`; an unreachable resolver is `UNAVAILABLE` (fail closed).
3. **Token hashes.** Each authorization stores the SHA-256 of the session token per session ID in
   `policy_session_tokens`. `RevokeSession` uses the stored hash. When it finds none, the PDP has issued no
   grant for that session yet, and no token-hash revocation is written. To close the window between the PDP's
   session lookup and storing the hash, the PDP looks the session up again after storing the hash on every
   decision, and issues no grant if the session has ended. Rows are pruned 24 hours after last use.
4. **Trace paths.** Decision traces name nodes by path from `/root`, with array indices for `all`/`any`
   children, `not` for negation and `ref:<policy-id>` for sub-policies, for example `/root/all/1/ref:<id>/any/0`.
5. **Size limit.** A policy with its sub-policies expanded may have at most 1,024 nodes (`policy.MaxNodes`).
   The schema limits each array to 64 items and depth to 8, which still allows chains of references that
   expand to hundreds of thousands of nodes and are evaluated on every decision. Saving such a policy fails
   validation.
6. **Revocation replay.** `WatchRevocations` replays every revocation in effect and ignores `after_sequence`,
   because `bigserial` sequences can commit out of order. Revocations caused by a policy change commit in the
   same transaction as the change, with `revoked_at` taken from the database clock just before the commit.

## Consequences

- Until the PKCS#11 signing contract exists, the grant private key is in process memory while it signs;
  keys that are no longer published are dropped from memory. This is
  weaker than section 5.14 and is a gate item for M3; the change request is raised on issue #32.
- WS2 must keep `GetSession` usable in process; the composition root (WS1) wires it into `policy.Config`.
- Revisit point 3 if WS2 starts publishing token hashes itself.
- Point 6 takes `revoked_at` from the PostgreSQL clock while grants take `iat` from the control plane clock, so
  the database host must follow the same NTP discipline as the control plane replicas (ADR-0010 assumes clocks
  within 1 second).

## Revision 2026-11-23: issue #51 contracts

The contract change of issue #51 (PR #63) supersedes points 1 and 3 and narrows point 2:

- **Point 1 is superseded.** WS11 owns the grant signer key in the PKCS#11 token, rotates it and publishes the
  verification keys (`contracts.GrantSigner`, `contracts.GrantKeySource`, ADR-0014). The PDP builds the grant
  payload (`grant.Payload`) and calls `GrantSigner.SignGrant`; it holds no key. A signer failure is an audited
  `DENY_REASON_ERROR` denial. Migration `0006_policy_engine_contracts.sql` drops `grant_keys`. The software
  fallback of section 5.14, if ever needed, belongs to WS11. The first consequence above no longer applies.
- **Point 3 is superseded.** `RevokeSession` takes the token hash from `SessionReader.SessionTokenHash` (WS2),
  which knows it for every session, so the PDP no longer stores hashes or looks the session up twice; a logout
  while a decision runs writes a session revocation whose `revoked_at` follows the grant's `iat`. The same
  migration drops `policy_session_tokens`.
- **Point 2 stays for the session view.** The PDP still resolves the presented token with
  `AuthService.GetSession`, because the `adminapi.Session` that `SessionReader.SessionByTokenHash` returns carries
  no groups, and group rules need them. If `SessionReader` gains the group list, the PDP switches to it.
- `created_by` and `updated_by` come from `contracts.PrincipalFromContext` instead of a configured function.
