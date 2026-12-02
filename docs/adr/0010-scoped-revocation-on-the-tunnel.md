# ADR-0010: Revocation of sessions, users and applications reaches rays as scopes

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS0
- **Issue:** #20

## Context

The Edge API `Revocation` (IF-2) revokes a session, a user, an application, a grant or a ray, but the
tunnel `Revoke` (IF-3) carried only `jti`s. Each data plane replica would have to translate a session or user
revocation into the `jti`s it knows, and it does not know grants that another replica authorized. The
ray, the last line of NFR-SEC-03, would then accept them. `Revocation.keep_until` also ignored the
30-second skew that `api/spec/access-grant.md` section 3 adds to the retention of a revocation entry.

## Decision

1. IF-3 `Revoke` gains `RevokedScope` entries (a session by record ID, a user, an application), each with
   `revoked_at` and `keep_until`. A session scope revokes every grant with that `sid`, whatever its `iat`,
   because a revoked session never becomes valid again. A user or application scope revokes the grants of
   that `sub` or `app` with `iat <= revoked_at`; later grants stay valid, because the control plane keeps
   issuing grants after re-evaluating the changed user or policy. The ray matches scopes against the
   grant's own claims, so no translation is needed.
2. Ordering for user and application scopes: the issuer sets `iat` to the time it read the decision's
   inputs, truncated to the second; the control plane sets `revoked_at` to the commit time of the change,
   rounded up to the second, plus 2 seconds for clock differences between control plane replicas, whose
   clocks deployments keep within 1 second. A grant decided on stale inputs therefore always has
   `iat < revoked_at`, even when it is signed after the change or on a replica with a fast clock. Fresh grants
   in that window may be revoked as well and are authorized again.
3. IF-2 `Revocation` gains `session_id`, which the control plane MUST set with `session_token_sha256`,
   because rays see only the `sid` claim, never the token hash.
4. Retention: a `jti` entry is kept until `exp + 30 s`, a scope until `revoked_at + 330 s`. Both travel as
   `keep_until`. `RevokedGrant.expires_at` (the grant's `exp`) is renamed `keep_until` and now means
   `exp + 30 s`.
5. The data plane forwards every revocation to every connected ray. Right after `HelloAck`, after
   `replay_complete` and before opening any data stream, it sends one `Revoke` with all entries still within
   `keep_until`, even when empty; the ray rejects every `StreamOpen` until it has applied it.
6. IF-5 verification step 9 and its vectors cover the scopes.

## Consequences

- WS4 and WS5 implement the forwarding and the matching; the ray's revocation list holds both kinds.
- Scope messages go to all rays, which costs little: revocations are rare and small.
- The field rename and the new fields change IF-2 and IF-3 before G0; no implementation exists yet.
