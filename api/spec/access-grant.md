# IF-5 Access grant

- **Contract:** IF-5 (specification section 6.5)
- **Issuer:** control plane (WS3, `AccessService.Authorize` and `RenewGrant`)
- **Verifiers:** data plane (WS4, WS6) and ray (WS5)
- **Requirements:** NFR-SEC-03, NFR-HA-02, FR-CON-04, FR-POL-04, section 7.5, section 8.2, section 8.4
- **Test vectors:** [`testdata/access-grant/vectors.json`](testdata/access-grant/vectors.json), checked by
  [`../spec_access_grant_test.go`](../spec_access_grant_test.go)

An access grant is a short-lived token, signed by the control plane, that says one session may reach one
application through one ray group. The data plane carries it in every `StreamOpen` (IF-3); the
ray opens no connection to a target without a grant that passes every check in this document.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Token format

A grant is a [PASETO](https://github.com/paseto-standard/paseto-spec) version 4 `public` token
(Ed25519 signatures, no algorithm negotiation):

```text
v4.public.<base64url(payload || signature)>.<base64url(footer)>
```

| Part | Content |
| --- | --- |
| Header | The literal `v4.public.` |
| Payload | UTF-8 JSON object with the claims of section 2 |
| Signature | 64-byte Ed25519 signature over `PAE("v4.public.", payload, footer, implicit_assertion)` |
| Footer | UTF-8 JSON object `{"kid":"<key ID>"}`, required, at most 256 bytes |
| Implicit assertion | The ASCII string `zeroray/access-grant/v1`; signed but never transmitted |

- `base64url` is RFC 4648 section 5 without padding. Decoders MUST reject padding, characters outside the
  alphabet and non-zero trailing bits.
- `PAE` is the PASETO pre-authentication encoding: `LE64(n)` followed by `LE64(len(p)) || p` for each of the n
  pieces, where `LE64` is an unsigned 64-bit little-endian integer with the most significant bit cleared.
- The implicit assertion separates grants from every other PASETO token: a token signed by the same key
  without it, or with a different one, fails verification.
- A complete token is at most 4096 bytes. Verifiers reject longer input before decoding.

Implementations MAY use a PASETO library that supports v4.public with implicit assertions and footers, or
implement the format on an Ed25519 primitive and PAE. The reference verifier in the test file does the
latter with Go's `crypto/ed25519` and no third-party code.

### 1.1 Footer and key ID

The footer is the JSON object `{"kid":"<kid>"}` with exactly one member. The issuer writes it in compact
form with no whitespace. Verifiers MUST reject a missing footer, a footer that is not a JSON object, a footer
with members other than `kid`, or an empty `kid`.

The key ID is derived from the public key so that verifiers can check it:

```text
kid = base64url(SHA-256(raw 32-byte Ed25519 public key)[0:16])        (22 characters)
```

The footer is authenticated by the signature, but it is read before verification only to select the key.
A token whose footer names a key other than the one that signed it fails with `bad_signature`.

## 2. Claims

The payload is a JSON object. The issuer writes the members in the order below; verifiers MUST NOT depend on
order and MUST ignore unknown members, so new optional claims are an additive change.

| Claim | Type | Required | Meaning |
| --- | --- | --- | --- |
| `jti` | UUID string | yes | Unique grant ID; the issuer uses a UUIDv7. Key of the `access_grants` table and of the revocation list. |
| `sid` | UUID string | yes | Record ID of the user session in `sessions`. It is never the session secret or cookie value. |
| `sub` | UUID string | yes | ZeroRay user ID (`users`), not the identity provider subject. |
| `app` | UUID string | yes | Application ID. |
| `cg` | UUID string | yes | Ray group the application is assigned to. |
| `iat` | RFC 3339 date-time | yes | Issue time. The issuer writes UTC with second precision, for example `2026-11-23T10:00:00Z`. It is the time at which the issuer read the inputs of the decision (session, user, policy), truncated to the whole second, never a later time; see revocation scopes in section 3. |
| `exp` | RFC 3339 date-time | yes | Expiry. The issuer sets `exp = iat + 300 s`, or the end of the temporary grant when that is earlier and the decision depends on one (section 2.3, priority L). |
| `ctx` | string, 43 characters | yes | Context hash of section 2.1. |
| `flags` | object | yes | Feature switches for remote sessions, section 2.2. |
| `dgr` | integer | no | Degraded grace in seconds, 0 to 300; absent means 0. Section 2.3 (ADR-0042). |

UUID strings are canonical: lowercase hexadecimal in the 8-4-4-4-12 form. Verifiers check syntax only, not
the UUID version. `iat` and `exp` follow the PASETO registered claim type (a date-time string), so standard
libraries parse them.

### 2.1 Context hash (`ctx`)

```text
ctx = base64url( SHA-256( "zeroray/ctx/v1" || 0x00 || ip || 0x00 || user_agent ) )
```

- `ip` is the client IP address the data plane uses for policy evaluation (after PROXY protocol, if any),
  as ASCII in canonical text form: IPv4 dotted decimal; IPv6 in the RFC 5952 form (lowercase, longest run of
  zero groups compressed, no zone). An IPv4-mapped IPv6 address is converted to IPv4 first. This is the
  output of Go's `netip.Addr.Unmap().String()`.
- `user_agent` is the bytes of the request's `User-Agent` field value with leading and trailing spaces and
  tabs removed, or the empty string when the field is absent.
- The vector file lists inputs and expected hashes under `context_hashes`.

The data plane compares the `ctx` of the grant it holds with the hash of the current request. On a mismatch
it does not use the grant and calls `Authorize` again (section 7.5: a change of client IP or user agent
forces re-authorization). Rays do not see client context and do not check `ctx`.

### 2.2 Flags

| Member | Type | Meaning |
| --- | --- | --- |
| `clipboard` | boolean | Clipboard instructions are allowed in both directions (IF-7). |
| `file_transfer` | boolean | File and file-system instructions are allowed in both directions (IF-7). |

Both members are required. Values come from the application settings at issue time (FR-ACC-05, default
off). For `tcp` streams the flags carry no meaning but are still present. Unknown members are ignored and
treated as off.

### 2.3 Degraded grace (`dgr`)

The grace period of a grant is `exp + 30 s < now <= exp + dgr + 30 s`. A verifier that may use grace accepts
a grant in its grace period as if it were live; every other verifier rejects it with `expired` (step 7).

- The issuer writes the control plane setting `grant_degraded_grace` (IF-1
  `Settings.policy.grant_degraded_grace_seconds`, default 300, 0 disables the extension) into every grant it
  signs, as a JSON integer. Verifiers have no setting of their own.
- **Temporary access** (priority L, ADR-0069). When the decision depends on a temporary grant
  (`api/spec/policy-evaluation.md` section 4.4), the issuer writes `min(setting, max(0, not_after - exp))`
  seconds, rounded down, where `not_after` is the end of that temporary grant. Grace then never extends access
  past the approved window, also when the control plane is down. The issuer also caps the expiry:
  `exp = min(iat + 300 s, floor(not_after))`, where `floor` truncates to whole seconds, so that no grant issued
  while the temporary grant was active outlives it even if a revocation misses it (ADR-0069 decision 7). When
  the capped `exp` is not after `iat`, the PDP denies as if the temporary grant did not exist instead of issuing
  a grant. A grant whose `exp` was capped (is earlier than `iat + 300 s`) is a **capped grant**: the Edge API
  `AccessGrant.renew_after` of a capped grant equals its `expires_at`, and the data plane never calls
  `RenewGrant` for a grant before its `renew_after` (section 4). A capped grant is thus renewed at most once,
  at its end, where the renewal denies unless the user has access without the temporary grant. Verifiers are
  unchanged: the rules of section 3 (`exp > iat`, `exp - iat <= 300 s`) already accept the shorter lifetime.
- The **ray** may use grace only while the control-plane-signed `RayConfig` it currently applies
  (IF-3, the newest it has accepted) has `issued_at <= exp` of the grant: it has seen no sign of the control
  plane since the grant expired. Both times come from the control plane's clock, so no skew applies. The
  control plane re-signs every group's configuration at least every 60 seconds while it runs (a new
  `revision`, same content when nothing changed), so behind a healthy control plane grace is off within
  about a minute of `exp` (ADR-0042). The ray logs and counts every stream it accepts in a grace
  period, with the `jti`. In addition:
  - `issued_at` never decreases as `revision` grows (the control plane writes the later of its clock and the previous
    `issued_at`; its replicas keep clocks within 1 second, ADR-0042). The ray rejects a configuration whose `issued_at` is earlier than that of
    the configuration it applies, as it rejects a lower `revision`.
  - The ray persists the `revision` and `issued_at` of the configuration it applies with its
    enrollment state, and after a restart applies no configuration with a lower `revision` or an earlier
    `issued_at` than the persisted one, so an old envelope replayed after a restart cannot turn grace back
    on.
  - A ray that holds no configuration (it never accepted one, or its persisted state is lost) uses
    no grace.
- The **data plane** may use grace only while it cannot reach the control plane (specification section 5.4,
  degraded mode, NFR-HA-02). While the control plane is reachable it renews grants (section 4) and treats a
  grant past `exp + 30 s` as expired; it never sends a grant in its grace period to a ray then.
- Steps 8 and 9 apply unchanged to a grant in its grace period.

## 3. Verification

A verifier holds:

- the grant verification keys from configuration: at most two `GrantKey` entries (current and previous),
  each with `kid`, raw 32-byte Ed25519 public key and the validity window `not_before`..`not_after`. The data plane receives them in `ConfigService.WatchConfig` (IF-2), the
  ray in the control-plane-signed `ConfigUpdate` (IF-3);
- the local application allow-list: for a ray, the applications assigned to its group and its own
  group ID; for the data plane, the applications in its configuration snapshot and the ray group of
  each;
- the revocation list from `AccessService.WatchRevocations` (data plane) or `Revoke` control messages
  (ray). It holds two kinds of entries: revoked grants by `jti`, and revoked scopes (a session by its
  record ID `sid`, a user by `sub`, an application by `app`), each with the time `revoked_at` (ADR-0010):
  - A **session** scope revokes every grant with that `sid`, whatever its `iat`. A revoked session never
    becomes valid again, so no later grant for it is legitimate.
  - A **user** or **application** scope revokes every grant of that `sub` or `app` with `iat <= revoked_at`.
    Later grants stay valid, because the control plane keeps issuing grants after re-evaluating the changed
    user or policy (`REVOCATION_REASON_USER_CHANGED`, `POLICY_CHANGED`).
  - **Ordering.** A grant decided on inputs read before a change commits must be covered. The issuer sets
    `iat` to the time it read the decision's inputs, truncated to the second (section 2). The control plane
    sets `revoked_at` to the commit time of the change, rounded up to the next whole second, plus 2 seconds,
    the largest allowed clock difference between control plane replicas. Deployments keep the replicas'
    clocks within 1 second (NTP), so a stale grant always has `iat < revoked_at`; a fresh grant issued in
    the same few seconds may be revoked too and is simply authorized again.

Verifiers MUST apply the checks in this order and stop at the first failure. The order matters only for the
reported code; every failure rejects the grant.

| Step | Check | Rejection code |
| --- | --- | --- |
| 1 | Token at most 4096 bytes, starts with `v4.public.`, has exactly a payload part and a footer part, both valid base64url, payload part at least 64 bytes | `malformed` |
| 2 | Footer is at most 256 bytes and is a JSON object with exactly one non-empty string member `kid` | `malformed` |
| 3 | `kid` names one of the keys the verifier holds | `unknown_key` |
| 4 | `not_before - 30 s <= now <= not_after + 30 s` for the key named by `kid` | `key_not_valid` |
| 5 | Ed25519 signature verifies over `PAE("v4.public.", payload, footer, "zeroray/access-grant/v1")` | `bad_signature` |
| 6 | Payload is a JSON object; all required claims present with the types of section 2; `exp > iat`; `exp - iat <= 300 s`; `iat <= now + 30 s`; `dgr`, if present, an integer from 0 to 300 | `invalid_claims` |
| 7 | `now <= exp + 30 s`, or `now <= exp + dgr + 30 s` for a verifier that may use grace (section 2.3) | `expired` |
| 8 | `app` is in the local allow-list and `cg` is the expected ray group (the ray's own group; for the data plane the application's group in the snapshot) | `application_not_allowed` |
| 9 | `jti` is not in the revocation list, `sid` has no session scope entry, and no user or application scope entry for `sub` or `app` has `revoked_at >= iat` | `revoked` |

- **Clock skew.** The allowed skew is 30 seconds in both directions. A grant is still accepted at exactly
  `exp + 30 s` and rejected one second later (vectors `inside_skew` and `outside_skew`).
- **Key validity window.** Every key carries the window in which it may sign (`GrantKey.not_before` and
  `not_after`, IF-2 and IF-3): 48 hours, 24 as current and 24 as previous signing key. The window bounds the
  damage of a key that a verifier failed to drop, for example because configuration updates stopped
  reaching it. The same 30-second skew applies (vectors `key_not_yet_valid` and `key_expired`). For grants
  the check runs on every verification. For `SignedMessage` envelopes (IF-3 `ConfigUpdate`,
  `RemoteConnectionParameters`) the window check and the signer certificate checks run once, when the
  envelope is received. A ray keeps running on the configuration it has already accepted and stored
  even after the signing key's window or the signer certificate has expired (specification section 5.5:
  rays keep working on their existing configuration while the control plane is unreachable); it never
  re-verifies stored configuration against the clock. Only a newly received envelope must pass.
- **Unknown keys.** A verifier never fetches keys on demand; it rejects an unknown `kid` and relies on the
  next configuration update.
- **Revocation list.** A `jti` entry stays in the list until `exp + 330 s` of the grant it names (the longest
  grace of 300 s plus the skew, whatever the grant's own `dgr`, so the control plane need not know it); after
  that the grant fails step 7 anyway. A scope entry stays until `revoked_at + 630 s` (the longest grant
  lifetime of 300 s, the longest grace of 300 s and the skew), because every grant it covers has failed step 7
  by then. Rays match scope
  entries against the claims of the grant itself, so they need no translation from sessions or users to
  `jti`s and also catch grants that a different data plane replica authorized. Both kinds carry this time
  as `keep_until` (IF-2 `Revocation`, IF-3 `RevokedGrant` and `RevokedScope`).
- **Reporting.** The ray answers a failed check with `StreamReject` carrying the rejection code
  (IF-3). Verifiers log the code, `jti` (if parsed) and `kid`, never the token itself.
- **Data plane use.** The data plane verifies grants it receives from `Authorize` and `RenewGrant` with the
  same steps before caching them, so a configuration mismatch shows up at the edge before the ray.

## 4. Issuing, renewal and key rotation

- **Signing key.** One Ed25519 key pair at a time is the *current* signing key. The private key lives in
  the PKCS#11 token (section 5.14, FR-CRT-04); the control plane never exports it.
- **Lifetime.** Every grant lives 300 seconds, plus its degraded grace (section 2.3) for verifiers that may
  use it; a grant that depends on a temporary grant lives shorter when its `exp` is capped at the temporary
  grant's end (section 2.3, priority L). `RenewGrant` re-evaluates the policy and issues a new grant
  with a new `jti`; it never extends an existing one. The data plane never renews a grant before its Edge API
  `renew_after`, and renews it at the latest 60 seconds before `exp`, except a capped grant, whose
  `renew_after` equals `exp` and which it renews at `exp` (section 2.3).
- **Rotation.** The control plane generates a new key pair every 24 hours and publishes it with
  `not_before = T` and `not_after = T + 48 h`. At rotation time `T`:
  1. the configuration changes to `{new key (current), old current key (previous)}`; the key that was
     previous before is removed;
  2. the control plane keeps signing with the old key until `T + 60 s`, so the new public key reaches all
     verifiers before the first grant signed with it;
  3. from `T + 60 s` every grant is signed with the new key.

  Grants signed with a removed key are at most 5 minutes old when their key is removed 24 hours later, so
  rotation never rejects a live grant. A verifier therefore never needs more than two keys.
- **Emergency rotation.** An administrator action that replaces both keys at once rejects all outstanding
  grants; data planes then renew through `Authorize`. This is the intended effect.

## 5. Test vectors

[`testdata/access-grant/vectors.json`](testdata/access-grant/vectors.json) contains:

- three Ed25519 keys named `current`, `previous` and `retired`. Each seed is
  `SHA-256("zeroray TEST-ONLY access-grant key: " || name)`. These keys are public and for tests only;
- the verifier state: the two keys it holds (`current`, `previous`) with their key IDs and validity windows,
  its ray group, its allow-list and its revocation list (`revoked_jtis` and `revoked_scopes`);
- context hash inputs and outputs;
- the cases below, each with the token, the verifier's clock (`now`), whether the verifier's role allows grace
  (`grace`, section 2.3: a ray, or a data plane that cannot reach the control plane; omitted means
  false), whether the verifier is a ray (`ray`; omitted means false), for ray
  cases the `issued_at` of the signed configuration it applies (`config_issued_at`; grace applies only when
  it is present and not after `exp`, a ray without it holds no configuration), and the expected outcome (`valid` or a
  rejection code). Valid cases also list the expected decoded claims.

| Case | Expected |
| --- | --- |
| `valid` | `valid` |
| `valid_previous_key` | `valid` |
| `bad_signature` | `bad_signature` |
| `payload_tampered` | `bad_signature` |
| `kid_mismatch` | `bad_signature` |
| `missing_implicit_assertion` | `bad_signature` |
| `expired` | `expired` |
| `outside_skew` | `expired` |
| `inside_skew` | `valid` |
| `wrong_application` | `application_not_allowed` |
| `wrong_ray_group` | `application_not_allowed` |
| `revoked_jti` | `revoked` |
| `revoked_session` | `revoked` |
| `revoked_user` | `revoked` |
| `revoked_application` | `revoked` |
| `session_revoked_before_issue` | `revoked` |
| `revoked_at_issue_time` | `revoked` |
| `issued_after_revocation` | `valid` |
| `unknown_kid` | `unknown_key` |
| `key_not_yet_valid` | `key_not_valid` |
| `key_expired` | `key_not_valid` |
| `lifetime_too_long` | `invalid_claims` |
| `issued_in_future` | `invalid_claims` |
| `missing_flags` | `invalid_claims` |
| `wrong_version` | `malformed` |
| `missing_footer` | `malformed` |

The list `degraded_cases` holds the cases of the degraded grace (section 2.3, ADR-0042). It is separate so that
verifiers written before ADR-0042 keep passing `cases` until they implement `dgr`; every verifier MUST pass
both lists once it does (WS3 issuer self-check, WS4, WS5).

| Degraded case | Expected |
| --- | --- |
| `grace_live` | `valid` |
| `grace_within` | `valid` |
| `grace_end` | `valid` |
| `grace_beyond` | `expired` |
| `grace_not_allowed` | `expired` |
| `grace_without_dgr` | `expired` |
| `grace_partial` | `expired` |
| `grace_revoked` | `revoked` |
| `grace_zero` | `expired` |
| `grace_older_config` | `valid` |
| `grace_config_at_exp` | `valid` |
| `grace_newer_config` | `expired` |
| `grace_scope_revoked` | `revoked` |
| `grace_negative` | `invalid_claims` |
| `grace_exponent` | `invalid_claims` |
| `grace_fraction` | `invalid_claims` |
| `grace_too_long` | `invalid_claims` |
| `grace_not_integer` | `invalid_claims` |

Ed25519 signatures are deterministic, so the generator reproduces the file byte for byte. The test fails if
the committed file differs from the generator output. To regenerate after a deliberate change:

```sh
go test ./api -run TestAccessGrantVectors -args -update-grant-vectors
```

Every verifier implementation (WS3 issuer self-check, WS4, WS5) MUST pass all cases.
