# ADR-0094: Ray trust: enrollment pinning, signed ray revocation and signed root rotation

- **Status:** accepted
- **Date:** 2026-12-31
- **Workstream:** WS0 (contracts), with WS5 (ray, tunnel server), WS11 (signing, CA rotation), WS1 (Admin API,
  Edge API), WS4 (Edge relay, portal pages on application hosts), WS7 (admin UI), WS8 (portal pages)
- **Issue:** #26 (former tracker issue 52, review of former PR 44); contract change
- **Amends:** ADR-0015 decisions 4 and 7, ADR-0047 decisions 3 and 7 and its amendment of 2026-12-31 (gap 1),
  ADR-0003 decision 5 (verification time of one payload type)

## Context

The data plane is the component most likely to be compromised (section 8). Three gaps let a data plane change
what a ray trusts or does, and a fourth loses a user's path:

1. **Enrollment is trust on first use.** The ray takes `ca_bundle_pem` from the relayed IF-4 enrollment response as
   its trust anchors (ADR-0003 decision 5, ADR-0015 decision 7). A data plane that is already compromised can hand a
   new ray a rogue CA bundle, and then sign that ray's configurations itself.
2. **Ray revocation is unsigned.** Any data plane can send `Revoke{ray_revoked}` or `Close{CLOSE_CODE_REVOKED}`, and
   the ray writes its persistent `revoked` marker and needs a new enrollment token.
3. **Rays never learn a new component CA root.** A relayed renewal cannot move the anchors (NFR-SEC-03), so after a
   root switch a ray that was not enrolled again inside the publish window loses signed configuration updates within
   about a day, credential injection at its next renewal and its tunnel when its certificate expires (ADR-0047
   amendment, gap 1). An emergency rotation needs every ray enrolled again.
4. **`/.zeroray/denied?reason=pending` loses the requested path** on an application host, so the waiting page
   retries `/`.

The control plane already signs ray configurations and remote parameters with `SignedMessage` (ADR-0003), and
ADR-0009 carries a new root through the audit chain in a message covered by a signature under the old root. The
same pattern closes gaps 2 and 3. Admin API v1 is frozen (ADR-0083), so every change must be additive, and rays and
data planes of the previous release must keep working during an upgrade (NFR-OPS-01).

## Decision

### 1. CA fingerprints bound to the enrollment token (IF-1, IF-4)

1. `EnrollmentToken` gains the read-only, optional `ca_fingerprints`: lower-case hex SHA-256 of the DER of each root
   that may issue the token's certificate while the token is valid, recorded at creation: the current root first,
   then a published root, if any (at most two). It is returned on create, get and list. It is public and not secret.
   For data plane tokens the first value is the join pin (`dataplane.edge.joinCAFingerprint`), which today has no
   API source.
2. The ray takes them as the setting `ZERORAY_ENROLLMENT_CA_FINGERPRINTS` (comma or space separated). A pinned ray
   keeps of `ca_bundle_pem` only the pinned roots, refuses the response when none matches, applies the signed root
   rotations of the new optional IF-4 `EnrollResponse.root_rotations` against those anchors (in ascending `issued_at`
   order, skipping entries that fail), and refuses the issued certificate unless it chains to the result. A refusal
   is permanent (the token is consumed). Without a pin the ray keeps the whole bundle as today. The reference is
   `raytrust.VerifyEnrollment`.
3. `root_rotations` covers a switch between token creation and enrollment (an emergency rotation, since a planned
   publish window is 21 days and a token lives at most 24 hours). The control plane fills the new Edge API
   `EnrollResponse.root_rotations` (field 8) with the messages of `TrustBundle.ray_root_rotations`, and the data plane
   relays each entry unchanged into the IF-4 response. The request is unchanged: the ray does not send its pin,
   because a data plane could strip it and the control plane could not enforce it.

### 2. Signed ray revocation (IF-3, IF-2)

1. New payload `zeroray.tunnel.v1.RayRevocation{ray_id, revoked_at, issued_at}`, signed by the control plane signing
   key like every `SignedMessage`.
2. The control plane sets it as `Revocation.signed_ray_revocation` on every `ray_id` revocation of
   `WatchRevocations`, including replays of revocations recorded before this change (signed on first replay,
   `issued_at` then).
3. The data plane relays it unchanged in the new `Revoke.ray_revocation` (always together with `ray_revoked = true`)
   and in the new `Close.ray_revocation` when it refuses a revoked ray with `CLOSE_CODE_REVOKED` during the
   handshake.
4. The ray verifies it against its anchors with the signer chain validated **at `issued_at`** instead of the time of
   receipt, with `issued_at` not later than its clock plus 30 seconds, and `ray_id` equal to its own. Then it closes
   every tunnel and writes the `revoked` marker. Validating at `issued_at` lets a ray that reconnects after its
   revocation verify a message whose signer certificate has since expired. It does not let anybody backdate: a
   signing key is destroyed once its certificate has expired (section 5.14), as ADR-0009 already relies on for
   checkpoints. A revocation never ends and ray IDs are never reused, so replay is harmless and the message has no
   expiry. This is the only payload type with this exception to ADR-0003 decision 5. The price: a signing key that
   leaked before it was destroyed becomes a kill switch for every ray that trusts its root, until that root retires.
   That is a denial of service only; the key grants nothing else it could not already sign while valid.
5. Without a verified `ray_revocation`, `ray_revoked = true` and `CLOSE_CODE_REVOKED` end only the tunnel they came
   on; the ray keeps its other tunnels and its identity and reconnects with backoff. A data plane can always close
   its own tunnel, so this gives it nothing new. The revocation is still enforced where it matters: the data plane
   refuses the revoked ray's certificate and ID (FR-CON-05).
6. **Known limitation.** A revocation signed after a root switch verifies only for a ray that holds the new root. The
   data plane refuses a revoked ray during the handshake, before any `TrustUpdate`, so a revoked ray that missed the
   switch cannot verify `Close.ray_revocation`. It serves no traffic, because every data plane refuses it, but it
   retries with backoff until its certificate expires instead of stopping for good. Endorsement certificates are
   deliberately not widened to sign revocations to close this gap (decision 3.2).

### 3. Signed root rotation for rays (IF-3, IF-2)

1. New payload `zeroray.tunnel.v1.RootRotation`:
   - `root_certificate`, the new root (DER);
   - `previous_root_sha256`, the root it replaces, which binds the rotation to that root;
   - `phase`, one of `PUBLISHED`, `SWITCHED`, `RETIRED` or `WITHDRAWN`;
   - `sign_from` and `retire_after`, informational copies of ADR-0047's times;
   - `issued_at` and `expires_at`, at most 48 hours apart;
   - `emergency`, informational;
   - for `RETIRED`, `trusted_root_sha256`, the complete set of roots the ray keeps. The control plane computes it at
     every signing, re-signings included, as the live roots of that moment: the new root and every root that is
     published or switched to in another rotation.
2. **Endorsing root.** `PUBLISHED`, `SWITCHED` and `WITHDRAWN` must verify against the previous root, and `RETIRED`
   against the new root. In both cases it is a root the ray already holds, so a data plane alone cannot inject a root
   (a compromised root is another matter, see decision 3.10). Before the switch the signer certificates come from the
   previous root anyway. From the switch until the previous root retires, WS11 also issues each new signing key an
   **endorsement signer certificate** from the previous root: same key and validity, id-kp-documentSigning only, but
   its own identity `spiffe://zeroray/signer/root-endorsement` (`mtls.RootEndorsementID`). Only the `RootRotation`
   check accepts that identity; `mtls.VerifySigner` and every other SignedMessage and grant check refuse it, so an
   endorsement certificate cannot sign a configuration, remote parameters, a grant or a ray revocation. The
   endorsement identity is accepted for every `RootRotation` phase, `RETIRED` included. That is harmless: the
   certificate certifies the same control plane signing key as the grant signer, held only in the PKCS#11 token,
   and the message must still verify against the endorsing root the phase names, which the ray already holds. So it
   lets nobody sign a rotation that the grant signer could not sign. WS11 stops
   issuing these certificates so that the last one has expired by `retire_after`, and does not count them as leaves
   that hold the previous root back (ADR-0047 decision 4).
3. **Ray effect.**
   - `PUBLISHED` and `SWITCHED` add the new root.
   - `RETIRED` drops every anchor that is not in `trusted_root_sha256`. This also removes a root that a compromised
     retired root endorsed, as long as its holder did not also self-retire (decision 3.10).
   - `WITHDRAWN` removes a new root that never signed. An emergency rotation supersedes a published root this way.
4. **Replay protection.** Per new root the ray persists the phase and `issued_at` it applied, and accepts only a
   later `issued_at`. Phases move forward only: any phase first; after `PUBLISHED` any phase, a re-signed `PUBLISHED`
   included; after `SWITCHED` a re-signed `SWITCHED` or `RETIRED`; after `RETIRED` or `WITHDRAWN` only the same
   phase again. So a withdrawn root never comes back, and a root that has signed is never withdrawn. Expired signer
   certificates and `expires_at` stop old messages anyway.
5. **Order.** The ray applies the entries of one `TrustUpdate`, and of IF-4 `root_rotations`, in ascending
   `issued_at` order, whatever order they arrive in, and skips entries that fail. In addition, `RETIRED` never
   removes a root whose applied rotation has a later `issued_at` than the `RETIRED` message itself, because the
   trusted set (computed at signing time, decision 3.1) could not list a root that was not live yet. Example: a
   `RETIRED` of rotation A to B signed before rotation B to C was published lists only B. Sorting covers both in one
   `TrustUpdate`, and the `issued_at` rule covers the older `RETIRED` arriving in a later `TrustUpdate` after the
   `PUBLISHED` of C was applied; in both cases C stays.
6. **Distribution.**
   - The control plane lists one message per rotation in the new Edge API `TrustBundle.ray_root_rotations`. It lists
     a rotation from its publish phase until 30 days after its end (retirement or withdrawal), which is the longest
     ray certificate lifetime. It signs each message again at every signing key rotation and every phase change.
   - The data plane relays the list unchanged in a new control message, `TrustUpdate`. It sends it right after
     `HelloAck` and before both `ConfigUpdate` and the initial `Revoke`, so an offline ray learns the root before it
     verifies a configuration or a ray revocation signed under that root, and again whenever the list changes. The
     tunnel suite checks this order (`RunTunnelDataPlane` with `RootRotations`).
7. **Catch-up of a ray that was offline during the publish window.** Its certificate from the previous root still
   lets it connect: the data plane trusts every live root, and the ray verifies the data plane's public certificate
   against the system roots, not the component CA. After `HelloAck` it gets the `SWITCHED` message signed under the
   endorsement certificate, adds the new root, then accepts the configuration and its next renewal. A ray that stays
   offline past its certificate expiry needs a new enrollment, as before.
8. **Capability.** `TrustUpdate` is a new `ControlMessage` case. A ray built before it decodes the case as an unset
   oneof and closes the tunnel with `CLOSE_CODE_PROTOCOL_ERROR`. Rays that implement this ADR therefore announce the
   `Hello` capability `trust.root-rotation`, and the data plane sends `TrustUpdate` only to them.
9. **Effect on ADR-0047.** A planned or automatic rotation keeps every ray that connects at least once between
   publish and the end of its certificate's life, with no re-enrollment. Once WS5 and WS11 ship this, the publish
   window for rays could shrink to the configuration revision delay. This ADR does not change the default of 21
   days, because rays built before this ADR still depend on enrollment inside the window.
10. **Root compromise is not repaired by these messages.** While a root is compromised, its holder can sign
    `RootRotation` messages as the control plane would, and any ray it reaches through a compromised data plane can
    be captured for good. Two examples: it signs `PUBLISHED{X, previous = O}` under the compromised root O and then
    its own `RETIRED{X, trusted = [X]}` under X, so the ray drops O and the legitimate emergency root E and trusts
    only X; or it sends `WITHDRAWN{E, previous = O}` first, so the legitimate `SWITCHED` of E is refused forever. The
    ray cannot tell these from the control plane's messages. Therefore, after an emergency rotation, every ray that
    was reachable through a possibly compromised data plane while the root was compromised must be enrolled again
    (with the new fingerprints); that is the recovery, not the signed messages. The emergency `SWITCHED` and the
    `RETIRED` that follows keep the remaining rays working without re-enrollment: rays that the attacker did not
    reach, for example because every data plane on their path stayed honest. `RETIRED` pruning protects only against
    roots that a compromised root endorsed without also self-retiring them.

### 4. `return_to` on the denied page (IF-6)

`GET /.zeroray/denied` gains the optional query parameter `return_to`: a path with an optional query on the same
host, validated like `return_to` of `/.zeroray/auth` and `/.zeroray/login`, at most 2048 bytes. A value under the
reserved prefix `/.zeroray/` is refused as well, and an invalid, reserved or missing value is replaced by `/`. The
page embeds `return_to` only escaped for its context (attribute or text, never inline script or a `javascript:`
URL), under the unchanged Content Security Policy of the reserved pages. The data plane sets it to the original request's path and query on a denial. The
waiting page of reason `pending` retries by loading it. Reason `second_factor_required` passes it to
`/.zeroray/login`. Other reasons ignore it. It can never name another host, so it is no open redirect.

## Compatibility

All changes are additive: new optional fields, one new message case behind a capability, new payload types, one new
optional query parameter, and one new optional response property each in IF-1 and IF-4. `buf breaking` against
v0.1.0 and the oasdiff check pass. `enroll.yaml` and `portal.yaml` move to 1.1.0; `admin.yaml` is already 1.1.0
since the baseline. Clusters are upgraded before rays (section 6.3).

| Situation | Behaviour |
| --- | --- |
| Old ray, new data plane: ray revocation | The data plane sends `ray_revoked = true` and `ray_revocation`. The old ray ignores the unknown field and stops for good on the bool, as today. On `CLOSE_CODE_REVOKED` it writes the marker as today. |
| New ray, new data plane: ray revocation | The ray verifies `ray_revocation` and stops for good. The bool alone ends only that tunnel. |
| New ray, data plane or control plane without signing (during the cluster upgrade) | A real revocation still closes the tunnel and the data plane refuses reconnects, so the ray cannot serve traffic. It only lacks its local marker until the control plane replays the revocation in signed form. |
| Old ray, new data plane: root rotation | The ray does not announce `trust.root-rotation` and gets no `TrustUpdate`. It keeps today's behaviour: it must be enrolled again inside the publish window (ADR-0047 amendment, gap 1). |
| New ray, old data plane | No `TrustUpdate`, no signed revocation. The ray behaves like an old ray for rotation, and for revocation as in the cluster-upgrade row. Not a supported long-term state. |
| Old data plane, new control plane | The new Edge API fields are unknown to the data plane and dropped. Nothing new is relayed. |
| New pinned ray, old data plane, after an emergency switch | The IF-4 response carries no `root_rotations`, and the issued certificate chains to a root the ray did not pin, so the ray refuses the response permanently. The token is consumed; the operator creates a new token (whose fingerprints name the new root) after the data plane is upgraded, or enrolls without a pin. |
| Old ray, IF-4 `root_rotations` and IF-1 `ca_fingerprints` | Unknown JSON fields are ignored. Without a pin the ray enrolls as today. |
| Old portal pages, IF-6 `return_to` | The parameter is ignored and the page retries `/` as today. |

The data plane therefore always sends both revocation forms. It sends `TrustUpdate` only to capable rays and never
sends it on a version-1 tunnel that lacks the capability. No IF-3 protocol version change is needed.

## Alternatives considered

- **Re-sign ray revocations continuously instead of validating at `issued_at`.** This needs a growing set of
  signatures and a new Edge API sequence entry for each revoked ray at every key rotation, for no gain over the
  key-destruction rule that ADR-0009 already depends on.
- **Put root rotations in `ConfigUpdate` instead of a new case.** Old rays verify `ConfigUpdate.config` on every
  frame. A frame that only carries rotations would need a configuration as well, and would tie the rotation to the
  group configuration revision. The capability is clearer.
- **A full trust-anchor set in every message instead of phases.** This is simpler to apply, but it loses the binding
  to the root being replaced. A ray could then be moved from any held root to any set by one message. Phases with a
  named endorsing root keep each step small, and `RETIRED` still carries the full set at the point where pruning
  matters.
- **Pin by sending the fingerprint in the IF-4 request.** A relaying data plane can strip it, and it would need a
  new request property on a schema with `additionalProperties: false`, which old control planes refuse.

## Consequences

- `internal/contracts/raytrust` is the reference for the ray rules (`PinRoots`, `VerifyEnrollment`,
  `VerifyRayRevocation`, `Anchors.ApplyRootRotation`, `Anchors.ApplyRootRotations`). `contracttest.RunRayTrust`
  checks an implementation of them. `contracttest.RunTunnelRay` with `WithRayTrust` checks the ray's tunnel
  behaviour: the capability, unsigned and signed `Revoke` and `Close`, and a `TrustUpdate` with a bad entry. These
  checks stay off until WS5 implements this ADR. `fakes.NewComponentCA` builds signed messages, endorsement
  certificates and ray certificates. The fake tunnel data plane relays `TrustUpdate` to capable rays and closes
  with a given `Close`, and `RunTunnelDataPlane` checks the relay order when `RootRotations` is set.
  `mtls.VerifySignerAt` validates a signer chain at a given time, and `mtls.VerifySignerIdentity` with
  `mtls.RootEndorsementID` accepts endorsement certificates.
- WS5, WS11, WS1, WS4, WS7 and WS8 implement it in follow-up issues; until then the behaviour on `main` is
  unchanged, and the threat-model entries stay gaps.
- **Status (issue #427):** implemented on the control plane side. WS11 records the token fingerprints, signs
  `RayRevocation` at revocation and on the first replay (stored in `ray_revocation_messages`, identical on every
  later replay), signs and lists one `RootRotation` per rotation with the live roots as `trusted_root_sha256` at each
  signing, and issues endorsement certificates from the previous root for the active signing key between the switch
  and `retire_after`. WS1 returns `ca_fingerprints` in the Admin API, adds `signed_ray_revocation` to
  WatchRevocations (`edgeapi.SignRayRevocations`) and distributes `ray_root_rotations` in the snapshot and in
  `replace_trust_bundle`. Endorsement certificates are issued only from a previous root (decision 3.2), so a
  `RETIRED` message after a forced retirement right after an emergency rotation waits for the next signing key
  rotation. Signing happens only in the signer job (every minute) and in the rotation and retirement steps, which
  publish a configuration revision when a message or the list changes; the trust bundle and the enrollment response
  only read the stored messages, so every replica serves what a revision announced. `issued_at` never decreases for
  one root. A message that can no longer be signed leaves the list when it expires, before the 30 days of decision
  3.6: a `WITHDRAWN` message once the previous root retired, and the `RETIRED` message of a rotation whose new root
  retired too. This is harmless, because a ray that follows the later retirement drops those roots (they are not in
  its trusted set), and a message signed under a retired root cannot verify at such a ray. The ray side (WS5, #428)
  and the relay (WS4) follow.
- Residual risks:
  - While a root is compromised, any ray reachable through a compromised data plane can be captured for good, by a
    self-retired root of the attacker or a withdrawal of the legitimate emergency root (decision 3.10). Such rays
    must be enrolled again after the emergency rotation. `RETIRED` pruning removes only roots that the compromised
    root endorsed without also self-retiring them.
  - A signing key that leaked before it was destroyed can revoke any ray that trusts its root, until that root
    retires (decision 2.4). It is a denial of service only.
  - A revoked ray that missed a root switch retries until its certificate expires (decision 2.6).
  - A compromise of the signing key while it is valid remains a control plane compromise (section 8.1).
