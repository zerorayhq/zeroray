# ADR-0047: Component CA root rotation

- **Status:** accepted
- **Date:** 2026-11-25
- **Workstream:** WS11
- **Issue:** #114, #52; WS1 wiring in #132. The design in #114 note 1819 was approved by the orchestrator.

## Context

Section 5.11 says the internal CA "rotation is automatic". ADR-0014 decision 1 left root rotation for M2. The
component CA is a single-level root with `MaxPathLen 0`. A new root therefore cannot be cross-signed under the old
one, because an intermediate under a pathlen-0 root does not verify, so the new root has to reach every peer before
anything presents a certificate that the new root issued. Peers learn the roots in different ways:

- Data planes get every valid root in each configuration revision (`TrustBundle`).
- Rays get `ca_bundle_pem` only at enrollment and renewal (IF-4). They renew at two thirds of 30 days.
- A data plane joins by pinning one root's SHA-256 (`dataplane.edge.joinCAFingerprint` in the chart, ADR-0003
  decision 3), and that root must be in the join response bundle.
- IF-3 has no message for a root update yet (#52 item 3).

## Decision

1. **Phases.** A root is in one of these phases, shown by `ComponentCAs`:
   - `published`: trusted, but not signing until `sign_from`;
   - `current`: signs new certificates;
   - `previous`: trusted until its leaves expire;
   - `retired`: removed from the bundle and its token key destroyed;
   - `expired`.
   The phases are derived from `ca_state` (`sign_from`, `destroyed_at`, `not_after`), so no migration is needed.
   `currentCA` picks the live root with the latest `sign_from` that has passed.
2. **Publish.** `RotateComponentCA` (planned) creates the new root in the token under the CA advisory lock, with
   `sign_from = now + CAPublishWindow`. The default window is 21 days, longer than the 20-day ray renewal
   point. The new root is in the trust bundle, the data plane configuration and every enrollment, join and renewal
   response at once, while the old root keeps signing. The step is audited as `key_rotate` with
   `details.key = "component_ca"`, `phase = "publish"`, `fingerprint`, `sign_from` and `new_root_certificate`, and
   a configuration revision is published. It is refused while another root is `published`
   (`component_ca_rotation_in_progress`) or a `previous` root has not retired (`component_ca_retire_pending`).
3. **Switch.** When `sign_from` passes, new leaves, renewals and signer certificates come from the new root. Peers
   trust both roots meanwhile:
   - Data planes get both roots in every configuration revision, and they store the renewal response bundle in their
     edge link CA pool. They renew at two thirds of 7 days, which is inside the publish window.
   - Rays learn the new root at their renewal inside the publish window.
   - Control plane replica certificates move to the new root at their regular renewal (two thirds of 7 days).
   - The control plane's edge link reads the roots and the presented chain from the current trust bundle on each
     handshake (`ComponentCAPool`, `TrustBundle`; WS1 change in `cmd/controlplane`). Before that change, a control
     plane that started before the publish phase cannot verify data planes that renewed onto the new root, and must
     be restarted during the publish window.
4. **Retire.** A `previous` root retires once `RetireAfter` has passed and no unexpired, unrevoked certificate it
   issued is recorded (`ca_issued_certificates`, signer certificates). `RetireAfter` is the switch plus the longest
   leaf lifetime (ray, component or signer) plus twice the clock skew. Retiring destroys the token key, sets
   `destroyed_at`, which removes the root from the bundle, audits `phase = "retire"`, and publishes a revision. A
   root with valid leaves past `RetireAfter` is logged and retried. This happens to a ray that never renewed,
   which then has to enroll again.
5. **Automatic.** `MaintainComponentCA` runs from the existing signer job (`RotateSignerIfDue`) on every replica,
   so no WS1 change is needed for the automatic path.
   - It retires due roots.
   - It starts a rotation when the current root expires within `CARotateBefore` (default one year; roots live 10
     years), audited with `trigger = "automatic"`.
   - `DisableCAAutoRotate` turns the automatic start off; retirement stays automatic.
   - `New` refuses configurations where rotations could overlap. `CARotateBefore` must exceed the publish window
     plus the retirement delay, and `CARotateBefore` plus that cycle must stay below `CALifetime`.
6. **Operator.** WS1 adds subcommands under `controlplane pki`. Operator steps carry `CAOperatorAction{Operator,
   Reason}`, and the audit entry names the operator (`actor.type = "admin"`) and the reason.
   - `ca-status` prints `ComponentCAs`: fingerprint, phase, sign_from, not_after, retire_after, valid_leaves.
   - `rotate-ca [--emergency --reason ...]` calls `RotateComponentCA`.
   - `retire-ca <id> [--force --confirm-fingerprint <fp> --reason ...]` calls `RetireComponentCA`.
   Rules for `RetireComponentCA`:
   - Without force it applies the automatic rules: it is refused before `RetireAfter`
     (`component_ca_retire_too_early`) and while recorded leaves are valid (`component_ca_leaves_valid`). The time
     rule also covers control plane replica certificates, which are issued in memory and never recorded.
   - A forced retirement needs the operator, a reason, and the root's fingerprint typed as confirmation
     (`confirmation_required`).
   - The current root and published roots are never retired (`component_ca_in_use`).
   - Retiring runs under the CA lock and is audited only by the replica that changed the row.
7. **Emergency (compromise).** `RotateComponentCA` with `Emergency` needs an operator and a reason, and is allowed
   at any time. Its new root signs at once, a root that was only published is retired (otherwise it would take
   over at its `sign_from`), and this replica's cached control plane certificates are dropped. The operator then retires the compromised root
   with a forced `RetireComponentCA`. Its certificates stop verifying everywhere, so rays must enroll again
   and data planes join again with the new pin, and the other control plane replicas are restarted to drop their
   cached certificates. The fast path that keeps rays through a compromise is #52 item 3: a signed root
   update on IF-3, verified with the signer key. Once that contract exists, the publish window for rays can
   shrink to the revision delay.

## Data plane join pin

A joining data plane pins one root by fingerprint (`dataplane.edge.joinCAFingerprint`). It accepts only a control
plane leaf that chains to that root (`internal/dataplane/edge` `verifyJoinPeer`). A single control plane leaf
chains to one root, so `ControlPlaneJoinCertificates(ctx, replica)` returns one join certificate per live root:
current, then published, then previous. Each one carries every live root in its chain. The WS1 edge link dialer
offers them in turn on the join connection until the replica accepts one. A join leaf is shown only to a replica
that pinned its root, so a published root may issue it before its `sign_from`. A previous root's join leaf ends at
`RetireAfter`. With this in place, the old pin works until the old root retires, and the new pin works from the
publish phase on. `TestComponentCAJoinPinAcrossRotation_FR_CRT_05` checks every phase against the real data plane
verification.

*Status (#425):* implemented. The amendment of 2026-12-31 recorded this as gap 2; it is closed, and the operator
procedure below applies.

Operator procedure:

1. After a rotation starts, read the new root's `fingerprint` from `controlplane pki ca-status` or from the
   `key_rotate` audit event. The rotation may have been started by the operator or automatically.
2. Between publish and `retire_after`, set `dataplane.edge.joinCAFingerprint` to the new fingerprint and run
   `helm upgrade`. Data plane replicas are stateless and join again on restart, so the rolling restart picks up the
   new pin. The chart needs no new values.
3. In an emergency, do step 2 right away, before the forced retirement of the compromised root.

For a planned rotation the pin change needs no control plane restart; after an emergency rotation the replicas are
restarted for their edge link certificates (amendment of 2026-12-31).

## Alternatives considered

- **An intermediate CA with the root offline.** This would allow cross-signing and quick intermediate rotation.
  But it changes the trust model of every peer, ADR-0003 and IF-4 chain handling, and the spec keeps a single
  internal CA. It was not chosen for V1.
- **Immediate switch for every rotation.** This would cut off rays until #52 item 3 lands, so it is reserved
  for compromise.
- **Retiring on `RetireAfter` alone.** This could drop the root of a ray that never renewed without notice.
  The recorded-leaf check makes that visible in the log and in `ca-status`.

## Consequences

- Once WS1 has the two edge link changes (#132: current roots per handshake and join certificates in turn), planned and
  automatic rotations keep rays, data planes and control plane replicas working with no restart and no
  contract change (`TestComponentCARootRotation_FR_CRT_04_FR_CRT_05`, `TestComponentCAJoinPinAcrossRotation_FR_CRT_05`).
  *Superseded by the amendment of 2026-12-31:* rays do not keep working through a planned rotation unless they are
  enrolled again inside the publish window (gap 1), and the join certificates were not offered in turn (gap 2, closed
  by #425).
- An emergency rotation is disruptive by design until #52 item 3 (`TestComponentCAEmergencyRotation_FR_CRT_05`,
  `TestComponentCAEmergencySupersedesPublished_FR_CRT_04_FR_CRT_05`).
- `TestComponentCAAutomaticRotation_FR_CRT_05` covers the automatic start, and `TestComponentCARotationConfig_FR_CRT_05`
  covers the off switch and the configuration validation. `TestComponentCARootRotationSoftHSM2_FR_CRT_04_FR_CRT_05`
  (`make test-pkcs11`) checks the new root key's token attributes and the destruction of the retired key in the
  token.

## Amendment of 2026-12-31: operator commands, end-to-end evidence and the ray gap (issue #42)

**Operator commands (decision 6).** `controlplane pki ca-status | rotate-ca | retire-ca` are in the control plane
binary (`cmd/controlplane/cacmd.go`). They differ from the sketch in decision 6 in one point: `rotate-ca` and
`retire-ca` always need `-operator` and `-reason`, also for a planned rotation and an unforced retirement, so
every manual step names a person and a cause in its `key_rotate` audit event (the automatic path keeps the
system actor). `-operator` is a free-text claim; access control is who can run the binary with the token. A forced
retirement also needs `-confirm-fingerprint`; refusals print WS11's problem code, for example
`(component_ca_retire_too_early)`. `retire-ca` on a root that is already retired changes nothing and says so.
`TestComponentCARotationCLI_FR_CRT_04_FR_CRT_05` (`make test-pkcs11`) covers the commands against SoftHSM2 while a control
plane runs.

**The commands run out of process.** They open their own WS11 service over the database and the token, like a
replica's, including the revision notifier, so a rotation and a retirement publish a configuration revision
(decisions 2 and 4). What decisions 4 and 7 say about "this replica's cached control plane certificates" applies
only in-process: the command drops its own cache, not the replicas'. The replicas read the new roots on their own
(edge link trust refresh), but each keeps its control plane certificate until its regular renewal at two thirds of
7 days. After an emergency rotation, every control plane replica therefore has to be restarted (`kubectl rollout
restart`) after `rotate-ca -emergency` and before `retire-ca -force`. Otherwise the replicas keep presenting
certificates of the compromised root, which stop verifying once it retires.

**End-to-end evidence.** `TestComponentCARotationEndToEnd_FR_CRT_04_FR_CRT_05` runs a planned rotation with lifetimes of
seconds through the operator commands, with two data plane replicas that renew over their edge links and a control
plane that is never restarted. The data planes learn the new root at their renewal inside the publish window, move
to it after the switch, never lose their edge link, and the old root retires at `retire_after`.

**Gap 1: rays do not learn the new root.** Decision 3 says rays learn the new root at their renewal inside the
publish window. WS5's ray does not: at renewal it keeps the anchors it got at enrollment and accepts no root from a
response that a data plane relayed (ADR-0015 decision 7, NFR-SEC-03, `internal/ray/agent/state.go`
`trustAfterIssue`). For a ray that was not enrolled again inside the publish window, after the switch of a planned
or automatic rotation:

- The first signer key rotation after the switch issues the signer certificate from the new root. The ray can then
  no longer verify new signed configurations (ADR-0009). This happens within about one `SignerRotation` (24 hours).
- At its first renewal after the switch the ray refuses the new certificate, which chains to the new root only.
  WS11 has already recorded that certificate and marked the old one superseded, and `RayCredentialKeys` returns
  the credential key of the newest certificate, which the ray discarded. The ray therefore loses credential
  injection at that renewal. It cannot renew again, because its old certificate is no longer the newest.
- It keeps its tunnel until its old certificate expires. Rays renew at two thirds of 30 days, so that is at most
  about 10 days after the refused renewal. The old root is still trusted then, because `retire_after` is at least
  30 days after the switch.

Enrolling a ray again inside the publish window avoids all of this, because the enrollment response carries both
roots, and such a ray renews onto the new root after the switch. A ray that was not enrolled again has to enroll
before its old certificate expires. The end-to-end test pins this behaviour for a ray that applies no signed root
rotation: the agent refuses its post-switch renewal and accepts it for a ray enrolled again inside the publish
window. (Since issue #428 the same test also shows a ray enrolled before the rotation renewing onto the new root
after applying the signed rotations; see the amendment on signed root rotation below.)
The fix is #26 item 3 (#52 item 3 in the former tracker), a signed root rotation message on IF-3. It needs a
contract change, so the gap is recorded here and no WS1 workaround was added. The automatic start is 1 year before
a 10-year root expires, so this is not urgent for new installations. Until #26 item 3 lands, operators plan a
rotation as a ray re-enrollment window.

**Gap 2: the join certificates were not offered in turn (#425, closed).** When this amendment was written, the edge
link dialer (`internal/controlplane/core/edgelink`) presented only the replica's current control plane certificate on
a join connection, so a data plane could join only while the replica it reached held a certificate of its pinned
root, and the operator had to wait for the switch plus 7 days, or roll the control plane, before changing the pin.

Since #425 the dialer offers the join certificates in turn. The data plane asks for a client certificate without
naming acceptable CAs (`RequireAnyClientCert`) and checks the pin in `VerifyConnection` after the handshake, so a TLS
client cannot choose the certificate by the server's CA list. The dialer therefore first presents the regular
control plane certificate, as before. When the data plane refuses it with a TLS alert before sending its join
request, the dialer redials once with the join certificate of each other live root from
`ControlPlaneJoinCertificates` (current, published, previous), offering only the join protocol, and stops at the first
one accepted. Only a TLS alert after the handshake counts as a refusal, which relies on the TLS 1.3 minimum of the
join connection; an EOF, a reset, a timeout, or a failed redial handshake (a replica that joined meanwhile refuses the
join protocol) ends the attempt. Join certificates of the root of the certificate already refused are skipped, so the attempts are
bounded by the number of live roots, and outside a rotation (one root) nothing is redialed. The root that was accepted
is logged at debug level. Each refused attempt shows as a failed handshake in the data plane log. Either pin now
works from publish until the old root retires, and the operator procedure of the section "Data plane join pin"
applies (`TestComponentCARotationJoinPin_FR_CRT_05`, `TestJoinOffersEachRootInTurn_FR_CRT_05`,
`TestJoinFailuresThatAreNotPinRefusals_FR_CRT_05`). In an emergency, the
control plane replicas are still restarted before the forced retirement, so that their edge link certificates leave
the compromised root (decision 7).

## Amendment of 2026-12-31: signed root rotation for rays (issue #26)

ADR-0094 adds the contract that gap 1 and decision 7 wait for: a control-plane-signed `RootRotation` on IF-3, relayed
from the Edge API `TrustBundle.ray_root_rotations` in a tunnel `TrustUpdate` to rays that announce
`trust.root-rotation`. It changes this ADR as follows once WS11 and WS5 implement it (until then the behaviour above
stands):

- **Decision 2 (publish).** Publishing also lists a `PUBLISHED` message for the new root, signed under the current
  root, and publishes a configuration revision with it.
- **Decision 3 (switch).** At `sign_from` the message moves to `SWITCHED`. From then on until the previous root
  retires, WS11 issues every new signing key an endorsement signer certificate from the previous root as well, signs
  the `RootRotation` messages with it, and stops so that the last one has expired by `retire_after`. These
  certificates carry the identity `spiffe://zeroray/signer/root-endorsement`, verify nothing but `RootRotation`, and
  do not count as valid leaves for decision 4. "Rays learn the new root at their renewal" is replaced by: rays learn
  it from the signed message, at the latest at their first connection after the switch.
- **Decision 4 (retire).** Retiring lists a `RETIRED` message signed under the new root with the complete set of
  roots that stay trusted, computed at every signing as the live roots of that moment. A withdrawn published root
  (decision 7) gets a `WITHDRAWN` message. Each message stays listed for 30 days after the end of its rotation.
- **Decision 7 (emergency).** The emergency root's message is `SWITCHED` with `emergency = true` from the start,
  signed under the endorsement certificate, and the forced retirement lists a `RETIRED` message. This keeps working
  only the rays the attacker did not reach. While the root was compromised, its holder could sign rotation messages
  too and capture for good any ray it reached through a compromised data plane, for example by self-retiring a root
  of its own or by withdrawing the emergency root first (ADR-0094 decision 3.10). Every ray that was reachable
  through a possibly compromised data plane during the compromise must therefore be enrolled again after the
  emergency rotation. `RETIRED` pruning removes only roots that the compromised root endorsed without also
  self-retiring them. Rays built before ADR-0094 need re-enrollment in any case.
- **Gap 1** is closed for rays that implement ADR-0094. Rays of earlier releases keep the behaviour described there,
  so the publish window stays 21 days, and operators still plan a re-enrollment window for them.
- The data plane join pin gets an API source: IF-1 `EnrollmentToken.ca_fingerprints` of a data plane token names
  the current root first.

**Status (issue #427).** Implemented on the control plane side (WS11, WS1): tokens record `ca_fingerprints`; the
control plane signs and lists the `PUBLISHED`, `SWITCHED`, `RETIRED` and `WITHDRAWN` messages, re-signs them at every
signing key rotation, phase change and half of their validity, issues the endorsement certificates (capped at the
rotation's `retire_after`, outside the leaves that decision 4 counts), and signs ray revocations
(`TestRayRootRotationPlanned_NFR_SEC_03_FR_CRT_05`, `TestRayRootRotationEmergency_NFR_SEC_03_FR_CRT_05`, the extended
`TestComponentCARotationEndToEnd_FR_CRT_04_FR_CRT_05`). One consequence of decision 3.2 that the list above leaves implicit:
`RETIRED` verifies against the new root, so after a forced retirement right after an emergency rotation it is
listed only once a signing key has a certificate from the new root (the next signing key rotation); the `SWITCHED`
message stays listed until then.

**Status (issue #428).** Implemented on the ray and tunnel server side (WS5): the ray pins
`ZERORAY_ENROLLMENT_CA_FINGERPRINTS` at enrollment, announces `trust.root-rotation`, applies `TrustUpdate` to its
persisted anchors, and checks renewals against them; the tunnel server relays the list and the signed revocations.
`TestComponentCARotationEndToEnd_FR_CRT_04_FR_CRT_05` now shows a ray enrolled before the rotation applying the `PUBLISHED` and
`SWITCHED` messages and renewing onto the new root after the switch without a new enrollment, while a ray that applies
no rotation (as rays built before ADR-0094) still refuses its post-switch renewal. Gap 1 is therefore closed for rays
of this release that connect at least once between publish and the end of their certificate's life; rays built
before ADR-0094 still need re-enrollment inside the publish window.

## Amendment of 2027-01-01: the data plane edge link certificate follows a root switch (issue #445)

Decision 3 relied on the data plane's regular renewal at two thirds of 7 days. After an emergency rotation that left a
data plane on a certificate from the compromised root for up to about 4.7 days, unless the replica joined again. The
ray got an early renewal on a switch in ADR-0095; WS4 now does the same for the data plane's edge link certificate
(`internal/dataplane/edge` `LinkListener.RenewLoop`, `rootswitch.go`). The only contract change is the comment on
`TrustBundle.ray_root_rotations` in `api/proto/zeroray/edge/v1/config.proto`, which now allows the data plane to read
the messages for this purpose (contract-change issue #446); the wire format is unchanged.

1. **Which root signs.** The data plane derives the current signing root from each configuration revision's
   `TrustBundle`, the way WS11 publishes it. `component_ca_certificates` holds every live root without marking the
   current one (WS11 orders it by `sign_from`, latest first, so a published root comes first). The data plane
   therefore also reads the `RootRotation` payloads of `ray_root_rotations`, which name each rotation's new root, the
   root it replaces, its phase and `sign_from`. It reads them for this local decision only, still relays them
   unchanged and does not verify their signatures: the whole bundle, roots included, arrives over the mutually
   authenticated edge link from the control plane. Of the bundle roots:
   - a root whose rotation is `PUBLISHED` with `sign_from` plus one minute of clock skew (the skew WS11's CA allows)
     still in the future is pending: it does not sign yet. The margin keeps a data plane clock that runs ahead from
     spending the one early renewal per root (decision 3 below) before the control plane issues from that root;
   - a root that a signing rotation (`SWITCHED`, `RETIRED`, or `PUBLISHED` past that margin) names as
     `previous_root_sha256` is superseded; `SWITCHED` and `RETIRED` count as signing whatever the data plane's
     clock says about `sign_from`;
   - the first root in bundle order that is neither pending nor superseded is current. WS11 orders the bundle by
     `sign_from`, latest first, so this is the root its `currentCA` signs with, also when a rotation message is
     missing. Outside a rotation the bundle holds one root, which is current.
   A pending root whose margin passes without a new revision becomes current then: the renewal loop wakes at that
   time.
2. **Trigger.** When the leaf of the edge link certificate was not issued by the current signing root, the renewal
   is due after a delay drawn evenly from `[0, 5 min)` when the switch is first seen (as ADR-0095 decision 3), unless
   the regular renewal comes first. The `emergency` flag is not read; after a planned switch the early renewal costs
   one renewal per replica per rotation.
3. **No churn.** Applying the same bundle again keeps the due time. A further switch while a renewal is scheduled
   moves its target but not its due time. After a successful early renewal the replica does not renew early again
   for the same current root, even if the control plane still issued from another root (logged as a warning), and
   the next early renewal comes at least 15 minutes after the last one. A failed renewal is retried every minute, as
   before. The state is in memory: a restarted replica evaluates the next snapshot again, which costs at most one
   renewal.
4. **Rays and join pin unchanged.** Rays follow ADR-0095. An emergency rotation still needs the new join pin
   (`helm upgrade`) and the control plane restarts of decision 7; a replica that is not restarted, or restarts with
   its identity kept, now also moves to the emergency root within about five minutes of the revision, before the
   compromised root is retired.

Tests: `TestCurrentSigningRoot_FR_CRT_05`, `TestRootSwitchPlanPacing_FR_CRT_05`,
`TestEdgeLinkCertificateFollowsRootSwitch_FR_CRT_05`, `TestEdgeLinkRenewalWakesAtSignFrom_FR_CRT_05`
(`internal/dataplane/edge`).
