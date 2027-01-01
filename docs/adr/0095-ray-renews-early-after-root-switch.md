# ADR-0095: Ray renews early after a root switch

- **Status:** accepted
- **Date:** 2027-01-01
- **Workstream:** WS5 (ray)
- **Issue:** #443
- **Builds on:** ADR-0047 decision 7 and its amendment, ADR-0094 decision 3, ADR-0090 (spreading renewals)

## Context

After an emergency rotation (ADR-0047 decision 7) a ray that implements ADR-0094 applies the signed `SWITCHED`
message and trusts the emergency root. Its own certificate still comes from the compromised root, and the ray
renews it only at `renew_after`, two thirds of its lifetime (20 days with 30-day certificates). Once the operator
retires the compromised root with `retire-ca -force`, those certificates stop verifying everywhere
(`TestComponentCAEmergencyRotation` in `internal/controlplane/pki`). Without a change the operator has two bad
options: retire at once and enroll almost every ray again, or keep trusting the compromised root for up to about
20 days. A planned
rotation has the same gap in a milder form: a ray keeps its old-root certificate until its normal renewal, which
only matters if the old root is retired early.

## Decision

1. **Trigger.** The ray renews early when it applies, for the first time, a signed root rotation of a root `N` in
   phase `SWITCHED` or `RETIRED` (a ray that missed the `SWITCHED` and first sees `RETIRED` has missed the switch
   too), and its current certificate chains to none of the roots switched to in that trust update. From the switch
   on, the control plane issues from `N`. The rule does not look at the `emergency` flag of `RootRotation`. IF-3
   defines that flag as informational, for logs only. Also, after a planned switch the renewal is equally correct
   and costs one renewal per ray per rotation. A repeated or re-signed message of a phase that the ray already
   applied is not a switch, so the re-signing at every signing key rotation does not cause renewals. A switch to a
   root the certificate already chains to does nothing. The ray does not rely on `issued_at` to pick "the" new
   root: it records every root switched to for the first time.
2. **Record.** The ray records the switch in `root-switch.json` in its state directory (file mode 0600, written
   atomically like the anchors): the roots switched to, when the ray first applied the switch, and when the early
   renewal is due. A ray that restarts before it renewed keeps that due time, so frequent restarts do not postpone
   the renewal. A switch recorded while one is pending adds its roots but keeps the due time. A successful renewal
   clears the record, even if the certificate is still not from a recorded root (this is logged as a warning), so
   that the ray cannot loop. A switch recorded while a renewal was in flight stays pending. When the certificate
   already chains to a recorded root, for example after an adopted pending renewal (decision 5), the record is
   cleared without a renewal. A new enrollment removes the record. An unreadable or damaged record does not stop
   the ray from starting: it is removed, logged as a warning, and treated as a pending switch due now, which costs
   at most one renewal.
3. **Jitter.** The early renewal is due after a delay drawn evenly from `[0, 5 min)` when the switch is first
   recorded, like the jitter of ADR-0090. Every ray of an installation receives the switch within seconds, so
   without jitter they would all renew in the same second. The delay is not configurable: a shorter one would only
   matter to an operator waiting to retire, and five minutes is short next to the restarts of the emergency
   procedure. A failed renewal retries with the existing backoff (30 seconds, doubling up to 15 minutes).
4. **Trust sync before a renewal.** Before any renewal, regular or early, the ray waits until one of its tunnels
   has received the data plane's initial revocation list, for at most one minute. The tunnel server sends the
   trust update before that list, and the tunnel applies frames in order, so by then the ray holds every root
   rotation the data plane had (ADR-0094 decision 3.6). This covers a ray that was offline during an emergency
   rotation and past its `renew_after`: it applies the `SWITCHED` first and accepts the certificate from the new
   root in a single renewal. After the minute the ray renews anyway, so a data plane that never syncs does not
   hold renewals back.
5. **Pending renewal.** The control plane can issue from the new root before the ray has the `SWITCHED` message:
   a regular `renew_after` that falls between `rotate-ca -emergency` and the trust update, or a data plane that has
   not relayed the switch yet. A renewal supersedes the previous certificate on the control plane, so a retry with
   it would be refused (`certificate_superseded`). The ray therefore does not discard a renewed certificate that
   fails verification only because its root is unknown (any other verification failure is refused, as before).
   It keeps certificate and key in `renewal-pending.json` (mode 0600) and keeps using its current certificate.
   When a signed root rotation later adds the root (the trust update wakes the renewal loop), the ray adopts the
   pending certificate without another renewal and rotates its tunnels to it.
   The pending certificate is adopted only when it verifies against the anchors at the current time (or at its
   `NotBefore` when that is at most 5 minutes ahead, the clock skew the ray already allows for issued
   certificates); a signed rotation from a held root must add its root first, so a dishonest data plane cannot
   make the ray adopt one.
   While a renewal is pending the ray also tries a new renewal every 15 minutes, doubling up to 6 hours, so a
   certificate that never becomes trusted does not strand the ray if the control plane still accepts its current
   certificate. These retries never come later than the regular `renew_after` or the due time of a root switch;
   once `renew_after` has passed they come at least every quarter of the time left to the current certificate's
   expiry (at least 30 seconds apart). A pending certificate that expires is dropped with its key; when the
   control plane has refused renewals for good, the ray wakes at that expiry for this. If the file cannot be
   written, the renewal is kept in memory and the ray logs an error that it is lost on a restart. Anything other
   than a regular file in the way of `root-switch.json` or `renewal-pending.json` is left alone and logged at start
   with a request to remove it by hand.
6. **Forged switches (ADR-0094 decision 3.10).** Someone who holds the compromised root's key and can reach a ray
   through a data plane, or a compromised data plane relaying messages signed with a stolen signing key, can send
   signed rotations that the ray applies as switches. Each such switch could cost a renewal. Two bounds limit
   this: a switch merged into a pending record does not draw a new delay (decision 2), so a stream of forged
   switches cannot postpone the real renewal, and one process renews early at most once every 15 minutes. The
   worst case is about four extra renewals per hour per ray, each paced by the per-IP limit below, until the
   operator retires the compromised root and enrolls the affected rays again, which ADR-0094 decision 3.10 already
   requires.
7. **Load.** With the default five minutes:
   - 10,000 rays cause about 33 renewals a second at the control plane.
   - Each renewal moves both tunnels of a ray to the new certificate make-before-break, so 10,000 rays cause about
     67 new tunnel handshakes (mTLS plus tunnel registration) a second across the data plane replicas.
   - The data plane limits `/enroll/v1/renew` per client IP and per replica (5 a second, burst 30, section 8.3).
     Over five minutes one address therefore has room for about 1,500 renewals on one replica, or about 1,400 rays
     behind one NAT address with margin for the random spread. Rays beyond that get `429` and retry after the
     backoff (30 seconds), which delays but does not fail them; the refusals can write `system.lockout` audit
     events for that address.
8. **How the operator sees it.** A ray that renewed after the switch has a certificate `not_after` later than the
   switch time plus the ray certificate lifetime (`GET $ADMIN/rays`, `certificate.not_after`; the ray metric
   `zeroray_ray_certificate_expiry_timestamp_seconds`). The emergency procedure in
   `docs/operations/certificates.md` and the text that `rotate-ca -emergency` prints wait for that before
   `retire-ca -force`.

No contract changes: the ray reads the phases it already records in `raytrust.Anchors`, and both files are private
to the ray's state directory.

## Consequences

- Rays that implement ADR-0094, are online, have a tunnel that delivered the trust state and whose renewals the
  control plane accepts move to the emergency root within about five minutes of receiving the `SWITCHED` message,
  plus backoff when a renewal fails. For those rays the operator can retire the compromised root minutes after an
  emergency rotation instead of weeks, without enrolling them again. The operator still checks which rays have
  moved (decision 8) instead of assuming all have. This does not change ADR-0094 decision 3.10: rays that a
  compromised data plane could reach during the compromise must still be enrolled again.
- A ray that is offline during the switch renews when it reconnects and applies the message, if its certificate
  still verifies at the data plane then, that is, before the compromised root is retired. Rays offline at
  retirement must be enrolled again.
- While a renewal is pending (decision 5), normally from the control plane's switch until the data plane relays
  the trust update, the ray works with a superseded certificate: tunnels stay up, but credential injection (sealed
  to the key of the pending certificate) and SSH host key reports (ADR-0050 decision 5, accepted only until 60
  seconds after supersession) fail until the ray adopts the pending certificate.
- Rays that applied the switch with an earlier release, before this change, have no record and renew on schedule.
- Every planned rotation costs one extra renewal per ray, spread over five minutes, with the load of decision 7.
- **Data planes are not covered.** The data plane's edge link certificate (`internal/dataplane/edge` `LinkListener`
  `RenewLoop`) renews only at two thirds of its 7-day lifetime, at most about 4.7 days after a switch. It has no
  trigger on a root switch, even though the configuration snapshot carries the component CA roots
  (`TrustBundle.component_ca_certificates`). After an emergency rotation, data planes therefore join again with the
  new pin (ADR-0047 decision 7, the `helm upgrade` step of the procedure), and their edge link certificates follow
  only at their next renewal. An early renewal of the edge link certificate on a root switch is a WS4 follow-up
  (issue #445).
