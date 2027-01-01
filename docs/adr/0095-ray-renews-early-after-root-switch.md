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
   too), and its current certificate does not chain to `N`. From the switch on, the control plane issues from `N`.
   The rule does not look at the `emergency` flag of `RootRotation`. IF-3 defines that flag as informational, for
   logs only. Also, after a planned switch the renewal is equally correct and costs one renewal per ray per rotation.
   A repeated or re-signed message of a phase that the ray already applied is not a switch, so the re-signing at
   every signing key rotation does not cause renewals. A switch to the root the certificate already chains to does
   nothing.
2. **Record.** The ray records the switch in `root-switch.json` in its state directory (the root's fingerprint and
   when it applied the switch), written atomically like the anchors. A ray that restarts before it renewed still
   renews early. A successful renewal clears the record, even if the certificate is still not from `N` (this is
   logged as a warning), so that the ray cannot loop. A switch recorded while a renewal was in flight stays
   pending. A new enrollment removes the record.
3. **Jitter.** The early renewal starts after a delay drawn evenly from `[0, 5 min)`, like the jitter of ADR-0090.
   Every ray of an installation receives the switch within seconds, so without jitter they would all renew in the
   same second. Five minutes keep 10,000 rays near 35 renewals a second at the control plane, and 300 rays behind
   one address under the data plane's per-IP limit for `/enroll/v1/renew` (5 a second per replica). The delay is not
   configurable: a shorter one would only matter to an operator waiting to retire, and five minutes is short next to
   the restarts of the emergency procedure. A failed renewal retries with the existing backoff (30 seconds, doubling
   up to 15 minutes).
4. **How the operator sees it.** A ray that renewed after the switch has a certificate `not_after` later than the
   switch time plus the ray certificate lifetime (`GET $ADMIN/rays`, `certificate.not_after`; the ray metric
   `zeroray_ray_certificate_expiry_timestamp_seconds`). The emergency procedure in
   `docs/operations/certificates.md` waits for that before `retire-ca -force`.

No contract changes: the ray reads the phases it already records in `raytrust.Anchors`, and the record is private to
the ray's state directory.

## Consequences

- Rays that implement ADR-0094 and are online move to the emergency root within about five minutes of receiving the
  `SWITCHED` message, so the operator can retire the compromised root minutes after an emergency rotation instead of
  weeks, without enrolling those rays again. This does not change ADR-0094 decision 3.10: rays that a compromised
  data plane could reach during the compromise must still be enrolled again.
- A ray that is offline during the switch renews when it reconnects and applies the message, if its certificate
  still verifies at the data plane then, that is, before the compromised root is retired.
- Rays that applied the switch with an earlier release, before this change, have no record and renew on schedule.
- Every planned rotation costs one extra renewal per ray, spread over five minutes.
- **Data planes are not covered.** The data plane's edge link certificate (`internal/dataplane/edge` `LinkListener`
  `RenewLoop`) renews only at two thirds of its 7-day lifetime, at most about 4.7 days after a switch. It has no
  trigger on a root switch, even though the configuration snapshot carries the component CA roots
  (`TrustBundle.component_ca_certificates`). After an emergency rotation, data planes therefore join again with the
  new pin (ADR-0047 decision 7, the `helm upgrade` step of the procedure), or the operator waits up to about five
  days. An early renewal of the edge link certificate on a root switch is a WS4 follow-up.
