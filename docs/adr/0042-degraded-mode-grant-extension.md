# ADR-0042: Degraded-mode grant extension is a signed grant claim

- **Status:** accepted
- **Date:** 2026-11-24
- **Workstream:** WS0 (contracts-architect)
- **Issue:** #117 (raised by WS4 on #110)

## Context

Section 5.4 lets the data plane serve existing grants until expiry and then extend them in a degraded mode
for up to 5 minutes while the control plane is unreachable (NFR-HA-02). IF-5 had no such extension on the
verifier side: every grant lives 300 s and the ray rejects it at step 7 once `now > exp + 30 s`. During
an outage the data plane could keep open streams alive, but every new stream of an established session
(another HTTP connection, a reconnect of a remote session) was rejected by the ray after expiry.

NFR-SEC-03 requires that a compromised data plane cannot open target connections without a valid
control-plane-signed grant.

The ray reaches the control plane only through the data plane (IF-3). Every signal it could use to
decide "the control plane is unreachable" arrives through the data plane, so a compromised data plane can
make the ray believe in an outage by withholding it. A signed signal still helps: it stops grace for
grants that were stolen before a compromise and replayed through a healthy replica, and it bounds a misbehaving
but uncompromised data plane. The owner decided (2026-11-24, #117) that grace applies only while the control
plane is down, as far as the ray can tell from signed data.

## Decision

1. **Signed allowance.** IF-5 gains the optional claim `dgr` (degraded grace): an integer number of seconds,
   0 to 300, that the issuer writes into every grant. Absent means 0. The control plane takes it from its
   setting `grant_degraded_grace` (default 300 s, 0 disables the extension); the value the control plane
   signs is the only source, verifiers have no setting of their own. A grant with `dgr` outside 0..300 or not
   an integer fails step 6 (`invalid_claims`).
2. **Verification.** Step 7 accepts `now <= exp + 30 s` as before. A grant with `exp + 30 s < now <= exp +
   dgr + 30 s` is in its *grace period* and is accepted only by a verifier that may use grace:
   - the **ray** may only while the newest control-plane-signed `RayConfig` it has accepted was
     issued at or before the grant's `exp` (`issued_at <= exp`). It logs and counts every stream it accepts
     in a grace period with the `jti`. Both times come from the control plane's clock, so no skew applies;
   - the **control plane** re-signs every ray group's configuration at least every 60 seconds while it
     runs (a new `revision` with the same content when nothing changed), so a ray behind a healthy
     control plane and data plane always holds a configuration issued after any grant's `exp` within about a
     minute, and grace is off;
   - the **data plane** may only while it cannot reach the control plane (section 5.4 degraded mode). While
     the control plane is reachable it renews grants as before and treats a grant past `exp + 30 s` as
     expired, so a healthy data plane never sends a grant in its grace period to a ray.
   Later steps (allow-list, revocation) apply unchanged to grants in their grace period.
3. **Revocation retention.** A `jti` entry is kept until `exp + 330 s` of the grant it names (the maximum
   grace plus the skew, independent of the grant's `dgr`), a scope entry until `revoked_at + 630 s` (300 s
   lifetime, 300 s maximum grace, 30 s skew). The control plane
   computes `keep_until` accordingly (IF-2 `Revocation`, IF-3 `RevokedGrant`, `RevokedScope`); verifiers
   keep using the `keep_until` they receive. Revocations reach verifiers during an outage only if they were
   delivered before it, which is the same as for live grants today.
4. **Vectors.** The IF-5 vector file gains a separate list `degraded_cases` with a per-case `grace` flag (the
   verifier's role allows grace: a ray, or a data plane that cannot reach the control plane) and, for
   ray cases, `config_issued_at` (the newest signed configuration it holds). Cases cover the
   boundaries, a newer configuration, a disallowed grace period, a grant without `dgr`, `dgr` values out of
   range or not integers, and revocations inside the grace period.

## Consequences

- NFR-HA-02 can be met: new streams of established sessions keep working for up to `dgr` seconds after the
  last grant the data plane obtained expired.
- NFR-SEC-03 still holds as stated: the ray opens no connection without a grant signed by the control
  plane, and the extension is part of what the control plane signed.
- While the control plane is healthy and the configuration reaches the ray, a grant is usable until
  `exp + 30 s` as before (plus at most the 60-second re-signing interval in which no newer configuration has
  arrived yet). Grants stolen before a compromise cannot be stretched through a healthy replica.
- **Residual worst case:** only a compromised data plane that withholds configuration updates *and*
  revocations from the ray can use a grant it holds until `exp + dgr + 30 s` (at most 10.5 minutes after
  issue instead of 5.5), also after a logout, revocation or policy change (FR-POL-04). Specification section
  8.1 states that a compromised data plane can replay live grants until expiry (5 minutes); its wording is to
  become "until expiry, or for a data plane that also withholds configuration from the ray, until
  expiry plus the degraded grace (at most 10 minutes)". The orchestrator aligns sections 6.5 (claim list) and
  8.1 after this change. Operators who want the shorter bound set `grant_degraded_grace` to 0 and accept that
  only open streams survive an outage. The threat model (WS13) records this.
- The re-signing every 60 seconds costs one signature and one configuration message per ray group per
  minute; the data plane forwards it like any other `ConfigUpdate`.
- Grace-period use by the ray is visible in its logs and metrics; use while the control plane was
  healthy points to a misbehaving data plane.
- Additive change: grants without `dgr` behave exactly as before, so issuers and verifiers can be updated in
  any order. WS3 sets the claim and the longer `keep_until`; WS5 implements the ray rule; WS4 the data
  plane rule; WS1 or WS3 (whoever owns configuration distribution) re-signs the configuration every
  60 seconds.

## Amendment (2026-11-24, review of !131)

- The ray decides on the `issued_at` of the configuration it currently applies. `issued_at` never
  decreases as `revision` grows, and the ray rejects an earlier `issued_at` as it rejects a lower
  `revision`. The control plane replicas (WS1 runs two) keep their clocks synchronized within 1 second
  (NTP), and the control plane writes `issued_at` as the later of its clock and the previous configuration's
  `issued_at`, so the order holds even within that tolerance; the tolerance bounds how far grace decisions
  can be off.
- The ray persists the `revision` and `issued_at` it applies with its enrollment state (WS5), so after
  a restart a compromised data plane cannot replay an older configuration to turn grace back on. A
  ray that holds no configuration (fresh enrollment, or persisted state lost) uses no grace. A freshly
  enrolled ray still trusts the first configuration it accepts; the exposure stays within the
  residual worst case above.
- Vectors: ray cases carry `ray: true`; `grace_no_config` covers a ray without any
  configuration.

## Addendum (2026-11-26): what "unreachable" means for the data plane

Decided by the orchestrator on #110 (note 2552, answering the design note 2529; #54): the data plane treats the control plane as unreachable
when it **cannot obtain a decision**. That covers no edge link, a broken link, a call that times out while the
request is still live, and an `Unavailable` that the control plane answers itself because one of its own
dependencies is down (for example "policy store unavailable" while PostgreSQL is down). For users that is
the same outage NFR-HA-02 is about, and the bounds above (grace window, `degraded_mode_max`, immediate
revocation) are unchanged. A deliberate refusal never allows grace: `ResourceExhausted` (throttling),
`PermissionDenied`, `Unauthenticated` and every other code fail as before, and so does the data plane's own
per-session decision limiter.

Two other readings were considered and not adopted:

- **Transport failures only.** The data plane can tell them apart from an answered `Unavailable` without a
  contract change (`Links.Invoke` sees whether response headers or trailers arrived). It was rejected on its
  merits: during an outage of the control plane's own database, every established session would fail as
  soon as its grant expires, although users experience the same outage NFR-HA-02 is about.
- **A status detail that marks answers eligible for grace.** This would let the control plane say exactly
  which answers allow grace, but it needs an IF-2 contract change. It remains possible later if the
  reading above proves too broad.

## Rejected alternatives

- **Grace always on the ray** (first draft): simpler, but a grant stolen before a compromise could be
  stretched by any replica, and the owner chose grace only while the control plane is down.
- **Ray clock: no configuration received for N seconds**: the age on the ray's own clock says
  nothing about when the control plane last spoke; the signed `issued_at` compared with the grant's signed
  `exp` uses one clock and cannot be faked by the data plane.
- **Ray accepts the extension only for (session, application) pairs it already served under a live
  grant** (option 2): a compromised data plane holds grants only for sessions that were active anyway, so
  the restriction removes little exposure but needs per-ray state that a ray restart loses,
  breaking exactly the reconnect case NFR-HA-02 is about.
- **Longer grant lifetime**: would also lengthen the time a healthy data plane caches a decision before it
  re-evaluates policy (FR-POL-04), which the grace period does not.
- **Accept the limitation** (option 3): NFR-HA-02 and the WS4 criterion are owner requirements; the signed
  claim meets them without a new message type.
