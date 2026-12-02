# ADR-0052: Edge link checks against the data plane certificate state

- **Status:** accepted
- **Date:** 2026-11-26
- **Workstream:** WS11 (pki-engineer), with WS1 (edge link Dialer)
- **Issues:** #130 (data plane certificate renewal), #128 (per-replica revocation, ADR-0049)

## Context

Each control plane replica dials an edge link to each data plane replica (section 5.4). The link is
authenticated once, in its TLS handshake, with the data plane certificate the replica held at that moment, and
it then stays up for days. Two things go wrong because of that:

- **Renewal (#130).** The replica renews its 7-day certificate over the edge link at two thirds of its lifetime
  (`EnrollmentService.RenewDataplaneCertificate`). The control plane takes the identity from the link's peer
  certificate and accepts only the newest certificate of the replica (IF-2 README). After the first renewal the
  link still carries the old certificate, so the second renewal over it is refused. The old certificate has
  also expired by then (day 7, against a second renewal around day 9.3). A link that stays up until the
  renewed certificate expires (around day 11.7) leaves the replica without a valid certificate: it cannot
  reconnect and must join again with a new token.
- **Revocation (#128).** A revoked replica keeps its established links unless something closes them.

The specification does not say how an established link relates to later changes of the certificate state.

## Decision

1. **WS11 judges a link.** `pki.Service.DataPlaneLinkState(ctx, peerChain)` returns, for the chain a link was
   established with:
   - `current`: the newest unexpired certificate of a replica that is not revoked;
   - `superseded`: still valid, but the replica holds a newer certificate;
   - `revoked`: the replica or this certificate is revoked;
   - `invalid`: expired, not chaining to a live component CA root, not a data plane certificate, never issued to
     that replica, or an unknown replica name;
   - `unknown`, always with an error, when the state cannot be determined (for example, the database is down).
2. **WS1's Dialer acts on it**, for every established link:
   - It checks right after each handshake, before the link is offered, on every new configuration revision,
     and at least once a minute.
   - `current`: keep the link.
   - `superseded`: dial a new link to the same address, offer it, and only then retire the old one (make before
     break). New calls go to the replacement link, because the data plane prefers its newest link per control
     plane peer (WS4). Calls and streams already on the superseded link, above all the response to the renewal
     that superseded it, run until they end or until its certificate expires. The connection closes once it
     has carried no call for 2 seconds (WS1 implements the drain in !226). Closing it at once could lose the
     renewal response and leave the replica with a superseded certificate. The replica keeps a link, and the
     next renewal goes over a link with its newest certificate. If a redialed link is still superseded (the
     replica has not stored the new certificate yet, or a lost response, see the known gap below), back off
     instead of redialing in a loop.
   - `revoked` or `invalid`: close the link at once, without draining, and refuse such a link right after the
     handshake.
   - `unknown`: keep the link and check again later (NFR-HA-02: a database outage must not cut the data
     planes off). Peers already known to be revoked are still closed: the serials and replica names revoked in
     the last configuration revision this replica holds stay enforced (ADR-0049 decision 3), so an outage
     never reopens a revoked replica.
3. **Every event that changes a state publishes a revision.** A data plane renewal, a revocation (ADR-0049) and
   a component CA root retirement (ADR-0047) each call `RevisionNotifier.ConfigChanged`. Through PostgreSQL
   notifications, or at the latest the distributor's 5-second poll, every control plane replica checks its links
   within seconds. Together with the immediate `DataPlaneLinkCloser` call of the replica that served a revoke,
   this keeps the 10-second revocation bound of ADR-0049.

## Consequences

- Renewal works indefinitely on long-lived links, and the replica never loses its link while renewing.
- Revocation and root retirement cut off affected links without a separate mechanism.
- Each data plane renewal publishes a configuration revision, about one per replica every 4.7 days.
- **Known gap: a lost renewal response.** If the control plane commits a renewal but the response never
  reaches the replica, the replica still holds the previous certificate, which is now superseded. It can never
  renew again: every renewal is refused, and its links are replaced over and over with the same certificate,
  which the backoff in decision 2 dampens. Once that certificate expires, the replica must join again. A
  possible follow-up is a bounded grace period: accept a renewal from the directly preceding certificate for a
  short time after the newest one was issued, as long as the newest one was never presented on a link. That
  would be a separate decision.

## Rejected alternatives

- **IF-2 contract change.** The renewal request would carry the newest certificate and a key proof bound to the
  channel, as rays do with `credential_key_proof`. That fixes renewal over an old link, but it does nothing
  for revocation, it needs a contract change on both sides, and the link would still run on a superseded or
  expired certificate.
- **The data plane closes its links after a renewal.** This drops in-flight calls and the configuration streams
  on every renewal, and it does not cover revocation.
- **Accepting the previous certificate for renewal without a bound.** This weakens the rule that only the newest
  certificate renews (clone detection, IF-4). The bounded variant is the follow-up named above.
