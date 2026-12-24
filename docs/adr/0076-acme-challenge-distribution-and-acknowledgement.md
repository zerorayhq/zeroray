# ADR-0076: ACME challenge distribution, capability tracking and acknowledgement

- **Status:** proposed
- **Date:** 2026-12-05
- **Workstream:** WS11 (pki-engineer), implementing ADR-0053 with the WS1 and WS4 parts
- **Issue:** #37

## Context

ADR-0053 puts the answers to ACME TLS-ALPN-01 challenges on the data plane and fixes the contract (IF-2
`AcmeChallenge`, `ConfigSnapshot.acme_challenges`, `WatchConfigRequest.capabilities`). It leaves open how the
control plane knows:

- which data plane replicas are connected, and which capabilities they advertised, when the replica that runs
  the ACME order is not the one that holds their `WatchConfig` streams (every control plane replica holds
  some);
- when "every connected replica reports that revision" (decision 7), since `WatchConfig` is a server stream
  and carries no acknowledgement.

It also leaves the storage, the bounds on both sides, and how the k3d environment lets a private ACME CA reach
the data plane, which the WS11 acceptance criterion and the feature tour (`certificates.acme-issue`) need.
No contract change is needed for any of it.

## Decision

1. **Connected replicas and capabilities.** WS1 adds the table `config_streams` (data plane replica, control
   plane replica, capabilities, `updated_at`). Each control plane replica records the `WatchConfig` streams it
   holds of identified data plane replicas (the edge link identity), with the capabilities of the latest
   stream still open of each, at once on every change and every 5 seconds, and removes its rows on shutdown.
   A replica counts as connected while a row of it is at most 15 seconds old by the database clock. With
   streams on several control plane replicas, it has only the capabilities all of them advertise. Rows are
   pruned after an hour.
2. **Acknowledgement.** A data plane replica fills the existing `ReportTunnelsRequest.config_revision` with the
   revision it runs. It already sends a full tunnel report after every applied revision (the tunnel server is
   handed each new snapshot), so the report follows the revision within about 100 ms. The control plane keeps
   the reported revision in the new column `dataplane_tunnel_reports.config_revision`; the publisher reads
   only that column every 500 ms and returns once every connected replica that
   advertises `acme-challenges/1` reports the revision or a later one. It fails after 60 seconds, names the
   replicas that lag, and withdraws the challenge again, since the ACME server is never told that it is ready;
   the order fails and WS11's back-off retries it (ADR-0045).
3. **Storage.** WS1 adds the table `acme_challenges` keyed by host and token. Publishing deletes expired rows,
   removes the other challenges of the same host (a leftover of a crashed order cannot win the selection over
   the new one), upserts the challenge and bumps the revision in one transaction. The capability gate and the
   limit are checked in the same transaction under the revision lock. Only TLS-ALPN-01 challenges for a
   lower-case, non-wildcard host with an `expires_at` and a key authorization that starts with the token are
   accepted. At most 500 challenges are pending. The builder
   puts the unexpired ones into the snapshot. Withdrawing deletes the row and bumps the revision without
   waiting; `expires_at` bounds a replica that misses it.
4. **Streams without the capability.** `WatchConfig` leaves `acme_challenges` out of the snapshot and the
   challenge changes out of the deltas for a stream that does not advertise `acme-challenges/1`; the revision
   still advances.
5. **WS11 wiring.** `pki.Challenge` carries the key authorization and the authorization expiry (`expires_at`)
   for TLS-ALPN-01 too, and no certificate or key. Before anything is published for an authorization, its
   identifier must be of type `dns` and name one of the certificate's host names; anything else the CA
   returns fails the order. A publisher may implement `pki.ChallengeTypes`; the control plane's publisher
   supports TLS-ALPN-01 only, so HTTP-01 stays `422 challenge_not_available` (ADR-0053 decision 1). It also
   implements `pki.ChallengeReadiness`: `createCertificate` with `tls-alpn-01` answers
   `422 challenge_not_available` at once while a connected data plane replica does not advertise
   `acme-challenges/1`, as IF-1 promises. `updateCertificate` asks the same question only when the challenge
   type or the host names change, so a rename or an account change keeps working during a data plane rolling
   upgrade and does not depend on the readiness query. Each request asks it at most once. No connected replica at all is not refused; the order then fails and
   is retried with back-off, like a replica that loses the capability after the certificate was created
   (the retry path of ADR-0053 decision 5). The control plane wires the publisher only when the edge link is
   configured, since data planes are reachable only through it.
6. **Data plane bounds.** A configuration holds at most 1000 challenges (the rest are skipped and logged). The
   validation certificates are built on first use per host and key authorization, outside the cache lock, and
   kept in memory: one per host, at most 64, evicting the least recently used host. They are valid from an hour before the handshake to an hour after
   `expires_at`. The interception needs a host with an unexpired challenge and a ClientHello whose only ALPN
   protocol is `acme-tls/1`, so a client cannot make the replica build certificates for other names. Session
   tickets are off for these handshakes, and the connection is closed after the handshake.
7. **k3d test topology.** The private ACME CA (step-ca, ADR-0056) runs in the same cluster as the data plane.
   The cluster DNS rewrites run-scoped tour names `uxt-<run id>-acme*.zeroray.localhost` to the data plane
   Service, and the k3d values let the CA's network policy reach the data plane's public container port
   (10443) behind Service port 443. The tour profile gets the fields `acme_directory` and `acme_domain`, from
   which the capability `acme` follows. In the split reference topology the CA reaches the data plane through
   its public load balancer like any client, and nothing changes there.

## Consequences

- Publishing costs two revisions per authorization (publish and withdraw); every revision re-signs the ray
  configurations, which is what any configuration change does.
- The acknowledgement depends on the tunnel reports. A data plane built before this change reports revision 0,
  but it also does not advertise the capability, so the gate refuses to publish while it is connected.
- A data plane replica whose edge link is down is not connected and does not count, as ADR-0053 already says
  for degraded replicas.
- During a rolling upgrade of the control plane, replicas of an older version write no `config_streams` rows,
  so the data planes connected only to them are invisible to the gate and to the wait. Validation that lands
  on such a data plane may fail, and the order is retried, as for a degraded replica. Once every control plane
  replica runs this version, the view is complete again. In the same window, an older control plane replica
  that receives a data plane's tunnel report does not write `config_revision`, so the stored value stays
  stale. It can only be lower than the real one, never higher, so the wait times out and the order is retried;
  it never publishes early.
- Concurrent orders for the same host (for example two certificates naming it, or a renewal racing a host
  name change) replace each other's challenge, because a host holds one challenge at a time. The order that
  loses fails validation and is retried with back-off. Two orders that share several hosts can both lose.
- Specification sync through the coordinator, in addition to the items of ADR-0053: section 6.2 names
  `ReportTunnelsRequest.config_revision` as the acknowledgement of a revision. The IF-1 wording of
  `createCertificate` already matches decision 5; it could add that no connected data plane is not refused at
  create time.
