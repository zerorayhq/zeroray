# ADR-0053: ACME TLS-ALPN-01 challenges on the data plane

- **Status:** accepted (orchestrator, 2026-11-26, #129)
- **Date:** 2026-11-26
- **Workstream:** WS0 (contracts-architect)
- **Issue:** #129; implemented by WS1, WS4 and WS11

## Context

Section 5.10 keeps HTTP-01 and TLS-ALPN-01 available for ACME servers other than the DNS-01 reference setup.
The ACME client runs in the control plane (WS11), but only the data plane replicas serve the public hostnames,
so they must answer the validation requests. IF-2 had no way to hand a pending challenge to every replica, so
WS11 answers `422 challenge_not_available` for these two types.

Issue #129 asked for an `AcmeChallenge` carrying `certificate_chain` and `private_key` for TLS-ALPN-01. It
also asked whether that throwaway key may travel in the configuration.

Two further constraints apply:

- The data plane accepts only TCP 443 from the internet (sections 4.1 and 5.3). HTTP-01 would need an inbound
  port 80.
- In the split reference topology, the control plane and the data plane are separate charts in separate
  clusters, so their versions differ during every upgrade and rollback (NFR-OPS-01).

## Decision

1. **TLS-ALPN-01 only.** The data plane answers TLS-ALPN-01 on port 443, and the control plane answers DNS-01
   through the DNS provider. HTTP-01 is not offered, because it would open a plaintext internet-facing port
   that sections 4.1, 5.3 and 8 do not allow. `AcmeChallengeType` reserves the value 1 and the name
   `ACME_CHALLENGE_TYPE_HTTP_01`, so a later decision can add it without renumbering. WS11 keeps answering 422
   `challenge_not_available` for HTTP-01. The IF-1 `acme.challenge` enum keeps the value `http-01`, so existing
   clients still decode, and its description says that the value is refused with that code. Section 5.10's "HTTP-01 and TLS-ALPN-01 stay available" is to be
   corrected to TLS-ALPN-01 through the coordinator.
2. **Contract.** IF-2 `ConfigSnapshot.acme_challenges` holds the pending challenges, and
   `ConfigChange.upsert_acme_challenge` and `delete_acme_challenge` change them, keyed by host and token. An
   `AcmeChallenge` holds `host`, `token`, `type`, `key_authorization` and `expires_at`.
3. **No private key travels.** The RFC 8737 validation certificate is self-signed and is fully determined by
   `host` and the SHA-256 digest of the key authorization. The key authorization itself is public by design.
   Each replica therefore builds the certificate and its throwaway key in memory, and the contract has no
   certificate or key field. This deviates from the issue on purpose, and it keeps the configuration stream
   free of new secrets.
4. **Serving (WS4).** The full rules are in the comments on `ACME_CHALLENGE_TYPE_TLS_ALPN_01` and
   `AcmeChallenge`:
   - The interception happens before SNI routing, for every route kind including the tunnel hostname. It
     applies to a ClientHello whose SNI equals `host` and whose only ALPN protocol is `acme-tls/1`.
   - The data plane negotiates TLS 1.2 or later and selects `acme-tls/1` in its ServerHello.
   - The validation certificate has exactly one dNSName SAN, and a critical id-pe-acmeIdentifier extension
     whose value is the DER OCTET STRING of the 32-byte digest.
   - The connection ends after the handshake.
   - The host is matched exactly, case-insensitively, against SNI, with no wildcard or parent fallback.
   - Among several challenges for one host, the one with the latest `expires_at` wins, then the greatest
     token.
   - An unset `expires_at` means the challenge is never answered. `expires_at` is compared with the replica's
     clock.
5. **Capability gating.** A data plane advertises `acme-challenges/1` in `WatchConfigRequest.capabilities`.
   The control plane publishes challenges, and counts acknowledgements, only while every connected replica
   advertises it. Otherwise `pki.ChallengePublisher` fails, and WS11 answers 422 `challenge_not_available`
   or retries later. This is what makes an acknowledgement mean "serves it". The check happens when a challenge
   is published. A replica without the token that connects later is treated like a degraded replica: validation
   that reaches it may fail, and WS11 retries. A challenge that is already published is not withdrawn because of
   it. Without the gate, an old replica
   would report the new revision after silently dropping the unknown snapshot field, and validation landing on
   it would fail against the ACME server's limits.
6. **Unknown change types are skipped.** A data plane skips a `ConfigChange` whose type it does not know and
   applies the rest of the delta. Snapshots already ignore unknown fields. This ends the reconnect loop for
   this and every future change type. WS4 changes `internal/dataplane/edge/config.go` accordingly. Until then,
   the capability gate keeps challenge changes away from old replicas. Skipping is safe only for changes whose
   absence does not weaken enforcement. A future change type that tightens enforcement is therefore introduced
   only behind a capability token. The control plane counts a replica without that token as not running any
   revision that contains the change.
7. **Publishing (WS1, WS11).** `pki.ChallengePublisher` works in this order:
   - it upserts the challenge and publishes a revision;
   - it returns once every connected replica reports that revision, or fails after a timeout;
   - WS11 tells the ACME server that the challenge is ready only after the publisher returns;
   - WS11 deletes the challenges of an order when all its authorizations are valid, or when the order fails.

   `expires_at` is set to the authorization expiry.

## Consequences

- **WS4:**
  - the `acme-tls/1` interception and the in-memory validation certificate;
  - the selection rules;
  - the capability token in `WatchConfigRequest`;
  - skipping unknown change types.
- **WS1:**
  - the challenge storage;
  - the snapshot and delta entries;
  - the capability check over the connected replicas;
  - the publisher's wait for acknowledgements.
- **WS11:** replaces `challenge_not_available` for TLS-ALPN-01 with the publisher. The Pebble acceptance test
  covers TLS-ALPN-01 and DNS-01 against the real data plane in k3d.
- **WS12:** no new port; the data plane keeps exposing only 443 and 8443.
- **Degraded replicas:** a replica whose edge link is down still serves public traffic (NFR-HA-02), but it
  does not count as connected and does not receive the challenge. Validation that lands on it fails, and WS11
  retries the authorization. Operators of non-DNS-01 ACME servers should expect occasional retries while a
  replica is degraded.
- **Specification sync through the coordinator:**
  - section 5.10 drops HTTP-01;
  - the WS11 acceptance criterion (Pebble for HTTP-01 and TLS-ALPN-01) becomes TLS-ALPN-01 and DNS-01;
  - the 6.2 `ConfigService` notes list ACME challenges among the delta contents;
  - `WatchConfigRequest.capabilities` is described.
