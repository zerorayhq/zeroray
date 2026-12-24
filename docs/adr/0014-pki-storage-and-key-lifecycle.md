# ADR-0014: PKI storage, key labels and certificate lifecycle

- **Status:** accepted; decision 4 (rejoin of a revoked replica) superseded by ADR-0049
- **Date:** 2026-11-23
- **Workstream:** WS11
- **Issue:** #37

## Context

Sections 5.11, 5.14, 7.1 and 8.2 fix the trust domains, that CA and signing keys live in a PKCS#11 token
(FR-CRT-04), the certificate lifetimes (30 days for rays, 7 days for cluster components) and that
`certificates`, `acme_accounts` and `ca_state` are WS11's tables. They leave open how CA and signer keys are
named in the token, how many CA levels exist, how long the CA lives, how issued certificates and revocation
are stored, what "the newest certificate" of IF-4 means in storage, how the signer key of ADR-0003 and
ADR-0009 rotates, and which certificate extensions each role gets.

## Decision

1. **One-level component CA.** The built-in component CA is a self-signed ECDSA P-256 root that issues
   leaves directly (`MaxPathLen 0`), valid for 10 years, created at the first start of the control plane
   (`Service.Bootstrap`, serialized across replicas by a PostgreSQL advisory lock). An intermediate adds
   nothing while the root key itself never leaves the token. Leaves never outlive the root. Root rotation is
   an M2 task; `ca_state` and the trust bundle already carry several roots, newest first.
2. **Keys in the token by label.** CA keys are labeled `zeroray-component-ca-<uuid>`, signer keys
   `zeroray-signer-<uuid>`, where the UUID is the `ca_state` row ID. Private keys are created with
   `CKA_SENSITIVE` true and `CKA_EXTRACTABLE` false and used only through `C_Sign` (`CKM_ECDSA`,
   `CKM_EDDSA`). The database stores only labels and certificates. A key store that is not a token is
   refused by `pki.New` unless a test sets `AllowSoftwareKeys`.
3. **Tables.** `ca_state` holds CA and signer key records with their certificates. Issued component
   certificates go into `ca_issued_certificates` and the rays and data plane replicas that hold them
   into `ca_subjects`; section 7.1 describes `ca_state` as holding issued certificates, and two extra tables
   keep the key records small and the per-subject queries simple. `enrollment_tokens` stores the SHA-256 of
   the token only. `certificates` holds server certificates with the private key sealed by the envelope
   master key under the associated data `certificates/<id>/private_key`. `acme_accounts` comes with ACME in M2.
   WS11 owns the `enrollment_tokens` and `ca_subjects` schema, because enrollment and join consume tokens
   inside the PKI transaction; WS1 owns `rays` and `ray_groups` (coordinator decision on issue
   #37, specification section 7.1 as updated in #56). A ray's `ca_subjects` row and its
   `rays` row share the UUIDv7 ID, with no foreign key across workstreams; they are to be linked
   through the proposed `RayRegistrar` interface (issue #37, gap 1). Ray tokens are single use
   and live at most 24 hours. Data plane join tokens are reusable until they expire (default 30 days, at
   most 365) or are deleted, so the replicas of a stateless Deployment join with one token (section 5.13,
   issue #64). `use_count` counts joins, and deleting a token sets `revoked_at` instead of removing the
   row. A reused replica name still gets 409 `replica_exists`.
4. **Newest certificate and revocation.** Each subject has exactly one certificate with `superseded_at`
   NULL (partial unique index); a renewal supersedes it in the same transaction that inserts the new one, with
   the subject row locked, so only the newest certificate can renew (IF-4) and concurrent renewals cannot
   both succeed. Revoking a subject sets `revoked_at` on the subject and on all its unexpired certificates;
   the trust bundle lists those serials (lower-case hex) until they expire. A revoked data plane replica may
   join again only with a token created after its revocation; its old serials stay revoked. (Superseded by
   ADR-0049 decision 5: a revoked replica name joins again only after its record is deleted.) Because a reusable
   join token can still admit a compromised replica under a new name, the procedure is: revoke the replica,
   delete (revoke) its join token and issue a new one. A revoked token stays listed until it expires.
5. **Extensions per role.** Every leaf has one URI SAN `spiffe://zeroray/<role>/<name>`, key usage
   digitalSignature, a random 127-bit serial and is backdated for clock skew,
   by one minute (`Config.LeafBackdate`; tests of short real-time renewals lower it, issue #130). Rays get
   clientAuth only; data planes and control plane replicas get serverAuth and clientAuth (edge link, join and
   peer relay). The signer certificate gets only id-kp-documentSigning (ADR-0003 decision 5).
6. **Signer key lifecycle.** WS11 holds the single Ed25519 signer key of ADR-0003 decision 5 and ADR-0009. A
   new key is created every 24 hours with a 48-hour window and a signer certificate covering the window; it
   signs from 60 seconds after creation (the first key at once), so the public key reaches all verifiers first
   (`api/spec/access-grant.md` section 4). At most two keys are published. A key whose window ended is
   destroyed in the token. Uses are separated by context prefixes: `zeroray.signed.v1` for `SignedMessage`,
   `zeroray/audit-checkpoint/v1` for checkpoints and, for grants, the PASETO v4.public pre-authentication
   encoding with the implicit assertion `zeroray/access-grant/v1`. `SignGrant` takes the JSON payload,
   writes the `{"kid":...}` footer for the key it picks and returns the complete token, so no caller can get a
   signature over another use's input or a footer naming another key. If a rotation runs so late that grants
   signed by the old key during the propagation delay would outlive its window, the new key signs at once. Key
   creation is audited only after its transaction commits, and the token object of a key whose transaction
   fails is destroyed. WS11 rotates the key and implements `GrantKeySource` (`GrantKeys`) and `GrantSigner`
   (`SignGrant`); WS3 issues grants through them (coordinator decision on issue #37, contract change #51,
   merged as #63).
7. **Control plane replica certificates** are issued in memory for the edge link and join connection and are
   never stored; a restart gets a new one. They last 7 days like other component certificates, are not
   individually revocable and produce no `certificate_issue` event; a compromised replica is handled by root
   rotation (M2).
8. **Rate limit.** Enroll and join attempts are limited per client IP with a token bucket per control plane
   replica (default one per 10 seconds, burst 5), in addition to any limit in the data plane. A request
   without a valid client IP is refused, so callers never share one bucket.
   *Amendment (#356):* the first refusal of a lockout writes `system.lockout` (audit-cef-mapping.md section
   3), then at most one per endpoint and client IP every 60 s, counted from the previous event. `attempts`
   counts failed attempts in a separate fixed 60 s window that starts with the client's first request, so an
   event can report the attempts of part of a window only. Each plane audits only its own
   refusals: the control plane for `/join` and for `/enroll` (relayed to `EnrollmentServer`), the data plane
   for `/enroll` and `/renew` on the tunnel hostname. With the defaults the control plane's bucket for
   `/enroll` is far stricter than the data plane's (5 per second, burst 30), so an enrollment lockout is
   normally recorded once, by the control plane; a client fast enough to exhaust the data plane's bucket too
   gets one event from each component (`dataplane` and `controlplane`) per window, and one more per further
   replica. The events are not merged across planes, because neither plane sees the other's limiter.
   On the data plane, `/enroll`, `/renew` and the portal each have their own bucket per client IP, so one
   address gets up to three times the per-IP allowance across them. This is deliberate: many rays and
   browsers can share one NAT address, and portal use from that address must not block certificate
   renewal (which would take rays offline) nor the reverse. The stricter control plane bucket still bounds
   enrollment attempts, and renewal requires a valid ray certificate.
9. **Self-signed server certificates** use a software ECDSA P-256 key (a server TLS key, not a CA key, so
   section 5.14 allows it), last 90 days and are renewed at two thirds of their lifetime.

## Consequences

- WS1 hosts `EnrollmentServer`, the Admin API handlers, `TrustBundle`, `ServerCertificates`, `Sign` and
  `RayCredentialKeys`, and calls `Bootstrap`, `RotateSignerIfDue`, `RenewDueCertificates` and
  `SyncKubernetesSecrets` periodically. The join hand-off, ray registration, revocation and control plane
  certificates need the interfaces proposed on issue #37.
- Ray registration (issue #93): an optional `RayObserver` receives `RayEnrolled`,
  `RayRenewed` and `RayRevoked` with the PKI transaction, before commit. An observer error rolls the
  enrollment, renewal or revocation back, including the token use. WS1 implements it to keep its rays
  table in step (#94); like the PKI code, it must use the transaction and take no other pool connection.
- The PKCS#11 tests of this package run only when `make test-pkcs11` includes `./internal/controlplane/pki/...`
  (requested from WS0).
- Several control plane replicas share one database; the rate limit is per replica.
- Code that holds a transaction loads the CA before `Begin` and makes no other pool query inside it, so
  concurrent enrollments cannot exhaust the connection pool while waiting on a token row lock.
- Revisit decision 1 when root rotation lands, and decision 6 if a hardware HSM without Ed25519 is chosen
  (section 5.14 fallback).
