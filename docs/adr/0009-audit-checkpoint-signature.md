# ADR-0009: Audit checkpoint signature format

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS0
- **Issue:** #20

## Context

Section 5.10 says pruning writes a signed checkpoint, and the threat table in section 8.4 relies on
"periodic checkpoints signed and exported to SIEM" against tampering by a database administrator.
`api/spec/audit-cef-mapping.md` left the signature format to WS9. External verifiers in the SIEM need a fixed
format, and section 5.14 lists the keys allowed in the PKCS#11 token without an audit key.

## Decision

1. The signature is part of the checkpoint event, in `details.signature`, so it travels through the chain
   and both export formats, and the chain hash also covers it. SIEM verifiers use the key-value format,
   which carries the complete `details`.
2. The signed payload is the RFC 8785 canonical JSON of `checkpoint_id`, `time`, `through_event_id`,
   `through_hash` and `event_count`. The signature input is `"zeroray/audit-checkpoint/v1" || 0x00 ||
   payload`.
3. The algorithm is Ed25519 with the control plane signing key of section 5.14 (the access-grant key, which
   already signs `SignedMessage`). No new key enters the token, and the context string keeps the three uses
   apart. Because that key rotates every 24 hours, each checkpoint carries the signer certificate chain, and
   verifiers validate it against the component CA root at the checkpoint's `time`, with the same identity
   and extended key usage checks as `SignedMessage`.
4. Test vectors in `api/spec/testdata/audit-checkpoint/` and the checkpoint example 12 fix the format.

## Consequences

- WS11 implements `contracts.CheckpointSigner` on the signer key. WS9 builds the payload, stores the event as
  written in `audit_checkpoints`, and verifies checkpoints in `GET /audit-events:verify`.
- A CA root rotation reaches verifiers through the chain itself: a `system.key_rotate` event carrying the new
  root, covered by a checkpoint signed under the old root. Verifiers keep old roots for older checkpoints.
- `mtls.VerifySigner` checks the signer certificate at the current time; WS9 needs a variant that verifies
  at the checkpoint's `time`.
- A retired signer private key must be destroyed once its certificate has expired. Otherwise anyone with
  token access could sign backdated checkpoints inside the old certificate's validity.
- Section 5.14 names the key only as the access-grant signing key; that it also signs `SignedMessage`
  envelopes and checkpoints should be added to the specification (raised with the coordinator).
- A compromise of the signing key also allows forged checkpoints for the window of its certificate; the
  exported copies in the SIEM remain the reference.
