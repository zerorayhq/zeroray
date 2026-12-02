# ADR-0046: Master key rotation without downtime

- **Status:** accepted
- **Date:** 2026-11-25
- **Workstream:** WS11 (with WS0, WS1, WS2, WS3 and WS9 for their sealed columns)
- **Issue:** #114, contract change #131 (design: #114 note 1758, approved by the orchestrator)

## Context

The WS11 acceptance criteria include "master key rotation re-wraps data keys without downtime" (FR-CRT-04,
sections 5.14 and 8.2). Secrets at rest are sealed with `internal/platform/envelope`. Each sealed value carries the
label of the PKCS#11 master key that wrapped its data key. `PKCS11Provider.Rotate` switches the key used for new
values, and older keys stay usable for unwrapping. Nothing yet created a new key, moved existing values to it, or
removed the old one.

The sealed columns belong to five workstreams: WS1 application credentials, WS2 identity provider client secrets
and login state, WS3 webhook endpoint HMAC secrets, WS9 recording data keys, and WS11 server certificate private
keys and ACME account keys. Section 7.1
keeps each schema with its owner. The control plane runs several replicas, and each replica has its own provider
instance on a shared token (ADR-0025 decision 5).

## Decision

1. **Contract.** WS0 adds `contracts.SealedRewrapper` together with `envelope.Envelope.Reseal` and
   `RewrapDataKey` (#131). Each owner implements a rewrapper for its own columns. A call works through a batch with
   a cursor and optimistic locking. It is idempotent, and it reports the rows it cannot open in `Failed` without
   stopping. `envelope.ErrNotTargetKey` means that this replica has not switched to the new key yet.
2. **State.** WS11 migration 0021 adds `master_keys`, which has one row per key label. The row whose
   `deactivated_at` is NULL is the current key. The current key's row also holds the state of the rotation:
   `switch_after`, `rewrap_finished_at`, `rewrap_remaining` and `rewrap_failed`. No key material is stored in it.
   Before the first rotation the table is empty and the configured `key_provider.pkcs11.key_label` is current. The
   first rotation records that label as the initial row.
3. **Start.** `pki.Service.RotateMasterKey` is triggered by the operator through the WS1 CLI command
   `controlplane pki rotate-master-key`. The specification sets no rotation interval, so there is no schedule. Under
   an advisory lock it does the following:
   - refuses to start while the previous rotation is still re-wrapping;
   - generates `zeroray-master-<uuid>` in the token as a sensitive, non-extractable AES-256 key;
   - makes that key current;
   - switches its own replica;
   - audits `key_rotate` with `details.key = "master_key"` and `phase = "start"`.
4. **Switch.** Every replica calls `SyncMasterKey` every 30 seconds (`DefaultMasterKeyPoll`, WS1) and switches its
   provider to the current label. At startup the control plane opens its provider with `pki.CurrentMasterKeyLabel`
   when that returns a label, and with the configured label otherwise. A restart after a rotation therefore seals
   under the current key, even after the configured key has been retired. The ADR-0025 marker is unchanged. It still
   only records that the installation has a master key.
5. **Re-wrap.** `RewrapMasterKeyIfDue` is a WS1 job on every replica, run with the poll. It starts once
   `switch_after` has passed, which is 60 seconds after the start (`MasterKeySwitchGrace`, two poll intervals). Each
   call:
   - switches the replica if needed, then takes a try-lock so that one replica at a time runs the pass;
   - drives every rewrapper (WS11's own two and those registered by WS1) through one complete pass, 100 rows per
     call;
   - finishes the rotation when every rewrapper ended its pass with only its failed rows remaining.
   Otherwise, for example after concurrent edits or values sealed by a replica that switched late, the next call
   runs another pass. The finishing pass is audited with the counts and the failed row keys. Row keys never hold
   secrets. The outcome is `success` when nothing remains and `failure` otherwise. A whole-rewrapper error leaves the
   rotation unfinished, and the pass is retried. Examples are a database outage or `ErrNotTargetKey`.
6. **Retire.** `RetireMasterKey(label, RetireMasterKeyOptions{Operator, Reason, AcceptUnreadableDigest})` runs
   through the WS1 CLI command `controlplane pki retire-master-key <label> [--accept-unreadable <digest>]`. It is a
   separate operator step, because backups taken before the rotation still need the old key. The audit entry names
   the operator (`actor.type = "admin"`). A fresh pass of every rewrapper runs first. Retiring is refused in these
   cases, and each refusal is audited:
   - for the current key (`master_key_current`);
   - while the rotation is re-wrapping (`master_key_rotation_in_progress`);
   - when any one rewrapper's pass left values it did not report as failed, for example values lost to a concurrent
     edit (`master_key_in_use`, retry later). Each rewrapper is evaluated on its own, so one owner's failed rows
     cannot hide another owner's unsettled values;
   - when rows were reported as unreadable (`master_key_unreadable_rows`, with the row keys and their digest);
   - while any store of sealed values has no registered rewrapper. Retiring would destroy the only key that opens
     those values, so the composition root fails closed: WS1 refuses `retire-master-key` unless a rewrapper is
     registered for every sealed store (WS1 application credentials, WS2 identity secrets, WS3 webhook secrets,
     WS9 recording keys and WS11's two), and a new sealed column needs its rewrapper before a key can be retired.
   What counts as unreadable: WS11's rewrappers report a row as failed only for a definitive failure, meaning
   `envelope.ErrDecrypt` or a key that an earlier retirement destroyed. Any other error, such as an unavailable
   token, fails the whole call, and the job retries it.
   The contract reports failed rows without the key they name, so the check cannot be limited to the label being
   retired. A row that cannot be opened stays unreadable whether or not the key exists, so the operator reviews the
   rows and then repairs them, deletes them, or accepts exactly that set. Accepting means passing
   `UnreadableDigest` of the rows, shown as `RewrapFailedDigest` in the status and in the refusal. If the set has
   changed since the operator reviewed it, retiring is refused (`master_key_unreadable_rows_changed`). Accepted rows
   and the digest are audited (`accepted_unreadable`, `accepted_digest`).
   Otherwise it destroys the key in the token through `PKCS11KeyStore.DestroyMasterKey`, sets `retired_at`, and
   audits `phase = "retire"`.
7. **Runtime privileges.** Migration 0021 grants `zeroray_app` SELECT, INSERT and UPDATE on `master_keys`, and
   UPDATE on `acme_accounts.key_sealed` only. `certificates` already had UPDATE.

## Alternatives considered

- **One WS11 job that knows every sealed column.** This needs less coordination, but it breaks path and schema
  ownership (section 7.1). Every new sealed column would also need a WS11 change.
- **Destroying the old key automatically when the re-wrap finishes.** This would make backups taken before the
  rotation unreadable without warning. Retiring stays an explicit operator step.
- **A rotation schedule by default.** The specification sets no interval. An operator or a later setting can call
  the same method.

## Consequences

- Reads and writes continue during a rotation. Old values stay readable until they are re-wrapped. Re-wrap batches
  are short and use optimistic locking, so a concurrent edit wins and is checked again on the next pass.
- A row that cannot be opened is reported by its key instead of blocking the rotation. Older keys are retired
  only after an operator repairs or deletes such rows, or accepts them as unreadable.
- WS1 wires the following: `Deps.MasterKeys` (the opened `envelope.PKCS11Provider`), `Deps.MasterKeyDestroyer`
  (the `PKCS11KeyStore`), the WS2, WS3 and WS9 rewrappers and its own (`Deps.Rewrappers` or `RegisterRewrapper`;
  both reject a nil rewrapper, also a typed nil, so WS1 registers a workstream's rewrapper only when it exists),
  the fail-closed guard of decision 6, the
  30-second `SyncMasterKey` and `RewrapMasterKeyIfDue` job, `CurrentMasterKeyLabel` at startup, and the
  `rotate-master-key`, `retire-master-key [--accept-unreadable <digest>]` and status commands (`MasterKeys`).
- Tests: `TestMasterKeyRotation*_FR_CRT_04` in `internal/controlplane/pki` cover start, switch, re-wrap, retire,
  replicas that switch late, failed rows, registered rewrappers, the runtime role, and continuous reads and writes
  on two replicas during a rotation. `TestMasterKeyRotationSoftHSM2_FR_CRT_04` (`make test-pkcs11`) checks the new
  key's token attributes, the re-wrap, the destroyed old key, and a restart with the current label.
