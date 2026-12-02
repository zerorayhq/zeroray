# ADR-0024: Application grant revocations go through a transactional outbox

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS1
- **Issue:** #30

## Context

`contracts.GrantRevoker.RevokeApplication` (issue #51) must be called when an application is deleted or
disabled, or its target or ray group changes (FR-POL-01). The change is committed by the Admin API in
WS1's database transaction, and the revocation runs in WS3's policy engine. A call after the commit is lost
when the replica stops between the commit and the call, or when the policy engine is unavailable. A failed
call cannot be retried by the administrator either: after a delete the application is gone, and repeating
the update changes nothing. The specification does not say how the two are kept consistent.

## Decision

1. The Admin API writes a row to `application_revocations` (application ID, typed reason) in the same
   transaction as the change. The table has no foreign key, so the row outlives a deleted application.
2. An update queues a revocation when the application goes from enabled to disabled, or its target host,
   target port or ray group changes. Enabling, renaming, assigning a policy and other edits do not
   revoke here, because the contract names only the four cases above. A policy assignment takes effect
   with the next configuration revision (FR-POL-07); revoking grants after a policy change is the policy
   engine's decision.
3. The singleton job `grant-revoke` (one replica at a time, `internal/controlplane/core/jobs`) reads the
   queued rows, calls `RevokeApplication` once for every distinct application and reason with
   `REVOCATION_REASON_APPLICATION_CHANGED`, and deletes exactly the rows of the calls that succeeded. A failed
   call keeps its rows for the next run. Delivery is at least once; `RevokeApplication` is idempotent.
4. The job runs every 2 seconds and is woken right after a transaction that queued a revocation, so the
   usual latency is that of one call.
5. Until the policy engine is plugged into the control plane, rows accumulate and are delivered once it is,
   as with the audit outbox (ADR-0016).

## Consequences

- A committed change that invalidates grants always leads to their revocation, even across a crash or an
  outage of the policy engine.
- Data planes already stop routing to a deleted or disabled application with the configuration revision of
  the same transaction; the revocation additionally ends grants and tunnel streams that are open.
- Migration `0009_application_revocations.sql` adds the table; its number is assigned at merge time like
  every migration.
