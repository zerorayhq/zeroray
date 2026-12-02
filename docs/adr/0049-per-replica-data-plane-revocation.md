# ADR-0049: Per-replica revocation of data planes

- **Status:** accepted
- **Date:** 2026-11-26
- **Workstream:** WS0 (contracts-architect)
- **Issue:** #128 (threat-model finding F1, specification section 8.4); implemented by WS11 and WS1, verified by
  WS13

## Context

Section 8.4 requires that a single data plane replica can be revoked. IF-1 had no operation for it. A replica
that is compromised, or that joined with a stolen data plane join token (section 5.13), keeps a valid cluster
certificate for up to 7 days. It also keeps renewing that certificate over the edge link. The stopgap in
`docs/operations/data-plane-join-tokens.md` (remove the replica from the dialed targets, delete its pod) does not
invalidate the certificate. Data planes are joined through IF-4, not created through the Admin API, so the
Admin API had no data plane resource at all.

## Decision

1. **Resource.** IF-1 gets the area "Data planes", owned by WS11, which holds the join records, the
   certificates and the trust bundle:
   - `GET /dataplanes` and `GET /dataplanes/{id}` for all three roles, read-only like rays (section 5.9);
   - `POST /dataplanes/{id}:revoke` and `DELETE /dataplanes/{id}` for System Administrators.

   A `DataPlane` is identified by a ResourceId. Its `name` is the replica name of the certificate identity
   `spiffe://zeroray/dataplane/<name>`.
2. **Revoke semantics.** One transaction does all of the following:
   - marks the replica `revoked`, with the reason;
   - adds the serials of all its unexpired certificates to `TrustBundle.revoked_certificate_serials` (IF-2);
   - removes the replica from the configuration's `DataPlaneReplica` list;
   - writes `admin.invoke` with `operation` `revoke`, target type `dataplane` (IF-8).

   WS11 then calls `RevisionNotifier.ConfigChanged`. Peer replicas refuse the revoked certificate on port 8444
   as soon as they apply the new trust bundle. The operation is idempotent.

   Revoke, join (IF-4) and renewal (IF-2 `RenewDataplaneCertificate`) all take the same lock: the replica's
   `ca_subjects` row, `FOR UPDATE`. A renewal or join that races a revocation therefore either completes before
   it, and its new serial is revoked with the rest, or sees the revocation and fails.
3. **Edge links close within 10 seconds.** Every control plane replica closes its edge links to the revoked
   replica within 10 seconds of the revocation, the same bound as ray revocation (FR-CON-05). From then
   on it opens no link to a peer whose certificate serial is revoked or whose replica name is revoked. The
   replica that served the revoke call closes its own links at once through
   `contracts.DataPlaneLinkCloser` (WS1). The other control plane replicas act on the new revision. If the
   closer fails after the transaction has committed, the call still answers 200: the revocation stands, and
   that replica closes the links through the same revision path as the others, within the same 10 seconds. The
   failure is logged. Renewal runs only over the edge link, and IF-2 already answers `PERMISSION_DENIED` to
   `RenewDataplaneCertificate` for a revoked replica (`api/proto/zeroray/edge/v1/enrollment.proto`). So even
   a link that is still open during those 10 seconds cannot renew.
4. **The join token is not revoked automatically.** Join tokens are reusable within bounds (section 5.13) and
   are usually shared by every replica of a deployment. Revoking the token automatically would stop healthy
   replicas from rejoining after a reschedule. The response names `join_token_id`, and the operation text tells
   the administrator to delete that token when it may have leaked. Otherwise a new replica name can still join
   with it.
5. **Rejoin refused until the record is deleted.** This supersedes the rejoin rule of ADR-0014 decision 4,
   under which a token created after the revocation revived a revoked replica name. No token revives a revoked
   name any more. `/join/v1/join` (IF-4) checks in this order:
   1. The token is checked first. An unknown, expired or deleted token gets 401 `invalid_token`, whatever the
      replica name, so revoked names cannot be probed without a valid token.
   2. Only with a valid token does a revoked replica name get 403 `replica_revoked`.

   Today's implementation answers 401 `invalid_token` with the reason `replica_revoked`
   (`internal/controlplane/pki/join.go`). WS11 changes it to this order.

   `DELETE /dataplanes/{id}` is allowed only for a revoked replica or one whose certificate has expired. It
   frees the name and writes `admin.delete`. Stateless replicas use their pod name, which is new after every
   reschedule, so a blocked name does not block the deployment.
6. **Deleting does not undo a revocation.** After `DELETE /dataplanes/{id}`, the serials of the replica's
   revoked certificates stay in `TrustBundle.revoked_certificate_serials` until each certificate's
   `not_after`, like any other revoked serial. WS11 keeps them as tombstones that outlive the replica record,
   and a new join under the freed name gets a new certificate and a new serial. A certificate the replica held
   before the delete therefore never becomes valid again.
7. **Server keys held by the replica.** Every replica receives the private keys of the public server
   certificates in its configuration snapshot (IF-2 `ServerCertificate.private_key`). Revocation removes the
   replica's identity but cannot take those keys back. When a replica is revoked because it may be
   compromised, the operator renews every server certificate that the replica held, and revokes it where the
   issuer supports that. WS13 adds this step to the data plane revocation runbook.

## Consequences

- ADR-0014 decision 4 is superseded for the rejoin of a revoked replica name. Its other parts, such as
  revoked serials staying listed until expiry and the newest-certificate rule, stand.
- Threat-model finding F1 can be closed once WS11 and WS1 implement the operation and WS13's live scenario
  shows a revoked replica losing its edge link and failing to rejoin.
- Until WS11 provides `DataPlanesHandlers`, the area answers 501 through the Admin API area guard.
- An attacker holding a leaked join token can still join under a new name until an administrator deletes the
  token. Deleting the token is the documented second step of the response.

## Rejected alternatives

- **Revoke through the certificates area.** Component identities are deliberately not listed there, and the
  edge link and rejoin rules belong to the replica, not to one certificate.
- **Automatic join token revocation.** Rejected for the reason in decision 4.
- **Short certificate lifetime instead of revocation.** A shorter lifetime still leaves a window of hours,
  and a compromised replica keeps renewing over the edge link.
