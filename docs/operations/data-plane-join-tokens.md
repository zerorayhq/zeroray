# Data plane join tokens and replica recovery

Operator procedure for the data plane join tokens of section 5.13 of the specification: issuing them,
rotating them, and recovering when a data plane replica or a join token may be compromised. Maintained by
WS13. Sources: specification sections 5.13 and 8 (threat "Rogue data plane joins with a stolen join token"),
ADR-0003 decision 3, ADR-0014 decisions 4 and 5, IF-1 `EnrollmentToken` operations
(`api/openapi/admin.yaml`), IF-4 join (`api/openapi/enroll.yaml`), IF-8 action `dataplane_join`.

## How join tokens work

- A data plane replica joins the control plane once per replica name with a data plane join token
  (`POST /join/v1/join` on the replica's 8443 listener). After that it keeps its certificate and renews it
  over the edge link. Data plane certificates last 7 days.
- Data plane tokens are reusable, because replicas are stateless and get a new pod name after every
  reschedule. Every rescheduled pod joins again under its new name. A token stays valid until it expires
  (default 30 days, at most 365) or is deleted. Ray enrollment tokens stay single use and last at
  most 24 hours.
- The join runs only on connections that the control plane dials to its configured data plane targets
  (ADR-0003 decision 3). A stolen token alone does not admit a rogue replica: the attacker must also be
  reachable as a configured target.
- Every join is audited (IF-8 class `system`, action `dataplane_join`). A replica name that already holds an
  unexpired, unrevoked certificate is refused (`409 replica_exists`).
- Deleting a token stops new joins only. Replicas that already joined keep their certificates. A replica is
  revoked on its own.

## Issue a token

Create the token with the Admin API (role System Administrator):

```
POST /api/admin/v1/enrollment-tokens
{"kind": "dataplane", "description": "dmz-a data plane", "expires_in_seconds": 2592000}
```

The response holds the token once; only its hash is stored. Pick the shortest lifetime that covers your
rescheduling and scaling window. A replica that is rescheduled after the token expired cannot join again
until it gets a new token.

Pass the token to the data plane chart through a Kubernetes secret, never as a plain value. The chart reads
it from `dataplane.edge.joinTokenSecret` (secret name) and `dataplane.edge.joinTokenKey` (key in the
secret, default `token`). Set `dataplane.edge.joinCAFingerprint` as well: the replica pins the control plane
by this CA fingerprint when the control plane dials it (ADR-0003 decision 3). None of this takes effect until
`dataplane.edge.enabled=true`, which defaults to `false` in every profile. Because the fingerprint exists only
once the control plane CA does, enabling the edge is a second `helm upgrade` after the first install.

## Rotate a token

1. Create a new data plane token as above.
2. Update the data plane secret with it. Running replicas are not affected, because they do not use the
   token again; pods that are rescheduled from now on join with the new token.
3. Delete the old token: `DELETE /api/admin/v1/enrollment-tokens/{id}`. Its state becomes `revoked` and it
   stays listed until it expires.

## Check token use

`GET /api/admin/v1/enrollment-tokens?kind=dataplane` lists the tokens with their state, use count and most
recent join. The audit log has a `dataplane_join` event for each join attempt with its outcome. A successful
join names the replica as the target; a refused join carries the name the replica gave as the actor and,
when the token was recognized, the token id: `GET /api/admin/v1/audit-events?class=system&action=dataplane_join`. A join from a replica name
you do not expect, or refused joins with a token you still trust, are reasons to start the recovery below.

## Recover from a compromised replica or token

Treat a compromised replica as a compromised token as well: the token sits in a secret that every replica in
the DMZ mounts, so the attacker can read it, and could read any new token written there while the
compromised pod still runs. Do the steps in this order. Removing the replica first ends its edge link
(see step 1 for what stays exposed until it can be revoked).
Deleting the token next stops the attacker from joining again under a new name. Writing a new token last,
once the compromised pod is gone, keeps the new token out of the attacker's reach. Pods rescheduled between
steps 2 and 3 cannot join until step 3 is done.

1. **Revoke the replica.** This revokes its certificate and ends its edge link.
   > **Not yet available.** IF-1 has no operation to revoke a data plane replica: `/certificates` covers
   > server certificates only, and `/rays/{id}:revoke` covers rays. Section 8 and the
   > `deleteEnrollmentToken` description already assume such an operation; until the contract has one
   > (raised on #39), do this instead:
   > - Remove the replica from the data plane targets the control plane dials. These are the configured DNS
   >   name or address list of section 5.13. With the headless Service of a single cluster install, deleting
   >   the pod removes it from the targets.
   > - Delete the pod.
   >
   > What stays exposed: the replica's certificate stays valid until it expires, at most 7 days after its
   > last renewal. It cannot renew, because renewal runs over the edge link that the control plane no
   > longer dials. Until it expires, other replicas may still accept it on the peer relay (8444, ADR-0014
   > decision 5). The chart's network policy already limits 8444 to data plane pods within one cluster,
   > so the remaining exposure is from inside the data plane namespace, or across clusters in the split
   > topology, where you should restrict 8444 at the network level.
2. **Delete the join token** the replica used: `DELETE /api/admin/v1/enrollment-tokens/{id}`. New joins
   with it are refused and audited (`details.reason` `token_revoked`). Replicas that already joined with it
   are not revoked by this; handle each suspect replica as in step 1.
3. **Issue a new token** and update the data plane secret, as in "Rotate a token", after the compromised
   pod is gone. A revoked replica name may join again only with a token created after its revocation; its
   old certificate serials stay revoked (ADR-0014 decision 4). A join under a revoked name with an older
   token that is still active is refused and audited as a `dataplane_join` failure with `details.reason`
   `replica_revoked`; after the recovery, such events mean that another older join token is still valid and
   should be deleted too. Retries with the token deleted in step 2 are audited as `token_revoked`.
4. **Replace the server certificates and keys** the replica held. A data plane holds the private keys of
   the portal, application and tunnel endpoint certificates (section 8), so treat every one of them as
   leaked:
   - `self_signed` certificates: `POST /api/admin/v1/certificates/{id}:renew`.
   - `upload` and `kubernetes_secret` certificates, and the chart's own TLS secret
     (`dataplane.tls.existingSecret` or `dataplane.tls.selfSigned`): `:renew` does not apply (409). Create a
     new key and certificate outside ZeroRay, then replace the uploaded certificate or the secret.
   - `acme` certificates: ACME renewal through the Admin API is not available yet (M2); replace them as
     for uploaded ones.

   Revoke the old certificates at their issuer where it supports revocation.
5. **Terminate the active sessions.** A compromised data plane can read and alter the traffic of active
   sessions and replay live grants until they expire (section 8). Requests are balanced across replicas and
   IF-1 sessions do not record which replica served them, so terminate every session that was active since
   the suspected compromise: `POST /api/admin/v1/sessions/{id}:terminate`.
6. **Review the audit log** for the period since the suspected compromise: `dataplane_join` events and the
   access decisions and sessions of that period. No audit event records which data plane replica served a
   request, so they cannot be narrowed to the compromised one (raised on #39). A data plane cannot
   read stored target credentials, because they are sealed to rays, so those need no rotation because
   of a data plane compromise alone (section 8).

## Status

- Token issuing, listing, rotation and deletion are in IF-1 as of #66, and the control plane implements
  reusable data plane tokens, the `revoked` state and the use count as of WS11 #69.
- Replica revocation has no IF-1 operation yet (see step 1). The control plane already refuses a revoked
  name with an older token that is still active (`replica_revoked`, ADR-0014 decision 4). The PKI service
  has a function to revoke a data plane replica, but nothing outside its tests calls it yet, so in practice
  an operator cannot revoke a replica until IF-1 has the operation.
- The live end-to-end check of the stolen join token threat runs once the k3d CI job runs the e2e suite (#50);
  until then WS11 tests the store behavior in `internal/controlplane/pki`.
