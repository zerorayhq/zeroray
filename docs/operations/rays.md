# Rays

Sources: specification sections 4.5 (flow C), 5.5 and 5.6, IF-1 ray groups, rays and enrollment
tokens, IF-4 enrollment, [`deploy/README.md`](../../deploy/README.md) ("Ray with Compose"), ADR-0015,
ADR-0035, [ADR-0094](../adr/0094-signed-ray-trust-pinning-revocation-root-rotation.md).

## How rays work

A ray runs in an internal network next to the applications it publishes. It dials out to the data plane
on TCP 443 (`tunnel.<base-domain>`, mutual TLS) and publishes no port. It keeps two tunnels open by default,
reconnects with backoff, and keeps working on its last signed configuration while the data plane is
unreachable. It reaches only the targets in its signed configuration (FR-CON-04) and verifies the access
grant on every stream.

Rays belong to a **ray group**. An application names one group, and the data plane sends each new
stream to the least-loaded healthy ray of that group. Run at least two rays per group, on
different hosts, so that one can be upgraded or fail without an outage.

**Tunnels per ray and data plane replicas.** Each data plane replica balances new streams over the rays it
holds a tunnel to; it hands a stream to another replica only when it holds no tunnel to the group at all
(section 5.4 of the specification). A ray spreads its tunnels over distinct replicas
([ADR-0080](../adr/0080-ray-tunnels-on-distinct-replicas.md)), so with at least as many tunnels as data plane
replicas every replica reaches every ray and the whole group shares the load. The default of two tunnels
covers the chart's default of two replicas. With more replicas (three with
[`values-ha.yaml`](../../deploy/helm/zeroray/values-ha.yaml)), set `ZERORAY_RAY_TUNNELS` (Compose, `.env`) or
`ray.tunnels` to at least the replica count, at most 8. With fewer tunnels the group still works and fails
over, but a replica sends its streams only to the rays it holds tunnels to, so the load across the group can
be uneven (issue #290).

The ray image also runs `guacd` on its loopback for RDP, VNC, SSH and telnet (ADR-0035). No extra
configuration is needed.

## Roll out a ray

1. **Group.** A System Administrator creates the group once:
   `POST $ADMIN/ray-groups` with `{"name": "dc1-web"}`. The response's `id` is the group ID used below.
2. **Token.** Create a single-use enrollment token for the group. It is valid for at most 24 hours (section 4.5):

   ```sh
   curl -sS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"kind":"ray","ray_group_id":"<group id>","description":"dc1-web-01"}' \
     "$ADMIN/enrollment-tokens"
   ```

   The response holds the token value once. Hand it to whoever starts the ray over a channel you trust.
   The token also lists `ca_fingerprints`, the fingerprints of the component CA roots that may issue the ray's
   certificate while the token is valid (public, not secret; tokens created before the upgrade to ADR-0094 have none).
   Pass them to the ray as `ZERORAY_ENROLLMENT_CA_FINGERPRINTS` (comma or space separated) to **pin** the
   component CA: the data plane relays the enrollment response, and without a pin the ray trusts whatever CA
   bundle arrives there on first use. A pinned ray refuses a response whose certificate does not chain to a
   pinned root (or to a root added by a signed rotation from one), and the token is used up then.
3. **Start.** On the ray host (Docker with Compose), from [`deploy/ray/`](../../deploy/ray/):

   ```sh
   umask 077
   cp .env.example .env
   # edit .env: ZERORAY_DATAPLANE_URL=https://tunnel.<base-domain>,
   # ZERORAY_ENROLLMENT_TOKEN=<token from step 2>, ZERORAY_RAY_TAG=<release version without the leading v>,
   # ZERORAY_ENROLLMENT_CA_FINGERPRINTS=<ca_fingerprints from step 2, comma separated>
   docker compose up -d
   ```

   Compose reads these variables from `.env` next to `compose.yaml`; [`.env.example`](../../deploy/ray/.env.example)
   lists every variable the shipped Compose files use, with placeholders.
   `ZERORAY_ENROLLMENT_CA_FINGERPRINTS` is optional and recommended: the token's `ca_fingerprints` (public),
   which the ray pins at enrollment (ADR-0094). Leave it empty for a token without them (a control plane from
   before ADR-0094); the ray then trusts the CA bundle it receives on first use. In the cluster, put them in the
   key `ca-fingerprints` of the Secret `ray-enrollment` ([`ray.yaml`](../../deploy/kubernetes/ray.yaml)); the
   Kubernetes operator pins its rays by itself.
   `ZERORAY_DATAPLANE_URL` must be `https://` plus the tunnel host (an optional port, no path); the ray refuses
   anything else at start. `ZERORAY_RAY_TAG` defaults to `0.1.0` and `ZERORAY_RAY_IMAGE` to
   `ghcr.io/zerorayhq/zeroray/ray`; set them to the release you run (the images on `ghcr.io` are public; log in
   first only for a private mirror). `ZERORAY_LOG_LEVEL` (default `info`) is passed through too. If the data
   plane certificate comes from a private CA, add the overlay and the CA file:

   ```sh
   ZERORAY_SERVER_CA_FILE=./dataplane-ca.crt docker compose -f compose.yaml -f compose.server-ca.yaml up -d
   ```

   The other settings of the ray binary (tunnel count, drain timeout, host name, CA fingerprints;
   [`cmd/ray/README.md`](../../cmd/ray/README.md#configuration)) are not in the shipped `compose.yaml`; add them
   under `environment:` in a Compose override file of your own, for example
   `ZERORAY_ENROLLMENT_CA_FINGERPRINTS: "<fingerprints from step 2>"`.
   Without `ZERORAY_RAY_HOSTNAME` (or a Compose `hostname:`) the ray reports the container's host name, which is
   the short container ID, so set a recognisable name there.
4. **Check.** `GET $ADMIN/rays?ray_group_id=<group id>` lists the ray as `online` with its host name,
   tunnels and certificate; the token is `used` in `GET $ADMIN/enrollment-tokens`. Enrollment is audited as
   `system.ray_enroll`. After the first start, remove the token from `.env`: it is used up.

The ray stores its key, certificate and trust anchors in the `ray-state` volume
(`/var/lib/zeroray/ray`). It runs as UID 65532 with a read-only root filesystem. Its certificate is
renewed over the tunnel.

**Component CA rotation.** A ray learns a new component CA root from control-plane-signed root rotations that
the data plane relays on its tunnels (`TrustUpdate`), verified against a root it already holds. A ray built with
ADR-0094 that connects at least once between the publish phase of a rotation and the end of its certificate's
life therefore needs no new enrollment after the switch. Rays built before ADR-0094 still need a new enrollment
inside the publish window ([certificates](certificates.md)). After an emergency rotation because a root was compromised, enroll again every
ray that was reachable through a possibly compromised data plane in that time, with the new token's fingerprints
(ADR-0094 decision 3.10).

Firewall rules for the ray host: outbound TCP 443 to the data plane load balancer, and outbound to
the targets it publishes. Nothing inbound.

## Rays in Kubernetes

Two installations run rays inside a cluster instead of with Compose:

- The single-node installer creates the ray group `local` (installer variable `RAY_GROUP`) with one ray in the
  cluster ([single-node guide](../../deploy/single-node/README.md)).
- The Kubernetes operator runs and enrolls the rays of a `RayGroup` custom resource with `spec.rays` itself: a
  StatefulSet `<name>-ray` with one identity volume per ray, single-use enrollment tokens that it issues and
  stores in the Secret `<name>-ray-enrollment`, and a NetworkPolicy that limits the rays' egress. Scaling down
  or deleting the RayGroup revokes and deletes the rays it removes. See the
  [Kubernetes operator guide, section 6](../manuals/kubernetes-operator.md#raygroup) and
  [In-cluster rays](../../cmd/operator/README.md#in-cluster-rays).

Do not mix the two ways in one group: the operator manages only the rays that enrolled with its own tokens, so
rays added by hand to an operator-run group are not scaled, replaced or removed with it, and a ray that used one of
the operator's tokens without reporting the matching pod's host name is revoked (Event `RayRejected`).

## Upgrade

Upgrade one ray of a group at a time:

1. `docker compose pull && docker compose up -d` with the new `ZERORAY_RAY_TAG`.
2. Compose stops the old container with SIGTERM. The ray drains: it accepts no new streams and keeps
   existing ones for its drain timeout (30 seconds by default, or the value in its signed configuration).
   New streams go to the other rays of the group meanwhile. Docker, however, kills a container 10
   seconds after SIGTERM unless the service sets a longer `stop_grace_period`, and the shipped
   `compose.yaml` sets none yet (see Status). Until it does, run `docker compose up -d --timeout 40` or
   `docker compose stop --timeout 40` so the drain can finish.
3. Wait until the new ray is `online` again before the next one.

Upgrade the cluster before the rays: the data plane supports the current and the previous tunnel
protocol version (section 6.3).

## Remove or revoke

- **Planned removal.** Stop the container (`docker compose down -v` also removes the `ray-state` volume), revoke
  the ray, then delete its record (`DELETE $ADMIN/rays/{id}` with `If-Match`). Delete accepts only a revoked ray
  or one that never connected, and answers 409 otherwise.
- **Compromised host.** Revoke the ray at once. The reason is required and goes into the audit entry:

  ```sh
  curl -sS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d '{"reason":"host dc1-web-01 compromised"}' "$ADMIN/rays/<ray id>:revoke"
  ```

  Its certificate is no longer accepted and its tunnels close within 10 seconds (FR-CON-05); the revoked ray
  stops and does not reconnect. The ray writes its `revoked` marker only when the revocation carries the
  control plane's signature and it verifies; a revocation a data plane sends without one only ends that tunnel,
  and the ray keeps retrying while every data plane refuses it. A ray that missed a CA switch cannot verify a
  revocation signed under the new root and retries until its certificate expires, without serving traffic
  (ADR-0094 decision 2.6). Then rebuild the host and enroll a new ray with a new token. Never reuse the
  old `ray-state` volume.
- **Leaked enrollment token.** Delete it (`DELETE $ADMIN/enrollment-tokens/{id}`): it becomes `revoked` and is
  refused from then on. A token that was already used answers 409 `token_used`; revoke the ray that enrolled
  with it instead (`used_by` in the token names it).

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Ray stops with `enrollment refused` and `the CA bundle holds no pinned root` or `does not chain to the trust anchors` | The response did not come from the pinned component CA: wrong or stale `ZERORAY_ENROLLMENT_CA_FINGERPRINTS`, a CA rotation after the token was created behind a data plane that does not relay `root_rotations` yet, or a data plane that is not yours. Check the fingerprints against the token, create a new token (it lists the current roots) and start again. |
| Ray logs `ray revocation without a verified signature` or `tunnel closed as revoked without a verified ray revocation` | A data plane claimed the ray is revoked without a signed revocation: a control plane or data plane that does not sign revocations yet, a revocation signed under a root the ray does not hold, or a misbehaving data plane. The ray keeps its identity and reconnects with backoff. If the ray really is revoked, rebuild the host as above. |
| Ray never becomes `online` | Container logs (`docker compose logs`). The token may be expired or used (`not enrolled and no enrollment token` means the state volume is empty and the token is missing). `ZERORAY_DATAPLANE_URL` must be the tunnel host, and the data plane certificate must be trusted (`compose.server-ca.yaml`). A ray that logs `this ray was revoked` enrolls again only with a new token in `ZERORAY_ENROLLMENT_TOKEN` (after a compromise, rebuild the host instead). |
| Application answers `target_unreachable` (502) | The group has no online ray, or the ray cannot reach the target. The dashboard issue list (`GET $ADMIN/issues`) reports offline rays and failing target probes. |
| Remote sessions fail but HTTP works | `guacd` inside the container: the health check covers it, and `docker compose ps` shows the container unhealthy if it stopped. |

## Status

- The shipped `deploy/ray/compose.yaml` has no `stop_grace_period`, so Docker cuts the 30-second drain
  short at 10 seconds (requested from WS12 on #116).
- SSH host keys are pinned on first use (ADR-0050): the ray reports a target's host key at the first SSH
  connection and refuses a different key from then on; resetting a pinned key is described in the admin guide,
  section 9.
- The ray image's guacd is built on a supported Alpine release with OpenSSL 3 (#256, ADR-0035 amendment of
  2026-12-11); its RDP support uses Alpine's FreeRDP 2 package, a release line that FreeRDP itself no longer
  develops (threat model F13).
