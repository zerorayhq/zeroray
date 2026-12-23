# Rays

Sources: specification sections 4.5 (flow C), 5.5 and 5.6, IF-1 ray groups, rays and enrollment
tokens, IF-4 enrollment, [`deploy/README.md`](../../deploy/README.md) ("Ray with Compose"), ADR-0015,
ADR-0035.

## How rays work

A ray runs in an internal network next to the applications it publishes. It dials out to the data plane
on TCP 443 (`tunnel.<base-domain>`, mutual TLS) and publishes no port. It keeps two tunnels open by default,
reconnects with backoff, and keeps working on its last signed configuration while the data plane is
unreachable. It reaches only the targets in its signed configuration (FR-CON-04) and verifies the access
grant on every stream.

Rays belong to a **ray group**. An application names one group, and the data plane sends each new
stream to the least-loaded healthy ray of that group. Run at least two rays per group, on
different hosts, so that one can be upgraded or fail without an outage.

The ray image also runs `guacd` on its loopback for RDP, VNC, SSH and telnet (ADR-0035). No extra
configuration is needed.

## Roll out a ray

1. **Group.** A System Administrator creates the group once:
   `POST $ADMIN/ray-groups` with `{"name": "dc1-web"}`.
2. **Token.** Create a single-use enrollment token for the group. It is valid for at most 24 hours (section 4.5):

   ```sh
   curl -sS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"kind":"ray","ray_group_id":"<group id>","description":"dc1-web-01"}' \
     "$ADMIN/enrollment-tokens"
   ```

   The response holds the token value once. Hand it to whoever starts the ray over a channel you trust.
3. **Start.** On the ray host (Docker with Compose), from [`deploy/ray/`](../../deploy/ray/):

   ```sh
   cp .env.example .env    # set ZERORAY_DATAPLANE_URL=https://tunnel.<base-domain> and ZERORAY_ENROLLMENT_TOKEN
   docker compose up -d
   ```

   Set `ZERORAY_RAY_IMAGE` and `ZERORAY_RAY_TAG` to the release you run (the images on
   `ghcr.io` are public; log in first only for a private mirror). If the data plane certificate comes from a private CA, add `compose.server-ca.yaml` and
   `ZERORAY_SERVER_CA_FILE`.
4. **Check.** `GET $ADMIN/rays?ray_group_id=<group id>` lists the ray as `online` with its
   tunnels and certificate. Enrollment is audited (`system` class). After the first start, remove the token
   from `.env`: it is used up.

The ray stores its key and certificate in the `ray-state` volume
(`/var/lib/zeroray/ray`). It runs as UID 65532 with a read-only root filesystem. Its certificate is
renewed over the tunnel.

Firewall rules for the ray host: outbound TCP 443 to the data plane load balancer, and outbound to
the targets it publishes. Nothing inbound.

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

- **Planned removal.** Stop the container and delete the ray (`DELETE $ADMIN/rays/{id}` with
  `If-Match`).
- **Compromised host.** Revoke the ray at once: `POST $ADMIN/rays/{id}:revoke`. Its certificate
  is no longer accepted and its tunnels close. Then rebuild the host and enroll a new ray with a new
  token. Never reuse the old `ray-state` volume.
- **Leaked enrollment token.** Delete it (`DELETE $ADMIN/enrollment-tokens/{id}`). If it was already used,
  revoke the ray that enrolled with it.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Ray never becomes `online` | Container logs (`docker compose logs`). The token may be expired or used. `ZERORAY_DATAPLANE_URL` must be the tunnel host, and the data plane certificate must be trusted (`compose.server-ca.yaml`). |
| Application answers `target_unreachable` (502) | The group has no online ray, or the ray cannot reach the target. The dashboard issue list (`GET $ADMIN/issues`) reports offline rays and failing target probes. |
| Remote sessions fail but HTTP works | `guacd` inside the container: the health check covers it, and `docker compose ps` shows the container unhealthy if it stopped. |

## Status

- The shipped `deploy/ray/compose.yaml` has no `stop_grace_period`, so Docker cuts the 30-second drain
  short at 10 seconds (requested from WS12 on #116).
- SSH host keys are pinned on first use (ADR-0050): the ray reports a target's host key at the first SSH
  connection and refuses a different key from then on; resetting a pinned key is described in the admin guide,
  section 9.
- The ray image's guacd is built on a supported Alpine release with OpenSSL 3 (#256, ADR-0035 amendment of
  2026-12-11); its RDP support uses Alpine's FreeRDP 3 package (#298, ADR-0035 amendment of 2026-12-23).
  RemoteApp (RAIL), which upstream reports as broken with guacd 1.6.0 and FreeRDP 3, is not offered by ZeroRay
  (threat model F13).
