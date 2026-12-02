# Local development environment

`make dev` starts everything a workstream needs to run ZeroRay locally, as plain OCI containers on one
network, without Kubernetes or Compose (specification sections 9 and 10, issue #10):

| Container | Image | Host port (127.0.0.1) | Purpose |
| --- | --- | --- | --- |
| `zeroray-dev-postgres` | `postgres:16.16-alpine` | 15432 | Database `zeroray`, roles `zeroray_migrate` and `zeroray_app` (ADR-0006) |
| `zeroray-dev-keycloak` | `keycloak/keycloak:26.8.2` | 18080 | Realm `zeroray-dev`: users alice, bob, carol; groups zeroray-admins, engineering, contractors; TOTP required; OIDC client `zeroray-controlplane` |
| `zeroray-dev-target-web` | `traefik/whoami:v1.12.0` | 18081 | Web application that echoes the request, including identity headers |
| `zeroray-dev-target-ssh` | `linuxserver/openssh-server` | 12222 | SSH server, user `zeroray` |
| `zeroray-dev-target-rdp` | `linuxserver/rdesktop` (Alpine, IceWM) | 13389 | xrdp, user `abc` |
| `zeroray-dev-target-vnc` | `jlesage/filezilla` | 15900 | VNC server with a desktop application |
| `zeroray-dev-controlplane` | built from `cmd/controlplane` | 19090 | Control plane skeleton, applies migrations at startup |
| `zeroray-dev-dataplane` | built from `cmd/dataplane` | 19091 | Data plane skeleton |
| `zeroray-dev-ray` | built from `cmd/ray` | 19092 | Ray skeleton |

The ZeroRay ports are the observability listeners (`/healthz`, `/readyz`, `/metrics`). They are
published outside their containers, so they speak TLS (NFR-SEC-01, ADR-0008) with a development-only
self-signed certificate that `make dev` creates in `bin/dev/tls/`:

```sh
curl --cacert bin/dev/tls/observability.crt https://localhost:19090/readyz
```

The skeleton binaries have no API listeners yet; the workstreams add them.

## Commands

| Command | Effect |
| --- | --- |
| `make dev` | Builds the three images, starts all containers, waits until every service answers, checks the realm, prints a summary and appends the elapsed time to `bin/dev/dev-up.log`. Running it again starts only what is missing. |
| `make dev-check` | Verifies the realm (3 users, 3 groups, TOTP required, OIDC client) and that every service answers. |
| `make dev-logs` | Last log lines of every container; `make dev-logs NAME=keycloak` follows one container. |
| `make dev-down` | Removes the containers and the network. `DEV_PURGE=1 make dev-down` also deletes `bin/dev`. |

`DEV_SKIP_BUILD=1` reuses existing `zeroray-dev/*:dev` images instead of building them.

## Credentials

The first `make dev` generates random passwords into `bin/dev/credentials.env` (mode 0600, ignored by git):
database roles, the Keycloak admin, the three realm users, the OIDC client secret and the targets. They are
**development-only**: never reuse them, never copy them into fixtures, issues or chat. The realm file in
`test/fixtures/keycloak/` holds placeholders that the script fills in under `bin/dev/keycloak/`.

Users must enroll TOTP (any authenticator app) at their first login, because `CONFIGURE_TOTP` is a default
required action of the realm (section 13).

## Setup on Ubuntu 24.04

1. Install Docker Engine from Docker's apt repository and add your user to the `docker` group.
2. Install `make`, `curl`, `openssl`, `python3` and Go (the version in `go.mod`; `GOTOOLCHAIN=auto` downloads it).
3. Run `make dev`. The first run pulls about 1.5 GB of images; later runs take seconds.

Port forwarding from your workstation, for example to open Keycloak in a browser:
`ssh -L 18080:127.0.0.1:18080 <dev-vm>`.

## Apple `container` (best effort)

`CONTAINER_CLI=container make dev` uses Apple's `container` tool on macOS 26 with the same commands. It needs
`container system start` first. The script uses only `run`, `exec`, `inspect`, `logs`, `rm`, `build` and
`network`; flags that the tool does not support make the corresponding step fail with its error message.
This path is not tested in CI.

## Limitations

- The skeleton binaries do not talk to Keycloak or to each other yet; the environment gives the workstreams
  the services to integrate against.
- The issue asks for this guide at `docs/development.md`, which is owned by WS13 in the path ownership map;
  it lives here next to the script until the coordinator moves or links it.
