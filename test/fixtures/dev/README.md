# Local development environment

`make dev` starts everything a workstream needs to run ZeroRay locally, as plain OCI containers on one
network, without Kubernetes or Compose (specification sections 9 and 10, issue #10):

| Container | Image | Host port (127.0.0.1) | Purpose |
| --- | --- | --- | --- |
| `zeroray-dev-postgres` | `postgres:16.16-alpine` | 15432 | Database `zeroray`, roles `zeroray_migrate` and `zeroray_app` (ADR-0006) |
| `zeroray-dev-keycloak` | `keycloak/keycloak:26.8.2` | 18080 | Realm `zeroray-dev`: users alice, bob, carol; groups zeroray-admins, engineering, contractors; second factor required (security key by default, TOTP as the alternative); OIDC client `zeroray-controlplane` |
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
| `make dev` | Builds the three images, starts all containers, waits until every service answers, configures the realm's second factor, checks the realm, prints a summary and appends the elapsed time to `bin/dev/dev-up.log`. Running it again starts only what is missing. |
| `make dev-check` | Verifies the realm (3 users, 3 groups, OIDC client, security key as the default second factor with amr `hwk`, TOTP as the alternative with amr `otp`, setup at first login) and that every service answers. |
| `make dev-logs` | Last log lines of every container; `make dev-logs NAME=keycloak` follows one container. |
| `make dev-down` | Removes the containers and the network. `DEV_PURGE=1 make dev-down` also deletes `bin/dev`. |

`DEV_SKIP_BUILD=1` reuses existing `zeroray-dev/*:dev` images instead of building them. `DEV_TOTP_USERS=bob,carol`
gives those users the role `zeroray-totp`, so they set up TOTP instead of a security key (see below). A name
that is not a realm user stops `make dev` with an error naming it. A later run without the user does not revoke
the role; remove it in the admin console (*Users > user > Role mapping*).

An environment started from an older main (realm with TOTP only) fails `make dev-check` until `make dev` runs
again, which adds the security key to the running Keycloak.

## Credentials

The first `make dev` generates random passwords into `bin/dev/credentials.env` (mode 0600, ignored by git):
database roles, the Keycloak admin, the three realm users, the OIDC client secret and the targets. They are
**development-only**: never reuse them, never copy them into fixtures, issues or chat. The realm file in
`test/fixtures/keycloak/` holds placeholders that the script fills in under `bin/dev/keycloak/`.

## Second factor

The realm requires a second factor (FR-IDN-04, section 13). `make dev` configures it after Keycloak starts, the
same way as `deploy/single-node/install.sh` with its default `SECOND_FACTOR=webauthn` (ADR-0058):

- **Security key by default.** At the first login after the password, a user registers a security key
  (WebAuthn, for example a YubiKey; Keycloak 26 calls it "Passkey"). Later logins ask for a touch of the key,
  and the token's `amr` is `["pwd","hwk"]`. Keys are external authenticators (cross-platform) and need no PIN.
  WebAuthn needs a secure context: open Keycloak as `http://localhost:18080` (through the SSH port forward
  below), not by the VM's address.
- **TOTP as the alternative.** A user with the realm role `zeroray-totp` registers an authenticator app (QR
  code) instead, and `amr` is `["pwd","otp"]`. A user who has both is asked for the key first and gets the
  code under *Try another way*. Grant the role in the admin console (*Users > user > Role mapping*) or with
  `DEV_TOTP_USERS` on `make dev`.
- Enrolment comes from the browser flow (subflow *zeroray browser second factor setup*), not from default
  required actions, so a user who deletes every second factor has to set one up again at the next login.
  The imported users' pending `CONFIGURE_TOTP` is removed once, on the first configuration.
- The login that registers the factor counts as that factor: after the factor in the setup subflow, an
  *Allow access* step records its `amr` value, so that login reports `["pwd","hwk"]` (or `["pwd","otp"]`)
  and opens applications whose MFA rule requires it (issue #169). Keycloak issues the code only after the key
  is registered or a code from the new app is accepted; a required action alone adds nothing to `amr`.
  The configuration step adds one to two minutes to `make dev` (one admin CLI call per change).
- Password grants (direct access grants) are refused in the realm, as in `deploy/single-node/install.sh`:
  they would bypass the second factor. Tools log in through the browser flow; the admin CLI uses the master
  realm.

Automated logins cannot use a security key, so they need TOTP: give their users the role `zeroray-totp`
(`DEV_TOTP_USERS`). The realm file `test/fixtures/keycloak/realm-zeroray-dev.json.tmpl` itself keeps TOTP
as the default (`CONFIGURE_TOTP` as a default required action, and a setup subflow that records `amr` `otp` for
the login that enrolls), because the k3d end-to-end harness, the browser end-to-end suite, the control plane's
Keycloak integration test and the single-node bundle import it and enroll TOTP. It also accepts a security key
as the alternative second step, and users with the realm role `zeroray-security-key` set up a key instead of
TOTP (`amr` `hwk`; the feature tour's `user-allowed` on k3d). `make dev` and `deploy/single-node/install.sh`
turn the order round: a security key by default, TOTP for the role `zeroray-totp`.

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
