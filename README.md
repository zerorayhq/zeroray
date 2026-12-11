<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/zeroray-logo-white.svg">
    <img src="docs/brand/zeroray-logo-navy.svg" alt="ZeroRay" width="420">
  </picture>
</p>

<p align="center">
  <b>Self-hosted, clientless zero-trust access to your internal apps.</b><br>
  Web apps, RDP, VNC, SSH and telnet in the browser. No VPN, no client, no inbound firewall rules.
</p>

<p align="center">
  <a href="https://github.com/zerorayhq/zeroray/actions/workflows/ci.yml"><img src="https://github.com/zerorayhq/zeroray/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue" alt="License: AGPL-3.0"></a>
  <a href="https://github.com/zerorayhq/zeroray/releases"><img src="https://img.shields.io/github/v/release/zerorayhq/zeroray?include_prereleases&sort=semver" alt="Release"></a>
</p>

<p align="center">
  <img src="docs/assets/demo.gif" alt="Signing in to the ZeroRay portal and opening a web app and an SSH session in the browser" width="820">
</p>

> **ZeroRay is AI-generated.** The specification, code, tests and documentation were written by AI coding
> agents directed by one maintainer. The feature set is inspired by publicly available information about
> other access-gateway projects; the design and implementation are original. Read the code before you trust
> it, and see [Status](#status).

## What it does

You run ZeroRay on your own Kubernetes (K3s is enough). Users open a portal in any modern browser, sign in
through your identity provider, and see the internal applications they are allowed to use. Each request is
checked against a per-application policy and written to a tamper-evident audit log.

- **Clientless.** HTTP(S) apps are reverse-proxied; RDP, VNC, SSH and telnet run in an HTML5 client. Nothing
  to install on the user's device.
- **No inbound holes.** A small agent called a **ray** runs next to your apps and dials *out* to the data plane.
  The internal network accepts no inbound connections.
- **Policy per application.** Combine user, group, browser and version, OS, country, IP range, date and time
  window, and an asynchronous webhook to your EDR or risk engine. Policies nest and are re-evaluated during the
  session; anything that is not an explicit allow is a deny.
- **Bring your identity provider.** OpenID Connect with Keycloak or Microsoft Entra ID, several at once; MFA
  (TOTP or security keys) comes from the provider.
- **Audit you can verify.** Every access and every admin change goes into a hash-chained log with signed
  checkpoints, exported to your SIEM as CEF or key-value syslog. Remote sessions can be recorded and replayed in
  the admin UI.
- **Built to run.** Active-active data plane and ray groups, Prometheus metrics, Zabbix template, built-in CA
  for component mTLS with PKCS#11 key storage, ACME for application certificates, backup and restore.
- **Admin UI and portal in seven languages:** English, German, Italian, Czech, Russian, Bulgarian and Romanian.

## How it works

```mermaid
flowchart LR
  U[Browser] -->|HTTPS| DP[Data plane<br/>DMZ]
  subgraph Management network
    CP[Control plane<br/>policy, audit, admin UI] --- PG[(PostgreSQL)]
    IdP[Keycloak / Entra ID]
  end
  CP -->|edge link, mTLS| DP
  U -.->|OIDC login| IdP
  subgraph Internal network
    R[Ray] --> A1[Web app]
    R --> A2[RDP / VNC / SSH host]
  end
  R -->|outbound tunnel, mTLS| DP
```

| Component | Where | Role |
| --- | --- | --- |
| **Control plane** | management network | configuration, identity, policy decisions, audit, admin UI |
| **Data plane** | DMZ, internet-facing | terminates TLS, enforces decisions, joins user and ray traffic |
| **Ray** | next to your apps | dials out to the data plane, forwards streams to targets, runs the remote-desktop gateway |

The data plane never connects into the management network, and the control plane never needs an inbound port
from the DMZ: the control plane opens the edge link itself.

## Quick start: one server

You need one Ubuntu 22.04 or 24.04 server (amd64 or arm64, at least 4 vCPU, 8 GB RAM and 40 GB disk) with a
public address, and a wildcard DNS record (`*.zeroray.example.com`) pointing at it. Then:

```sh
curl -fsSL https://raw.githubusercontent.com/zerorayhq/zeroray/main/deploy/single-node/get.sh \
  | sudo DOMAIN=zeroray.example.com VERSION=v0.1.0 bash
```

`VERSION` pins the release to install (the latest one when this was written). The script checks the Sigstore signature of the
release's `SHA256SUMS` and the bundle against it before it unpacks or runs anything, and installs K3s, ZeroRay, PostgreSQL, Keycloak
with a test realm, MinIO for session recordings and one ray, with Let's Encrypt certificates. When it finishes,
open `https://portal.zeroray.example.com/`. Read the [single-node guide](deploy/single-node/README.md) first
for all options (publishing your own apps, restricting the admin UI, choosing the second factor).
The test user `alice` is a System Administrator only; to try the policy editor, add her to the realm group
`zeroray-policy-admins` as the guide shows in [Step 4](deploy/single-node/README.md#step-4-admin-ui).

This setup is for demos and evaluations. For production, follow the
[installation guide](docs/operations/install.md) (separate management and DMZ clusters, external PostgreSQL,
your own identity provider).

## Documentation

| | |
| --- | --- |
| [User guide](docs/manuals/user-guide.md) | signing in, the app list, remote sessions |
| [Administrator guide](docs/manuals/admin-guide.md) | applications, policies, rays, roles, audit, recordings |
| [Operations](docs/operations/README.md) | installation, certificates, identity providers, monitoring, SIEM, backup, upgrades |
| [Existing Kubernetes cluster](deploy/kubernetes/README.md) | manual installation into a cluster you already run |
| [Specification](docs/spec/zeroray-specification.md) | requirements, architecture, interface contracts |
| [Architecture decisions](docs/adr/) | why things are the way they are |
| [Threat model](docs/security/threat-model.md) | trust boundaries and mitigations |
| [Trust model and limits](docs/security/trust-model.md) | what ZeroRay does not guarantee and how to narrow each limit |

## Building from source

Requirements: Go (see `go.mod`), Node.js 22, Docker, and `softhsm2` for the PKCS#11 tests.

```sh
make build        # control plane, data plane and ray into ./bin
make test         # unit and contract tests (PostgreSQL tests use Docker)
make dev          # PostgreSQL, Keycloak, the binaries and sample targets on your machine
make images       # container images for your platform
```

`make help` lists every target.

## Status

ZeroRay is **pre-1.0**. The full feature set of the specification is implemented and covered by unit,
contract, end-to-end and browser tests, but it has not had an independent security audit and has not run in
production anywhere. Expect breaking changes until 1.0. Please report security issues privately as described
in [SECURITY.md](SECURITY.md).

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). The project is developed with AI
agents, and the instructions they follow ([CLAUDE.md](CLAUDE.md), [`.claude/agents/`](.claude/agents/)) are
part of the repository, so you can use the same setup.

## License

ZeroRay is licensed under the [GNU Affero General Public License v3.0](LICENSE). If you offer a modified
ZeroRay to users over a network, you must make your modified source available to them. Container images
include third-party components under their own licenses; see the notices in each release.
