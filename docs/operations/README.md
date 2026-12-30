# Operator guide

How to install and run ZeroRay. Maintained by WS13 (specification section 10, WS13 acceptance criterion
"Operator guide covers install, upgrade, backup, ray rollout, certificate setup, IdP setup for Entra ID
and Keycloak, SIEM and monitoring integration").

Each guide describes what is on `main` and ends with a "Status" section listing what is not there yet,
with the issue or merge request that adds it. When a release is tagged, its notes in [`../releases/`](../releases/)
state which of those gaps the release still has.

| Guide | Covers |
| --- | --- |
| [install.md](install.md) | Prerequisites, the Helm chart, the two-step install with the data plane join, first configuration |
| [upgrade.md](upgrade.md) | Upgrading and rolling back a release, database migrations |
| [backup-and-restore.md](backup-and-restore.md) | What to back up (database, PKCS#11 token, generated Secrets), the backup and restore scripts, how to restore |
| [rays.md](rays.md) | Ray groups, enrollment tokens, running rays with Compose, rays in Kubernetes, rollout, revocation |
| [client-address.md](client-address.md) | The client address behind a TLS-terminating reverse proxy: trusted `X-Forwarded-For` proxies, the SNI = Host rule, limits |
| [certificates.md](certificates.md) | Server certificates for the portal, tunnel and application hosts (Secret, ACME with DNS-01 or TLS-ALPN-01, upload); the internal CA; rotation; the private root for targets |
| [identity-providers.md](identity-providers.md) | Keycloak and Microsoft Entra ID as identity providers, admin login, groups, home realm discovery, MFA |
| [limits.md](limits.md) | Tested sizing and latency on three nodes, what the run does not show, recommendations (load balancer, tunnels, login and enrollment rates, database), metrics to watch |
| [monitoring.md](monitoring.md) | The observability listener, Prometheus and Grafana, Zabbix, the built-in dashboard |
| [siem.md](siem.md) | The audit log, chain verification, SIEM export over syslog |
| [siem-integration.md](siem-integration.md) | Setting up a syslog receiver over TLS (syslog-ng, rsyslog), connecting it, verifying delivery and the audit checkpoints |
| [data-plane-join-tokens.md](data-plane-join-tokens.md) | Data plane join tokens and recovering from a compromised replica |
| [Manual test protocols](../testing/manual-protocols.md) | Release tests that a person runs against the real services: Let's Encrypt with DNS-01 on Cloud DNS, and a Microsoft Entra ID tenant |
| [Kubernetes operator guide](../manuals/kubernetes-operator.md) | The Kubernetes operator: install, API tokens, custom resources, in-cluster rays, ownership and drift, the Ingress adapter, troubleshooting |

Conventions in these guides:

- `$ADMIN` is the Admin API base URL, for example `https://admin.example.com/api/admin/v1`, and `$TOKEN` an
  API token of the role the step needs (section 5.9 of the specification). Every write that changes an
  existing resource needs `If-Match` with the resource's `etag`. Every `PATCH` is a JSON Merge Patch (RFC 7396)
  sent with `Content-Type: application/merge-patch+json`; `application/json` is refused on `PATCH`.
- The Admin API contract is [`api/openapi/admin.yaml`](../../api/openapi/admin.yaml). The admin UI (served
  under `/ui/` on the Admin API host) does the same through forms.
- Never put tokens, passwords or client secrets in shell history on shared hosts. Read them from files.
