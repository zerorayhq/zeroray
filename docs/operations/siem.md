# Audit log and SIEM export

Sources: specification section 5.10, FR-AUD-01 to FR-AUD-04, IF-8 ([`api/spec/audit-cef-mapping.md`](../../api/spec/audit-cef-mapping.md)
and the IF-1 audit and SIEM operations), ADR-0016, ADR-0020, ADR-0033, ADR-0037; time-limited access events:
FR-AUD-05, ADR-0069.

## The audit log

Every security-relevant event is written to the append-only `audit_events` table in four classes:

| Class | Events |
| --- | --- |
| `access` | allow and deny decisions (with a reference to the decision trace), application session start and end, revocations, session recording start and end, and the time-limited access workflow (see below) |
| `auth` | login (success and failure), logout |
| `admin` | every create, update and delete through the Admin API, with before and after values and secrets redacted, attributed to the administrator or API token (FR-AUD-02) |
| `system` | ray enrollment, data plane joins, certificate events, component state |

Time-limited access (priority L, ADR-0069) adds eight `access` actions. Each has outcome `success`, the
application as target and `details.access_request_id`; the CEF signature ID is `access.<action>`:

| Action | Actor | CEF name | Severity | Details besides the request ID |
| --- | --- | --- | --- | --- |
| `request_create` | user (portal session) | Access requested | 3 | `requested_duration_s`, `justification`, `decision_deadline` |
| `request_approve` | administrator | Access request approved | 5 | `user_id`, `temporary_grant_id`, `not_before`, `not_after`, `before`, `after`, `comment` |
| `request_reject` | administrator or API token | Access request rejected | 3 | `user_id`, `before`, `after`, `comment` |
| `request_cancel` | user (portal session) | Access request cancelled | 2 | none |
| `request_expire` | system | Access request expired | 3 | `user_id` |
| `grant_revoke` | administrator or API token | Temporary access revoked | 5 | `user_id`, `temporary_grant_id`, `reason`, `before`, `after` |
| `grant_expire` | system | Temporary access expired | 3 | `user_id`, `temporary_grant_id`, `not_after` |
| `grant_use` | user (portal session) | Temporary access used | 4 | `temporary_grant_id`, `decision_id`, `grant_jti` (once per session and grant, at the first use) |

`access.allow` carries `details.temporary_grant_id` when the allow depended on a grant, and `access.revoke`
has the reason `temporary_access_ended` when a grant was revoked or expired. The justification and the comments
are free text entered by users and approvers: the export escapes them like every other field, but treat them as
untrusted in SIEM rules and dashboards. Useful alerts: `access.request_approve` outside working hours, many
approvals by one approver, and approvals where the approver and the requester look like the same person in
different identity providers (threat model section 7.1).

Read and search it with `GET $ADMIN/audit-events` (filters for class, action, outcome, actor, target, session
and time range) or in the admin UI. Every role can read it (section 5.9).

**Integrity.** Each entry stores the SHA-256 hash of the previous entry. The application's database role cannot
update or delete rows of the table. `GET $ADMIN/audit-events:verify` checks the chain, and a verification job
in the control plane does so regularly. Checkpoints signed with the grant signing key make the chain verifiable
after old entries are pruned (ADR-0033). Run a verification after every restore and upgrade.

**Retention.** Entries are kept for the configured retention (default 400 days, `PATCH $ADMIN/settings`).
Pruning writes a signed checkpoint first.

## SIEM export

The export sends every audit event as RFC 5424 syslog over TCP with TLS (UDP optional) to one or more
destinations, in CEF or a structured key-value format, at least once, with a persistent cursor per destination
(section 5.10). The field mapping is in `api/spec/audit-cef-mapping.md`.

Configure a destination as System Administrator with `POST $ADMIN/siem-destinations` or in the admin UI under
SIEM export. The control plane opens the connection, so it must be allowed to reach the SIEM: the chart allows
external TCP 443 by default (`controlplane.networkPolicy.externalEgressPorts`). Add your syslog port (for example
6514) there.

Plan for these behaviours:

- **At least once.** After a restart or a connection loss, the export resumes from its cursor and may send an
  event twice. Deduplicate in the SIEM on the event ID.
- **Backlog.** If a destination is unreachable, events wait in the database. The metric for the SIEM backlog
  and its alert in `deploy/grafana/zeroray-alerts.yaml` show this ([monitoring.md](monitoring.md)).
- **Trust.** The SIEM's server certificate must chain to a CA the control plane trusts.

### Database connections

Each control plane replica holds the export lock of every destination it exports on a database connection
of its own. These lock sessions live in a small pool next to the control plane's database pool, so a
destination that is idle or keeps retrying an unreachable SIEM never takes a connection the Admin API needs.

| Setting | Default | Meaning |
| --- | --- | --- |
| `siem.lock_sessions` (environment `ZERORAY_SIEM_LOCK_SESSIONS`) | 8 | Lock sessions per replica, which is also the number of destinations one replica exports at a time (at most 1000) |
| `pool_max_conns` in the database URL | 16 (minimum) | The control plane's database pool per replica |

Destinations beyond `siem.lock_sessions` on a replica wait until a lock session comes free, or until
another replica exports them. All replicas together export at most `replicas × siem.lock_sessions`
destinations; set `siem.lock_sessions` to at least the number of enabled destinations if every replica must be
able to export all of them alone, for example while the others restart. A waiting destination is logged
("waiting for a free export lock session") and its backlog grows on the SIEM backlog metric. If a lock
session cannot be opened (for example because PostgreSQL refuses new connections), the destination's
`last_error` in `GET $ADMIN/siem-destinations` says so, a `system.siem_delivery` failure event is written, and
the export retries with backoff.

Size PostgreSQL's `max_connections` (default 100) for all of this:

```text
max_connections >= replicas × (pool_max_conns + siem.lock_sessions)
                   + Keycloak's database pool, if Keycloak uses the same server
                   + headroom for migrations, backups and administration (10 or more)
```

For example, two replicas with the defaults need 2 × (16 + 8) = 48 connections before Keycloak and headroom.

## Status

- The audit log, the hash chain, the verification endpoint and job, signed checkpoints and the SIEM export
  (FR-AUD-04, ADR-0037, both formats, signed checkpoints included in the export) are on `main`.
- The CEF names and severities of the eight time-limited access actions come with WS9 #143. Until it merges, the
  exporter sends those events with the signature ID as their name and the default severity 5 (failure 7); the
  key-value format is complete either way.
