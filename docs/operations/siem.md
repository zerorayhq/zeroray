# Audit log and SIEM export

Sources: specification section 5.10, FR-AUD-01 to FR-AUD-04, IF-8 ([`api/spec/audit-cef-mapping.md`](../../api/spec/audit-cef-mapping.md)
and the IF-1 audit and SIEM operations), ADR-0016, ADR-0020, ADR-0033.

## The audit log

Every security-relevant event is written to the append-only `audit_events` table in four classes:

| Class | Events |
| --- | --- |
| `access` | allow and deny decisions (with a reference to the decision trace), application session start and end |
| `auth` | login (success and failure), logout |
| `admin` | every create, update and delete through the Admin API, with before and after values and secrets redacted, attributed to the administrator or API token (FR-AUD-02) |
| `system` | ray enrollment, data plane joins, certificate events, component state |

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

## Status

- **The SIEM export is not on `main` yet.** It is in WS9 !126 (FR-AUD-04). Until it merges, the
  `/siem-destinations` operations answer 501 "this operation is not available yet". Read the audit log through
  `GET /audit-events` and forward it with your own job if you need it in a SIEM now.
- The audit log, the hash chain, the verification endpoint and job, and signed checkpoints are on `main`
  (WS9, WS1 !197).
