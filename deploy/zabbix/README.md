# Zabbix templates

`zeroray_templates.yaml` holds three Zabbix 7.0 LTS templates (FR-MON-03). They use HTTP agent items
with Prometheus preprocessing against the observability listener of each component
(`api/spec/observability.md`), so they need no Zabbix agent on the ZeroRay hosts.

| Template | Link to | Macro | What it collects |
| --- | --- | --- | --- |
| ZeroRay control plane by HTTP | one host per control plane replica | `{$ZERORAY.CP.URL}` | readiness checks, own certificate expiry, edge links, Admin API and Edge API rates, policy decisions, webhook failures, SIEM backlog, recordings; from `/status.json`: active sessions, open issues and low-level discovery of data planes and rays with their state and version |
| ZeroRay data plane by HTTP | one host per data plane replica | `{$ZERORAY.DP.URL}` | readiness checks, certificate expiry, edge link, request and error rates, tunnels, streams, remote sessions, grant renewal and recording failures |
| ZeroRay ray by HTTP | one host per ray (optional) | `{$ZERORAY.CON.URL}` | readiness checks, certificate expiry, tunnels, streams, stream rejects, target dial failures, throughput, configuration revision |

`{$ZERORAY.CERT.EXPIRY.WARN}` (default 14 days) sets when the warning about a component's own certificate
fires.

Discovered data planes and rays get a state item (`1` online, `0` offline, `2` revoked) and a version
item. Their state trigger fires when the control plane reports them offline. The control plane also raises
dashboard issues for this (ADR-0030); the trigger "open issues on the dashboard" points to them.

## Setup

1. Import the file in Zabbix: *Data collection > Templates > Import*, or call the API method
   `configuration.import` with format `yaml`.
2. Make each component's observability listener reachable from the Zabbix server or proxy. Any address other
   than loopback requires TLS (`observability.tls.cert_file`, `observability.tls.key_file`).
3. The items verify the peer and host name (`verify_peer`, `verify_host`), so install the CA that issued the
   listener certificates in the trust store of the Zabbix server or proxy, or set the CA file of your
   Zabbix setup. Then set the URL macro on each host, for example `https://cp-0.mgmt.example:9090`.

The listener needs no credentials and returns nothing secret. Restrict who can reach it with network
policy.

## Changing the templates

Edit `generate.py` and regenerate:

```sh
python3 deploy/zabbix/generate.py deploy/zabbix/zeroray_templates.yaml
```

UUIDs derive from names, so a re-import updates objects in place. `go test ./deploy/zabbix/` checks that
every Prometheus pattern names a metric documented for that component, that UUIDs are unique, that master
items and macros exist, and that every readiness check of the specification has an item.

The import, the discovery and the triggers were verified against Zabbix 7.0.32 (official container images)
with a control plane host serving the metric set of `internal/platform/metrics` and the `/status.json`
example of the specification.
