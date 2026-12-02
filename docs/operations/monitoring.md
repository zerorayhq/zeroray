# Monitoring

Sources: specification section 5.11, FR-MON-01 to FR-MON-03, [`api/spec/observability.md`](../../api/spec/observability.md),
ADR-0008, ADR-0030, [`deploy/grafana/README.md`](../../deploy/grafana/README.md),
[`deploy/zabbix/README.md`](../../deploy/zabbix/README.md).

ZeroRay can be watched in three ways. They use the same data, so pick what fits your operations team.

| Way | Needs | Shows |
| --- | --- | --- |
| Built-in dashboard | nothing | Admin UI dashboard and issue list from the control plane: component registry (data planes, rays, versions, state), session counts, open issues (ADR-0030) |
| Prometheus and Grafana | a Prometheus that reaches each component's observability listener | Every metric of `api/spec/observability.md`, the sample dashboard and alerts in `deploy/grafana/` |
| Zabbix 7.0 LTS | a Zabbix server or proxy that reaches the listeners | The templates in `deploy/zabbix/`: readiness checks, certificate expiry, rates, discovery of data planes and rays |

## Built-in dashboard

`GET $ADMIN/dashboard` and `GET $ADMIN/issues`, or the admin UI start page. Issues are raised by the control plane
itself, for example an offline ray, a data plane without an edge link, or a certificate close to expiry.
This works without any monitoring system and is the first place to look.

## Observability listener

Every binary (control plane, data plane, ray) serves `/healthz`, `/readyz`, `/metrics` and, on the control
plane, `/status.json`, on a listener of its own (`observability.listen_addr`). Its rules
(`api/spec/observability.md` section 1):

- The default is `127.0.0.1:9090`, plain HTTP, reachable only from inside the pod or container. The container
  health checks use it through `<binary> healthcheck`.
- Any other address requires TLS 1.3 with a server certificate (`observability.tls.cert_file`,
  `observability.tls.key_file`). The binary refuses to start otherwise.
- Scrapers are not authenticated, and the listener returns nothing secret. Restrict who reaches it with network
  policy or a host firewall.

To scrape a component, set its listener to a reachable address with a certificate, for example for a ray
in its Compose configuration, or for the control plane and data plane through `controlplane.config` and
`dataplane.config` in the Helm values:

```yaml
dataplane:
  config:
    observability:
      listen_addr: ":9090"
      tls:
        cert_file: /etc/zeroray/tls/metrics/tls.crt
        key_file: /etc/zeroray/tls/metrics/tls.key
```

The certificate files must be mounted into the pod, and a NetworkPolicy must admit your Prometheus or Zabbix on
port 9090. See Status: the chart does not do either yet.

Every component also logs JSON to stdout with a request ID that follows a request across components (section
5.11). Collect the logs with your cluster's log pipeline.

## Prometheus and Grafana

1. Scrape `/metrics` of every replica (`https://<pod or host>:9090/metrics`), trusting the CA of the listener
   certificates. Prometheus adds `job` and `instance`. The binaries add no global labels.
2. Load `deploy/grafana/zeroray-alerts.yaml` as rule file (or wrap its groups in a `PrometheusRule`). It
   alerts on readiness, certificate expiry, open dashboard issues, edge links and tunnels, the latency targets
   (data plane added latency p95 20 ms, NFR-PERF-02; policy decision p95 10 ms, NFR-PERF-03), error ratio,
   webhook failures, SIEM backlog and recording failures.
3. Import `deploy/grafana/zeroray-overview.json` into Grafana 10 or later and select the Prometheus data
   source.

## Zabbix

Import `deploy/zabbix/zeroray_templates.yaml` (Zabbix 7.0 LTS) and link one template per host: control
plane, each data plane replica, and optionally each ray. Set the URL macro of each host
(`{$ZERORAY.CP.URL}`, `{$ZERORAY.DP.URL}`, `{$ZERORAY.CON.URL}`) and install the listener CA in the
Zabbix server's trust store. The control plane template discovers data planes and rays from
`/status.json`. The template README has the details.

## What to watch first

| Signal | Why |
| --- | --- |
| `zeroray_<component>_ready` and `/readyz` | A data plane replica without configuration or certificate stops serving; a control plane without database or token stops working |
| Open dashboard issues | The control plane's own diagnosis |
| Component certificate expiry | Internal identities renew automatically, so an expiring one means renewal fails |
| Edge links and tunnels | A data plane without an edge link serves only from cache; a group without tunnels cannot reach its applications |
| Data plane added latency and error ratio | User-visible performance (NFR-PERF-02) |
| SIEM backlog and webhook failures | Export and external policy inputs that fail silently otherwise |

## Status

- The chart keeps every observability listener on loopback and has no value for mounting a listener
  certificate or a NetworkPolicy for scrapers, so Prometheus or Zabbix inside or outside the cluster cannot
  scrape the control plane and data plane pods of a chart install yet (WS12). The load test needs the same for
  its latency checks (requested on #116).
- The built-in dashboard, the metrics, the Grafana samples and the Zabbix templates are on `main` (WS10).
