# Monitoring

Sources: specification section 5.11, FR-MON-01 to FR-MON-05, [`api/spec/observability.md`](../../api/spec/observability.md),
ADR-0008, ADR-0030, [`deploy/grafana/README.md`](../../deploy/grafana/README.md),
[`deploy/zabbix/README.md`](../../deploy/zabbix/README.md).

ZeroRay can be watched in three ways. They use the same data, so pick what fits your operations team.

| Way | Needs | Shows |
| --- | --- | --- |
| Built-in dashboard | nothing | Admin UI dashboard and issue list from the control plane: component registry (data planes, rays, versions, state), session counts, open issues (ADR-0030) |
| Prometheus and Grafana | a Prometheus that reaches each component's observability listener | Every metric of `api/spec/observability.md`, the overview and security-and-access dashboards and the alerts in `deploy/grafana/`; the Helm chart installs them for the Prometheus Operator and Grafana on request |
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

To scrape the control plane and data plane of a chart install, set `metrics.enabled` with
`metrics.scrapeFrom` and a listener certificate per component (`metrics.tls`; chart README, "Metrics"): the
chart then moves the listener to `:9090` with TLS, mounts the certificate, adds a headless Service
`zeroray-<component>-metrics` and admits port 9090 in the NetworkPolicies only from `metrics.scrapeFrom`. For
a ray, set its listener to a reachable address with a certificate in its configuration: with Compose, a
Compose override file of your own that sets `ZERORAY_OBSERVABILITY_LISTEN_ADDR=:9090`,
`ZERORAY_OBSERVABILITY_TLS_CERT_FILE` and `ZERORAY_OBSERVABILITY_TLS_KEY_FILE` (files mounted read-only, readable
by UID 65532) and publishes port 9090 to the scraper's network only. This opens an inbound port on the ray host,
which otherwise has none; restrict it with the host firewall.

Every component also logs JSON to stdout with a request ID that follows a request across components (section
5.11). Collect the logs with your cluster's log pipeline. How to follow one request through the data plane,
the control plane and the ray: [admin guide, section 21](../manuals/admin-guide.md#follow-one-request).

## Prometheus and Grafana

With the Prometheus Operator and Grafana's dashboard sidecar in the cluster, the chart does the steps below
itself: `monitoring.serviceMonitor.enabled` (or `podMonitor`), `monitoring.prometheusRule.enabled` and
`monitoring.grafanaDashboards.enabled`, each off by default (FR-MON-04). The administrator guide, section 16
"Monitoring with Prometheus and Grafana", has example values and the checks after the upgrade. Without the
operator:

1. Scrape `/metrics` of every replica (`https://<pod or host>:9090/metrics`), trusting the CA of the listener
   certificates. Prometheus adds `job` and `instance`. The binaries add no global labels.
2. Load `deploy/grafana/zeroray-alerts.yaml` as rule file (or wrap its groups in a `PrometheusRule`). Its four
   groups are `zeroray-health` (readiness, certificate expiry, missing or absent control plane and data plane
   replicas, open dashboard issues), `zeroray-connectivity` (edge links, ray tunnels, streams accepted in degraded
   grace, ray groups without an online ray), `zeroray-performance` (data plane added latency p95 20 ms,
   NFR-PERF-02; whole policy decision p95 50 ms, NFR-PERF-04; error ratio) and `zeroray-integrations` (webhook failures,
   SIEM backlog, dropped audit events, recording failures). The replica-count alerts compare with the median of
   the last day, so they settle about a day after the install.
3. Import `deploy/grafana/zeroray-overview.json` and `deploy/grafana/zeroray-security.json` into Grafana 10
   or later and select the Prometheus data source.

`zeroray_controlplane_rays` is the shared ray state that every control plane replica exports, so the
dashboards and `ZeroRayRaysOffline` take `max by (ray_group)` over the replicas. A replica that cannot read
its database keeps its last ray counts for up to 30 seconds (`ReportStale`), so one failed run does not reset
the alert's `for: 2m` timer, and then stops exporting the gauge until it can read again, so its old counts
cannot hide an outage. When the database is unreadable on every replica for longer than that, the gauge
disappears: the ray panels show no rays offline and `ZeroRayRaysOffline` resolves. That outage itself raises
`ZeroRayControlPlaneNotReady` (readiness check `database`), and the gauge returns with the first good run
(ADR-0077).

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

- The chart opens the observability listener on request (`metrics.enabled`) and installs a `ServiceMonitor` or
  `PodMonitor`, a `PrometheusRule` and the dashboard ConfigMap on request (`monitoring.*`, FR-MON-04). Rays run
  outside the chart and are scraped as static targets.
- The built-in dashboard, the metrics, both Grafana dashboards, the alert rules and the Zabbix templates are on
  `main` (WS10). The live end-to-end run on k3d checks that every metric the dashboards and rules use is
  exported (`test/e2e/metrics_test.go`).
