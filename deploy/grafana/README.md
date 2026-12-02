# Grafana dashboard and Prometheus alerts

Samples for operators who scrape ZeroRay with Prometheus (FR-MON-02). ZeroRay itself needs neither:
the admin UI dashboard and its issue list come from the control plane (section 5.11, ADR-0030).

- `zeroray-overview.json`: a Grafana dashboard (schema 39, Grafana 10 or later) with health, traffic and
  latency, tunnels and remote sessions, and integrations (webhooks, SIEM backlog, recordings). Import it and
  pick the Prometheus data source in the `datasource` variable.
- `zeroray-alerts.yaml`: Prometheus alerting rules for readiness, certificate expiry, open dashboard
  issues, edge links and tunnels, the latency targets NFR-PERF-02 (20 ms) and NFR-PERF-03 (10 ms), error
  ratio, webhook failures, SIEM backlog and recording failures. Load it through `rule_files`, or wrap the
  `groups` in a `PrometheusRule` resource for the Prometheus Operator.

Scrape each component's observability listener at `/metrics` (`api/spec/observability.md` section 1).
Prometheus adds the `job` and `instance` labels; the binaries add no global labels.

`go test ./deploy/grafana/` checks that every metric in the dashboard and the rules is documented in
`api/spec/observability.md`. The syntax of the rules and of every dashboard query was checked with
`promtool check rules` (Prometheus 3.5).
