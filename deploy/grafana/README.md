# Grafana dashboards and Prometheus alerts

Dashboards and alert rules for operators who scrape ZeroRay with Prometheus (FR-MON-02, FR-MON-05).
ZeroRay itself needs neither: the admin UI dashboard and its issue list come from the control plane
(section 5.11, ADR-0030). The Helm chart installs them on request (FR-MON-04): see "Monitoring with
Prometheus and Grafana" in the [administrator guide](../../docs/manuals/admin-guide.md) and the chart's
`monitoring` values.

- `zeroray-overview.json`: a Grafana dashboard (schema 39, Grafana 10 or later) with health, traffic and
  latency, tunnels and remote sessions, and integrations (webhooks, SIEM backlog, recordings).
- `zeroray-security.json`: the security-and-access dashboard: sign-ins and failed sign-ins by reason,
  active sessions, policy decisions and denials by reason (with the second-factor denials), refused
  requests at the data plane, grants and renewals, revocations by reason, stream rejects at data plane and
  ray, access requests and temporary grants, webhook calls, verdicts and refused verdict pushes, admin
  changes and refused Admin API calls, rays, audit events and the SIEM backlog. Metric labels never carry users, sessions or
  applications (`api/spec/observability.md` section 3.2, ADR-0077): the recent denials per application are
  on the admin UI dashboard, and allows, denials and sessions per application are in the audit log.
- `zeroray-alerts.yaml`: Prometheus alerting rules for readiness, certificate expiry, open dashboard
  issues, edge links and tunnels, the latency targets NFR-PERF-02 (20 ms) and NFR-PERF-04 (50 ms for the
  whole policy decision, ADR-0093), error ratio, webhook failures, SIEM backlog and recording failures. Load it through `rule_files`, or wrap the
  `groups` in a `PrometheusRule` resource for the Prometheus Operator (the chart does this).
- `metrics-after-event.yaml`: the metrics the dashboards and rules use that a scrape shows only after an
  event (a webhook call or verdict, a configured SIEM destination, a stream reject), with that event. Panels that
  use them stay empty until it happens.

Import a dashboard and pick the Prometheus data source in its `datasource` variable. Scrape each
component's observability listener at `/metrics` (`api/spec/observability.md` section 1). Prometheus adds
the `job` and `instance` labels; the binaries add no global labels.

`go test ./deploy/grafana/` checks that every metric in the dashboards and the rules is documented in
`api/spec/observability.md` and that the after-event list is accurate. `go test ./deploy/` checks that
the chart's copies in `deploy/helm/zeroray/files/grafana/` are identical to these files. The live
end-to-end test `TestMetricsExported_FR_MON_02_FR_MON_05` (`test/e2e/metrics_test.go`) scrapes every
component of the k3d installation after one allowed and one denied access and fails when a referenced
metric is not exported. The syntax of the rules and of every dashboard query was checked with
`promtool check rules` (Prometheus 3.5).
