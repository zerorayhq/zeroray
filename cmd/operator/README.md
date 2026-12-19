# operator

The ZeroRay Kubernetes operator (ADR-0085, FR-ADM-08). It reconciles the custom resources `Application`,
`AccessPolicy`, `ClusterAccessPolicy` and `RayGroup` (`zeroray.io/v1alpha1`, CRDs in `api/crd/`) through
Admin API v1, and talks to ZeroRay only over that API. The reconcile logic lives in `internal/operator`.

In-cluster rays (#314) and the Ingress adapter (#315) are later phases.

## Running

```
operator [-config /etc/zeroray/operator.yaml]
operator healthcheck [-live]      # exec probe: /readyz, or /healthz with -live
```

The image entrypoint is `/usr/local/bin/operator` (`cmd/operator/Dockerfile`, cgo-free, distroless, non-root).
The Kubernetes connection is the in-cluster ServiceAccount, or `KUBECONFIG` outside a cluster.

## Configuration

A YAML file (`-config` or `ZERORAY_CONFIG`) and environment variables (ADR-0006); environment variables
win. Every scalar also accepts `<NAME>_FILE`.

| Variable | YAML | Default | Meaning |
| --- | --- | --- | --- |
| `ZERORAY_OPERATOR_INSTANCE` | `operator.instance` | required | Instance name in `managed_by.id` (`<instance>/<namespace>/<Kind>/<name>`); lowercase DNS label, unique per cluster and installation (ADR-0085 owner decision 3). |
| `ZERORAY_OPERATOR_INSTANCE_SUFFIX` | `operator.instance_suffix` | `kube-system-uid` | `kube-system-uid` appends `-<UID of kube-system>`, `none` appends nothing, any other DNS label is appended as `-<suffix>` (for example the old UID after a cluster rebuild). |
| `ZERORAY_OPERATOR_NAMESPACE` | `operator.namespace` | required | The operator's own namespace (downward API `metadata.namespace`): token Secrets and the leader election Lease. |
| `ZERORAY_OPERATOR_WATCH_NAMESPACES` | `operator.watch_namespaces` | all | Comma-separated namespaces for the namespaced kinds; empty watches the whole cluster. |
| `ZERORAY_OPERATOR_RESYNC_PERIOD` | `operator.resync_period` | `10m` | Periodic drift check (at least `1m`). |
| `ZERORAY_OPERATOR_ADMIN_API_URL` | `operator.admin_api.url` | required | Admin API base URL, for example `https://admin.example.com/api/admin/v1`. |
| `ZERORAY_OPERATOR_ADMIN_API_CA_FILE` | `operator.admin_api.ca_file` | none | PEM bundle trusted for the Admin API in addition to the system roots (mounted Secret or ConfigMap). |
| `ZERORAY_OPERATOR_ADMIN_API_TIMEOUT` | `operator.admin_api.timeout` | `30s` | Timeout of one request. |
| `ZERORAY_OPERATOR_TOKENS_SYSTEM_ADMINISTRATOR_SECRET` | `operator.tokens.system_administrator.secret` | none | Secret in the operator namespace with the System Administrator API token (applications, ray groups). |
| `ZERORAY_OPERATOR_TOKENS_SYSTEM_ADMINISTRATOR_KEY` | `operator.tokens.system_administrator.key` | `token` | Key in that Secret. |
| `ZERORAY_OPERATOR_TOKENS_POLICY_ADMINISTRATOR_SECRET` | `operator.tokens.policy_administrator.secret` | none | Secret with the Policy Administrator API token (policies, policy assignment). |
| `ZERORAY_OPERATOR_TOKENS_POLICY_ADMINISTRATOR_KEY` | `operator.tokens.policy_administrator.key` | `token` | Key in that Secret. |
| `ZERORAY_OPERATOR_TOKENS_REFRESH_INTERVAL` | `operator.tokens.refresh_interval` | `30s` | How often the token Secrets are read again (rotation without restart). |
| `ZERORAY_OPERATOR_LEADER_ELECTION_ENABLED` | `operator.leader_election.enabled` | `true` | Lease based leader election, for two replicas. |
| `ZERORAY_OPERATOR_LEADER_ELECTION_LEASE_NAME` | `operator.leader_election.lease_name` | `zeroray-operator` | Lease in the operator namespace. |
| `ZERORAY_OPERATOR_EXTERNAL_RAY_GROUPS` | `operator.external_ray_groups` | none | File only. External ray groups usable through `rayGroupRef.id`, each with the namespaces it admits. |
| `ZERORAY_OPERATOR_ADOPTION` | `operator.adoption` | none | File only. Existing resources that a named custom resource may adopt with `zeroray.io/adopt-id`. |

At least one token Secret is required. A kind whose token is missing reports `Synced=False`, reason
`Forbidden`, and is not written (ADR-0085 decision 7). The common `log.*` and `observability.*` settings are
those of every binary (`internal/platform/config`); the observability listener serves `/healthz`, `/readyz`
and `/metrics` and binds `127.0.0.1:9090` unless TLS is configured.

```yaml
operator:
  instance: prod
  namespace: zeroray-operator
  watch_namespaces: [team-a, team-b]
  admin_api:
    url: https://admin.example.com/api/admin/v1
    ca_file: /etc/zeroray/admin-ca/ca.crt
  tokens:
    system_administrator: {secret: zeroray-operator-system-administrator}
    policy_administrator: {secret: zeroray-operator-policy-administrator}
  external_ray_groups:
    - id: 0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74
      allowed_namespaces:            # absent: no namespace; {}: every namespace
        match_labels: {zeroray.io/datacenter-access: "true"}
  adoption:
    - id: 0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a72
      kind: Application
      namespace: team-a
      name: crm
```

## Kubernetes permissions

| API group | Resource | Verbs | Scope |
| --- | --- | --- | --- |
| `zeroray.io` | `applications`, `accesspolicies`, `raygroups` | get, list, watch, update, patch | watched namespaces |
| `zeroray.io` | `applications/status`, `accesspolicies/status`, `raygroups/status` | get, update, patch | watched namespaces |
| `zeroray.io` | `clusteraccesspolicies`, `clusteraccesspolicies/status` | as above | cluster |
| core | `secrets`, `configmaps` | get, list, watch | watched namespaces (`valuesFrom`) |
| core | `secrets` | get (resourceNames: the two token Secrets) | operator namespace |
| core | `namespaces` | get | cluster (`allowedNamespaces` selectors, `kube-system` UID) |
| `events.k8s.io` | `events` | create, patch | watched namespaces (and `default` for cluster-scoped objects) |
| `coordination.k8s.io` | `leases` | get, create, update | operator namespace |

`update` on the custom resources adds and removes the finalizer `zeroray.io/finalizer`.

## Metrics

Besides the platform metrics (`zeroray_operator_build_info`, `zeroray_operator_ready{check}`, Go and process):

| Metric | Type | Labels |
| --- | --- | --- |
| `zeroray_operator_reconciles_total` | counter | `kind`, `result` (`synced` or a `Synced` reason) |
| `zeroray_operator_drift_corrections_total` | counter | `kind` |
| `zeroray_operator_released_resources_total` | counter | `kind`, `reason` (`retained`, `claimed_elsewhere`, `marker_cleared`) |
| `zeroray_operator_api_token_expiry_timestamp_seconds` | gauge | `role` |

The readiness check `cache` reports whether the informers have synced.
