# ZeroRay operator Helm chart

Installs the ZeroRay Kubernetes operator ([ADR-0085](../../../docs/adr/0085-kubernetes-operator-and-ingress-adapter.md),
FR-ADM-08): the custom resources `Application`, `AccessPolicy`, `ClusterAccessPolicy` and `RayGroup`
(`zeroray.io/v1alpha1`, CRDs from [`api/crd`](../../../api/crd/README.md)), reconciled through Admin API v1. The
operator talks to ZeroRay only over that API, so the chart installs into any cluster that reaches it, including
application clusters of the split topology. The binary and its configuration are described in
[`cmd/operator/README.md`](../../../cmd/operator/README.md).

How to use the operator, with tested examples (`deploy/kubernetes/operator/`), is in the
[Kubernetes operator guide](../../../docs/manuals/kubernetes-operator.md).

The `zeroray` chart carries this chart as the subchart `operator` (off by default, `operator.enabled`); every value
below then goes under `operator:`.

## Install

The namespace either exists before the install or the chart creates it, never both: with `createNamespace=true`
Helm creates it, and a namespace created beforehand makes the install fail. The token Secrets and the CA bundle
may come after the chart in either case; the pods wait for them (they stay in `ContainerCreating` until the CA
ConfigMap or Secret exists, and re-read the token Secrets every `tokens.refreshInterval`, reporting
`Synced=False`, reason `Forbidden`, until then).

1. Create two API tokens in the admin UI or with the Admin API (`POST /api-tokens`, expiry at most 365 days): one
   with the role System Administrator (applications and ray groups) and one with the role Policy Administrator
   (policies and the policy assignment of applications). Either may be left out; the kinds it serves then report
   `Synced=False`, reason `Forbidden`.
2. Install into the operator's namespace. Standalone, into a namespace you create:

   ```sh
   kubectl create namespace zeroray-operator
   helm upgrade --install zeroray-operator deploy/helm/zeroray-operator --namespace zeroray-operator \
     --set instance=prod \
     --set adminApi.url=https://admin.example.com/api/admin/v1 \
     --set-json 'watchNamespaces=["team-a","team-b"]'
   ```

   As the subchart of `zeroray` (`operator.createNamespace` is on there), enable it with `operator.enabled=true`
   and do not create the namespace first ([`zeroray` chart README](../zeroray/README.md#kubernetes-operator)).
3. Then put the tokens into Secrets in the operator's namespace (the names are `tokens.*.secret`):

   ```sh
   kubectl -n zeroray-operator create secret generic zeroray-operator-system-administrator --from-file=token=system-token
   kubectl -n zeroray-operator create secret generic zeroray-operator-policy-administrator --from-file=token=policy-token
   ```

   With an Admin API certificate from a private CA, add its bundle as a ConfigMap (or Secret) with the key
   `ca.crt` and name it in `adminApi.ca.configMap` (or `adminApi.ca.secret`).

`deploy/ci/k3d-operator.sh` follows this order on k3d: it enables the subchart, then creates the CA ConfigMap and
the token Secrets.

The chart refuses to render without `instance`, with an Admin API URL that is not `https`, without a token Secret,
and without a watch scope.

## Values

| Value | Default | Meaning |
| --- | --- | --- |
| `instance` | required | Instance name in `managed_by.id`; unique per cluster and installation (owner decision 3). Two operators with the same name adopt, rewrite and delete each other's resources. |
| `instanceSuffix` | `kube-system-uid` | Appended by the operator: `-<UID of kube-system>`, `none`, or an explicit DNS label (for example the old UID after a cluster rebuild). |
| `watchNamespaces` | `[]` | Namespaces with a Role each for the namespaced kinds. ClusterAccessPolicy objects are always watched. |
| `clusterWide` | `false` | Watch every namespace with one ClusterRole instead (opt-in; the operator may then read Secrets and ConfigMaps everywhere). |
| `adminApi.url`, `adminApi.timeout`, `adminApi.ca.*` | | Admin API base URL (https), request timeout, CA bundle from a ConfigMap or Secret. |
| `tokens.systemAdministrator`, `tokens.policyAdministrator` | `zeroray-operator-<role>`, key `token` | Token Secrets in the operator namespace; `tokens.refreshInterval` (30s) re-reads them. |
| `externalRayGroups`, `adoption` | `[]` | Ray groups usable through `rayGroupRef.id` with their `allowedNamespaces`, and resources a named custom resource may adopt with `zeroray.io/adopt-id` (camelCase here, snake_case in the operator's file). |
| `resyncPeriod` | `10m` | Periodic drift check (at least `1m`). |
| `replicas`, `leaderElection.enabled` | `2`, `true` | Two replicas with Lease based leader election and a PodDisruptionBudget. |
| `crds.install` | `true` | CRDs in `templates/` with `helm.sh/resource-policy: keep`. `false` leaves them to the cluster administrator. |
| `rbac.userRoles.enabled`, `rbac.userRoles.aggregate` | `true`, `true` | The ClusterRoles for people (below). |
| `networkPolicy.*` | on | Egress only: DNS, the API server (`apiServer.ports`, `apiServer.to`) and the Admin API (`adminApi.ports`, `adminApi.to`). See [Hardening the egress](#hardening-the-egress). |
| `ingress.enabled` | `false` | Ingress adapter (ADR-0085 decision 11, FR-ADM-09): the IngressClass `ingress.className` (default `zeroray`, controller `zeroray.io/ingress-controller`, never the cluster's default class) naming the cluster-scoped ZeroRayIngressParameters `ingress.parameters` (default `zeroray`). The chart does not create the parameters object (a chart cannot ship a custom resource of a CRD it installs in the same release); create it after the install, see `api/crd/examples/zerorayingressparameters.yaml`. Until it exists every Ingress of the class is rejected. `ingress.clusterDomain` (`cluster.local`) is the DNS domain of the generated targets. On, the operator may create and delete Applications in the watched namespaces. |
| `rays.enabled` | `true` | In-cluster rays (`spec.rays` of a RayGroup). `false` drops the operator's permissions to write Secrets, StatefulSets, Services and NetworkPolicies and to read identity volume claims in the watched namespaces; a RayGroup with `spec.rays` then reports `InvalidSpec`. Switch it off only while no RayGroup has in-cluster rays. Whoever can edit a RayGroup's `spec.rays` (image, `dataPlaneURL`, scheduling) is trusted at ray level for that group, like readers of its enrollment Secret. |
| `rays.image.*` | `ghcr.io/zerorayhq/zeroray/ray`, the chart's `appVersion` | Default image of in-cluster rays (`spec.rays` of a RayGroup); `digest` pins it. |
| `rays.dataPlaneURL` | empty | Default data plane URL of in-cluster rays (`https://host[:port]`); `spec.rays.dataPlaneURL` overrides it. Without either, a RayGroup with `spec.rays` reports `InvalidSpec`. |
| `rays.enrollmentTokenLifetime`, `rays.pollInterval` | `1h`, `10s` | Lifetime of each single-use enrollment token (5m to 24h) and how often a group whose rays are not all online is checked. |
| `rays.networkPolicy.*` | on | NetworkPolicy of the rays: no ingress, egress to DNS (`dns.ports`, `dns.to`, default the `kube-dns` pods), the data plane (`dataPlane.ports`, `dataPlane.to`) and the RayGroup's own namespace. An in-cluster data plane needs its pod port in `dataPlane.ports` too. **Harden `rays.networkPolicy.dataPlane.to`:** it is empty by default, which allows the rays any destination on port 443; set it to the data plane's address (`ipBlock`) or, in the cluster, its `namespaceSelector` and `podSelector`. |
| `metrics.*` | off | Serve `/metrics` on `:9090` with TLS (`metrics.tlsSecret`) for the scrapers in `metrics.scrapeFrom`, with a Service and, switched on separately, a `ServiceMonitor`. Off, the listener binds `127.0.0.1` and only the exec probes reach it. |
| `fullnameOverride` | `zeroray-operator` | Name of the objects; change it for a second operator in the same cluster (and set `crds.install=false` and `rbac.userRoles.enabled=false` on one of them). |
| `namespace`, `createNamespace` | release namespace, `false` | The operator's namespace; `createNamespace` renders it as a `Namespace` with the Pod Security labels, kept on uninstall. Turn it on only when the namespace does not exist yet: for the release namespace itself, use `helm --create-namespace` instead and label it yourself. |

## Hardening the egress

By default the NetworkPolicy lets the operator open connections to TCP 443 and 6443 (`networkPolicy.apiServer.ports`)
on any destination, because the address of the Kubernetes API server differs between clusters and a pod selector
cannot match it. Restrict it with `networkPolicy.apiServer.to`, an `ipBlock` per API server endpoint (the addresses
of `kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes`):

```yaml
networkPolicy:
  apiServer:
    ports: [6443]
    to:
      - ipBlock: {cidr: 10.0.0.10/32}
      - ipBlock: {cidr: 10.0.0.11/32}
```

Some network plugins apply policies to the API server's service address (`kubernetes.default.svc`) rather than to
the endpoints; add that address as well if the operator cannot reach the API server. `networkPolicy.adminApi.to`
does the same for the Admin API (the `zeroray` chart sets it to the control plane pods).

## What gets installed

- The five CRDs (the four resource kinds and ZeroRayIngressParameters), kept on uninstall, so deleting the release never deletes custom resources.
- A Deployment with two replicas (non-root, read-only root filesystem, no capabilities, `RuntimeDefault` seccomp
  profile; exec probes `operator healthcheck` and `operator healthcheck -live`), its ConfigMap `operator.yaml`, a
  PodDisruptionBudget and a NetworkPolicy that admits nothing in.
- RBAC of the operator's ServiceAccount, by default namespace-scoped:

  | Where | Rules |
  | --- | --- |
  | each namespace of `watchNamespaces` (Role) | `applications`, `accesspolicies`, `raygroups`: get, list, watch, update, patch; their `status`: get, update, patch; `secrets`, `configmaps`: get, list, watch (`valuesFrom`); events: create, patch; in-cluster rays (left out with `rays.enabled=false`): `statefulsets`, `services`, `networkpolicies`: get, list, watch, create, update, delete; `secrets`: create, update, delete (the enrollment Secret `<raygroup>-ray-enrollment`); `persistentvolumeclaims`: get; `raygroups/finalizers`: update; Ingress adapter (only with `ingress.enabled=true`): `ingresses`: get, list, watch; `ingresses/status`: get, update, patch; `ingresses/finalizers`: update (owner references of the generated Applications); `applications`: create, delete; `services`: get, list, watch (named ports) |
  | cluster (ClusterRole) | `clusteraccesspolicies` and their `status`; `namespaces`: get, list, watch (`allowedNamespaces` selectors, the `kube-system` UID); with `ingress.enabled=true`: `ingressclasses`, `zerorayingressparameters`: get, list, watch |
  | `default` (Role) | events of cluster-scoped objects |
  | operator namespace (Role) | `secrets`: get, only the two token Secrets by name; `leases`: create, and get and update of the operator's Lease; events |

  Without the Ingress adapter the operator cannot create or delete custom resources; with it, it creates and
  deletes only the Applications it generates from Ingresses (controller owner reference on the Ingress). No Role
  of the chart grants Secret access in the operator namespace to anyone else.
- With `ingress.enabled=true`: the IngressClass `ingress.className`.
- ClusterRoles for people (ADR-0085 decision 7): `zeroray-application-editor` (Application, RayGroup; aggregated into
  the built-in `admin` and `edit`), `zeroray-viewer` (all four kinds, read only; aggregated into `view`) and
  `zeroray-policy-editor` (AccessPolicy, ClusterAccessPolicy; never aggregated, bind it to the people who author
  policies). **None of them grants the `status` subresource**: the operator trusts `.status.id` of its own
  objects, so only its ServiceAccount may write status (amendments of 2026-12-19, item 9.1a). Do not grant
  `*/status` on `zeroray.io` kinds in your own roles either.

## Tests

`go test ./deploy/` renders the chart (needs `helm`) and checks the CRD copy against `api/crd` (`make generate`
copies them), the RBAC, the user roles without status, the required values, the Deployment
and that the operator's own loader accepts the rendered configuration. With `KUBEBUILDER_ASSETS`
(`export KUBEBUILDER_ASSETS=$(deploy/ci/envtest-assets.sh)`) it also applies the chart to a real API server and asks
the RBAC authorizer what the ServiceAccount and the users of the roles may do. `deploy/ci/k3d-operator.sh` installs
the operator on the k3d cluster of the end-to-end job and drives custom resources through the Admin API.
