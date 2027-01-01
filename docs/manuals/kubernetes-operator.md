# ZeroRay Kubernetes operator guide

This guide is for cluster administrators and application teams who manage ZeroRay applications, policies and
ray groups from Kubernetes, with `kubectl` or a GitOps tool. It covers the ZeroRay Kubernetes operator and its
Ingress adapter as they are on `main` (FR-ADM-08, FR-ADM-09). The design and every decision behind it are in
[ADR-0085](../adr/0085-kubernetes-operator-and-ingress-adapter.md); the reference material is in the
[operator README](../../cmd/operator/README.md) (configuration, in-cluster rays, Ingress adapter, permissions,
metrics), the [operator chart README](../../deploy/helm/zeroray-operator/README.md) (values) and the
[CRD README](../../api/crd/README.md) (schemas, Ingress mapping and guards).

The examples of this guide are files in [`deploy/kubernetes/operator/`](../../deploy/kubernetes/operator/README.md).
The end-to-end job on k3d applies exactly these files, so they work as written once the sample values are
replaced. Everything else about ZeroRay administration is in the [administrator guide](admin-guide.md).

Contents:

1. [What the operator does](#1-what-the-operator-does)
2. [Installing the operator](#2-installing-the-operator)
3. [API tokens and separation of duties](#3-api-tokens-and-separation-of-duties)
4. [The instance name](#4-the-instance-name)
5. [Watched namespaces and roles for people](#5-watched-namespaces-and-roles-for-people)
6. [The custom resources](#6-the-custom-resources)
7. [Secrets and ConfigMaps: valuesFrom](#7-secrets-and-configmaps-valuesfrom)
8. [Status, conditions and Events](#8-status-conditions-and-events)
9. [Ownership, adoption and drift](#9-ownership-adoption-and-drift)
10. [Deleting custom resources](#10-deleting-custom-resources)
11. [The admin UI and the OpenTofu provider](#11-the-admin-ui-and-the-opentofu-provider)
12. [The Ingress adapter](#12-the-ingress-adapter)
13. [Security notes](#13-security-notes)
14. [Troubleshooting](#14-troubleshooting)
15. [Monitoring, upgrades and cluster rebuilds](#15-monitoring-upgrades-and-cluster-rebuilds)

Conventions: `<domain>` is the base domain of the installation (`base_domain` of the settings, *System >
Settings*), `$ADMIN` the Admin API base URL `https://admin.<domain>/api/admin/v1`.

## 1. What the operator does

The operator reconciles four kinds of custom resources (group `zeroray.io`, version `v1alpha1`) with ZeroRay:

| Kind | Scope | ZeroRay resource |
| --- | --- | --- |
| `Application` | namespaced | an application (`applications`), and its policy assignment |
| `AccessPolicy` | namespaced | a policy (`policies`) that only its own namespace can use |
| `ClusterAccessPolicy` | cluster | a policy that the namespaces it admits can use |
| `RayGroup` | namespaced | a ray group (`ray-groups`), optionally with rays that run in the cluster |

A fifth kind, `ZeroRayIngressParameters` (cluster-scoped), configures the Ingress adapter (section 12) and has no
ZeroRay counterpart.

- **One API.** The operator talks to ZeroRay only through Admin API v1, with API tokens, like the admin UI and
  the OpenTofu provider. It adds no feature that the API lacks: the spec of each kind is the API's create body,
  with the same member names (`snake_case`). Members that the operator resolves itself are `camelCase`
  (`rayGroupRef`, `policyRef`, `allowedNamespaces`, `valuesFrom`, `rays`).
- **Declared state wins.** The operator writes what the custom resource declares, checks it again at every
  resync (10 minutes by default) and corrects changes made elsewhere (section 9).
- **Marked ownership.** Every resource the operator writes carries the marker `managed_by` `{tool:
  kubernetes-operator, id: <instance>/<namespace>/<Kind>/<name>}`. The operator never writes, adopts or deletes
  a resource that another tool or another custom resource claims.
- **Network.** The operator must reach the Admin API, which is served on the management network only
  (FR-ADM-01). A cluster that runs the operator must be on that network or reach the Admin API through a path
  your security team approved. The operator can run in an application cluster of a split topology; it does
  not need to run in the cluster of the control plane.
- **`v1alpha1`.** The kinds may still change between ZeroRay minor releases; they are not covered by the
  compatibility promise of Admin API v1 ([Admin API compatibility](../api/compatibility.md)). Because they mirror
  Admin API v1, which only grows, the expected changes are additions. Read the release notes before an upgrade.

Custom hostnames are not supported: every application is published at `<slug>.<domain>` (FR-ACC-02).

## 2. Installing the operator

The operator is a Helm chart of its own, `deploy/helm/zeroray-operator`. It installs the CRDs (with
`helm.sh/resource-policy: keep`, so uninstalling never deletes your custom resources), a Deployment with two
replicas and leader election, a NetworkPolicy, the operator's RBAC and the roles for people of section 5.

### With the zeroray chart

When ZeroRay itself runs in the cluster, enable the subchart `operator` of the `zeroray` chart. Every value of
the operator chart then goes under `operator:`. The subchart creates the namespace `zeroray-operator` and
calls the Admin API of the same release.

```yaml
# values-operator.yaml, used together with your existing values
operator:
  enabled: true
  instance: prod                 # section 4
  watchNamespaces: [web-team]    # section 5
  adminApi:
    ca:
      configMap: zeroray-admin-ca   # only with a self-signed or private Admin API certificate
  rays:
    dataPlaneURL: https://tunnel.<domain>   # default data plane URL of in-cluster rays
  ingress:
    enabled: true                # the Ingress adapter, section 12
```

```sh
helm upgrade zeroray deploy/helm/zeroray --namespace <release namespace> -f values.yaml -f values-operator.yaml
```

The order matters: Helm creates the namespace `zeroray-operator`, so do not create it beforehand. Then create the
two token Secrets (section 3) and, if named, the CA ConfigMap with the key `ca.crt` in `zeroray-operator`. The
pods wait for them: they stay in `ContainerCreating` until the CA ConfigMap exists, and every custom resource
reports `Synced=False`, reason `Forbidden`, until the tokens are there.

The single-node installer leaves the operator off. On a single-node installation, turn it on with the
installer's switch `OPERATOR=1` (and `OPERATOR_NAMESPACES` for the watched namespaces) instead of a `helm upgrade`
of its release: the installer also creates the CA ConfigMap and the two token Secrets of section 3, keeps the
choice for later reruns, and `OPERATOR=0` switches it off again
([single-node guide](../../deploy/single-node/README.md#kubernetes-operator-optional)).

### Standalone, in another cluster

Every release publishes the operator chart on its own, signed like the images (ADR-0079), as
`oci://ghcr.io/zerorayhq/zeroray/charts/zeroray-operator`, with the release version (without a leading `v`) as
its version and the release's operator image as its default. The release notes list its digest and the signing
identity of that release. Verify the signature of that digest, pull the chart and check that `helm pull` reports
the same digest, then install the package you pulled:

```sh
cosign verify ghcr.io/zerorayhq/zeroray/charts/zeroray-operator@sha256:<chart digest> \
  --certificate-identity 'https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/tags/v<version>' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
helm pull oci://ghcr.io/zerorayhq/zeroray/charts/zeroray-operator --version <version>   # prints "Digest: sha256:..."
```

The release policy, the identity regular expression and `deploy/supply-chain/verify.sh -- <chart>@sha256:<digest>`
are described in [install.md](../operations/install.md#verify-the-release-signatures). The chart package
`zeroray-operator-<version>.tgz` is also a release asset, listed in the signed `SHA256SUMS`. From a checkout,
`deploy/helm/zeroray-operator` installs the same way (its version is then the one in `Chart.yaml`).

```sh
kubectl create namespace zeroray-operator
helm upgrade --install zeroray-operator zeroray-operator-<version>.tgz --namespace zeroray-operator \
  --set instance=prod \
  --set adminApi.url=https://admin.<domain>/api/admin/v1 \
  --set-json 'watchNamespaces=["web-team"]' \
  --set rays.dataPlaneURL=https://tunnel.<domain> \
  --set ingress.enabled=true
```

The chart refuses to render without `instance`, with an Admin API URL that is not `https`, without a token Secret
and without a watch scope. The full list of values is in the
[chart README](../../deploy/helm/zeroray-operator/README.md#values). Two values deserve attention at install time:

- `networkPolicy.apiServer.to` and `networkPolicy.adminApi.to` restrict the operator's egress to the
  Kubernetes API server and the Admin API; by default any destination on their ports is allowed
  ([Hardening the egress](../../deploy/helm/zeroray-operator/README.md#hardening-the-egress)).
- `rays.networkPolicy.dataPlane.to` restricts the egress of in-cluster rays to the data plane; by default the
  rays may reach any destination on port 443 (section 13).

Check the installation:

```sh
kubectl -n zeroray-operator rollout status deployment/zeroray-operator
kubectl -n zeroray-operator get lease zeroray-operator     # one replica holds the leader election Lease
kubectl get crd | grep zeroray.io
```

## 3. API tokens and separation of duties

ZeroRay separates who points an application somewhere (System Administrator) from who decides who may use it
(Policy Administrator) (section 5.9 of the specification). The operator keeps that split with two API tokens:

| Token | Role | Used for |
| --- | --- | --- |
| `zeroray-operator-system-administrator` | System Administrator | Applications (except the policy assignment), ray groups, enrollment tokens and rays of in-cluster ray groups |
| `zeroray-operator-policy-administrator` | Policy Administrator | AccessPolicy, ClusterAccessPolicy and the policy assignment of applications |

1. A System Administrator creates both tokens under *System > API tokens* in the admin UI, or with `POST
   /api-tokens` (expiry at most 365 days). Give them names that say what they are for, for example
   `k8s-prod operator (applications)`; every change the operator makes is audited under the token's name.
2. A cluster administrator stores them in the operator's namespace (the names are the chart values
   `tokens.*.secret`):

   ```sh
   kubectl -n zeroray-operator create secret generic zeroray-operator-system-administrator --from-file=token=system-token
   kubectl -n zeroray-operator create secret generic zeroray-operator-policy-administrator --from-file=token=policy-token
   ```

   Read the tokens from files, never from the command line, and delete the files afterwards.

Either token may be left out. The kinds it serves then report `Synced=False`, reason `Forbidden`, and are not
written. Leave the Policy Administrator token out when policies are managed elsewhere (in the admin UI or with
OpenTofu): Applications can then still be published, but their `policyRef` cannot be assigned and they stay
denied.

**Rotation.** Create a new token, replace the Secret's value and delete the old token. The operator reads the
Secrets again every 30 seconds (`tokens.refreshInterval`), so no restart is needed. It exposes each token's
expiry as the metric `zeroray_operator_api_token_expiry_timestamp_seconds{role}` and emits the warning Event
`TokenExpiring` on one custom resource of that kind per day, from 30 days before expiry, and logs it at warn level.

**Custody.** One operator pod holds both tokens. Whoever compromises that pod, or can read Secrets in the
operator's namespace, holds both roles: inside the operator the split is a split of authority by kind, not of
custody. Run the operator in a dedicated namespace and let only cluster administrators read Secrets there; the
chart grants Secret access in that namespace only to the operator's ServiceAccount, and only to these two
Secrets.

## 4. The instance name

`instance` (required) is the first part of every marker the operator writes:
`<instance>-<suffix>/<namespace>/<Kind>/<name>`. By default the operator appends the UID of the cluster's
`kube-system` namespace as the suffix (`instanceSuffix: kube-system-uid`), so the name stays readable in the admin
UI and still differs between clusters.

The instance name must be unique per cluster and ZeroRay installation. Two operators with the same instance name
produce the same marker for custom resources of the same namespace, kind and name, and would adopt, rewrite and
delete each other's resources.

- Do not set `instanceSuffix: none` unless the instance name alone is unique across every cluster that manages
  this ZeroRay installation.
- Two operators in the same cluster need different instance names (the suffix is the same for both), and
  different `fullnameOverride` values; set `crds.install=false` and `rbac.userRoles.enabled=false` on one of
  them.
- After a cluster rebuild, or when you restore your custom resources into a new cluster, the suffix changes and
  the new operator no longer recognizes the resources of the old one. Either set `instanceSuffix` explicitly to
  the old UID (a DNS label, appended as `-<suffix>`), or hand the resources over to the new instance by changing
  their markers (section 9).

## 5. Watched namespaces and roles for people

The operator manages namespaced custom resources only in the namespaces of `watchNamespaces`, each with its own
Role. It may read Secrets and ConfigMaps only there (for `valuesFrom`). `clusterWide: true` watches every
namespace with one ClusterRole instead, and lets the operator read Secrets and ConfigMaps everywhere; use it only
when every namespace's teams are trusted with ZeroRay publishing. ClusterAccessPolicy objects are always watched.

The chart ships three ClusterRoles for people that mirror the split of section 3:

| ClusterRole | Grants | Aggregated into |
| --- | --- | --- |
| `zeroray-application-editor` | Application, RayGroup | the built-in `admin` and `edit` |
| `zeroray-policy-editor` | AccessPolicy, ClusterAccessPolicy | nothing: bind it explicitly to the people who author policies |
| `zeroray-viewer` | all four kinds, read only | `view` |

None of them grants the `status` subresource. The operator trusts `.status.id` of its own custom resources, so
only the operator's ServiceAccount may write status. Never grant `*/status` (or `applications/status` and the
like) on `zeroray.io` kinds in your own roles.

Inside the cluster, Kubernetes RBAC and the consent rules of section 6 take the place of a Policy Administrator
assigning each policy by hand. A cluster administrator can grant themselves every role there; that is inherent in
delegating to a cluster. ZeroRay's audit log still records every change under the operator's token.

## 6. The custom resources

The examples below are the files of [`deploy/kubernetes/operator/`](../../deploy/kubernetes/operator/README.md),
in the namespace `web-team`. Apply the namespace first:

```yaml
# namespace.yaml
apiVersion: v1
kind: Namespace
metadata:
  name: web-team
  labels:
    zeroray.io/tenant: "true"           # admitted to the ClusterAccessPolicy below
    zeroray.io/ingress-allowed: "true"  # admitted to the Ingress class (section 12)
```

Who sets these labels sets consent: give the right to label namespaces only to cluster administrators.

### Names

Policy and ray group names are unique across a ZeroRay installation. Leave `spec.name` out: the operator uses
`<namespace>/<name>` for AccessPolicy and RayGroup, and `<name>` for ClusterAccessPolicy. An explicit name of an
AccessPolicy or RayGroup must start with `<own-namespace>/` (compared case-insensitively), and an explicit name of
a ClusterAccessPolicy must not contain `/`; anything else is refused with `Synced=False`, reason `InvalidSpec`, so
that one namespace cannot take the name another one's default would produce. A default longer than 100
characters is not shortened; the custom resource reports `InvalidSpec` and asks for an explicit `spec.name`.
Application names are display names and need not be unique; the application's `slug` must be.

### RayGroup

A RayGroup without `spec.rays` is just a ray group: you roll out its rays yourself as in the
[administrator guide](admin-guide.md#7-ray-groups-rays-and-enrollment-tokens). With `spec.rays` the operator runs
the rays in the RayGroup's namespace and enrolls them itself:

```yaml
# raygroup.yaml
apiVersion: zeroray.io/v1alpha1
kind: RayGroup
metadata:
  name: web
  namespace: web-team
spec:
  description: Rays of the web team, run by the Kubernetes operator.
  rays:
    replicas: 2
    resources:
      requests: {cpu: 50m, memory: 64Mi}
      limits: {memory: 256Mi}
    # Only when the data plane's tunnel certificate comes from a private CA.
    dataPlaneCA:
      configMapKeyRef:
        name: zeroray-dataplane-ca
        key: ca.crt
```

What the operator creates, all owned by the RayGroup:

- a StatefulSet `web-ray` with pods `web-ray-0`, `web-ray-1`, each with its own identity volume
  (`spec.rays.storage`, 64Mi by default), deleted on scale-down and with the RayGroup;
- a Secret `web-ray-enrollment` with one single-use enrollment token per pod that has not enrolled yet (one hour
  by default, `rays.enrollmentTokenLifetime`); a used token's key is emptied. With a control plane that reports
  the token's CA fingerprints (ADR-0094), the key `<pod>.ca-fingerprints` holds them next to the token (then in
  `<pod>.token`), and rays that support CA pinning (ADR-0094) pin them at enrollment
  (`ZERORAY_ENROLLMENT_CA_FINGERPRINTS_FILE`), so a data plane cannot give a new ray another CA;
- a headless Service `web-ray`, and a NetworkPolicy `web-ray` that admits no ingress and allows egress only to the
  cluster DNS, the data plane (`rays.networkPolicy.dataPlane`) and pods of the RayGroup's own namespace.

The operator accepts an enrolled ray for a pod only when the ray is in the group and reports that pod's name as
its host name; a ray that does not match is revoked (Event `RayRejected`). `status.rays` lists each ordinal with
its pod, ray ID and state. Scaling down revokes and deletes the ray of each removed pod; deleting the RayGroup
revokes and deletes every ray before the ray group. The image and the data plane URL default to the chart values
`rays.image` and `rays.dataPlaneURL`; `spec.rays.image`, `imagePullSecrets`, `dataPlaneURL`, `storage` and
`scheduling` (`nodeSelector`, `tolerations`, `affinity`, `priorityClassName`) override them. `storage` cannot
change while the StatefulSet exists: set `replicas: 0` first. A RayGroup with rays needs a name of at most 48
characters.

The rays reach targets in their own namespace. A target in another namespace or outside the cluster needs an
additional NetworkPolicy of your own that selects the ray pods (label `zeroray.io/ray-group: <name>`); policies
are additive. The RayGroup is `Ready` once at least one of its rays is online (otherwise reason `NoRayOnline`).

Details, including how to recover a ray that lost its identity, are in the operator README,
[In-cluster rays](../../cmd/operator/README.md#in-cluster-rays).

### AccessPolicy

```yaml
# accesspolicy.yaml
apiVersion: zeroray.io/v1alpha1
kind: AccessPolicy
metadata:
  name: engineering
  namespace: web-team
spec:
  kind: policy
  description: Members of the group engineering.
  document:
    schema: zeroray.policy/v1
    root:
      rule: group
      idp: 0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7f   # your identity provider's ID
      in:
      - engineering
```

`document` is a `zeroray.policy/v1` document, written exactly as in the admin UI's JSON view or the Admin API
([administrator guide, section 10](admin-guide.md#10-policies)); there is no second policy language. The API
validates it, and errors appear as `Synced=False`, reason `ApiError`, with the API's message. Identity providers,
webhook endpoints and sub-policies are referenced by their ZeroRay IDs; the ID of a sub-policy that a custom
resource manages is in that custom resource's `.status.id`. `kind` (`policy` or `sub_policy`) cannot be changed
after creation. `enabled: false` keeps the policy disabled (`Ready=False`, reason `Disabled`). An AccessPolicy can
be referenced only by Applications and Ingresses of its own namespace.

### ClusterAccessPolicy and allowedNamespaces

A ClusterAccessPolicy is a policy that its author offers to several namespaces. `allowedNamespaces` is a
namespace selector and the author's consent: absent, no namespace may use the policy; `{}` admits every
namespace.

```yaml
# clusteraccesspolicy.yaml
apiVersion: zeroray.io/v1alpha1
kind: ClusterAccessPolicy
metadata:
  name: web-operations
spec:
  kind: policy
  description: Operations staff, with a one-time code.
  allowedNamespaces:
    matchLabels:
      zeroray.io/tenant: "true"
  document:
    schema: zeroray.policy/v1
    root:
      all:
      - rule: group
        idp: 0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7f
        in:
        - operations
      - rule: mfa
        methods:
        - otp
```

Consent can be withdrawn. When the selector or a namespace's labels change so that a namespace is no longer
admitted, the operator clears the policy assignment of the applications there that used it (they are denied) and
reports `Synced=False`, reason `PolicyNotAllowed`. Events about a ClusterAccessPolicy are recorded in the namespace
`default`, because a cluster-scoped object has no namespace of its own.

### Application

```yaml
# application.yaml
apiVersion: zeroray.io/v1alpha1
kind: Application
metadata:
  name: hello
  namespace: web-team
spec:
  name: Hello
  description: Published by the Kubernetes operator.
  slug: hello                     # https://hello.<domain>/
  protocol: http
  target:
    host: hello.web-team.svc.cluster.local
    port: 8080
  rayGroupRef:
    name: web
  policyRef:
    name: engineering
```

- `rayGroupRef.name` names a RayGroup of the same namespace. `rayGroupRef.id` names an external ray group, one that
  no custom resource manages, for example rays in a data center. Only the cluster administrator decides which
  namespaces may use an external ray group, with the chart value `externalRayGroups`:

  ```yaml
  externalRayGroups:
    - id: 0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74
      allowedNamespaces:
        matchLabels: {zeroray.io/datacenter-access: "true"}
  ```

  Any other ID is refused with `Synced=False`, reason `RayGroupNotAllowed`, and nothing is written. When the
  consent is withdrawn later (the ray group is no longer listed or no longer admits the namespace), the operator
  clears the application's policy assignment, so it is denied to everyone until the consent returns (ADR-0085
  item 9.1b).
- `policyRef` names an AccessPolicy of the same namespace (`{name: engineering}`) or a ClusterAccessPolicy that
  admits the namespace (`{kind: ClusterAccessPolicy, name: web-operations}`, as in
  [`application-operations.yaml`](../../deploy/kubernetes/operator/application-operations.yaml)). The operator
  assigns it with the Policy Administrator token.
- Without `policyRef` the application is published but denied to everyone (section 7.4 rule 5 of the
  specification): the operator clears any assignment made elsewhere and reports `Ready=False`, reason `NoPolicy`.
- The other members (`protocol`, `http`, `remote`, `enabled`, ...) are those of the admin UI and the Admin API
  ([administrator guide, section 8](admin-guide.md#8-applications)). The SSH, RDP, VNC and Telnet protocols work
  as well; see [`api/crd/examples/application-ssh.yaml`](../../api/crd/examples/application-ssh.yaml).
- The application is `Ready` once it is synced and its ray group and policy are `Ready`. Until a referenced custom
  resource has its ZeroRay ID, the reason is `DependencyNotReady`.

## 7. Secrets and ConfigMaps: valuesFrom

Write-only members of the API, such as stored remote credentials, are not in the spec. Their values come from
Secrets of the custom resource's namespace through `spec.valuesFrom`, a map from the member's path in the API's
create body to a `secretKeyRef`. Non-secret strings, such as an upstream CA bundle, may also come from a
ConfigMap (`configMapKeyRef`):

```yaml
spec:
  protocol: https
  http:
    tls_verify: true
  valuesFrom:
    http.ca_bundle_pem:
      configMapKeyRef: {name: wiki-ca, key: ca.crt}
```

```yaml
spec:
  protocol: ssh
  remote:
    credentials:
      mode: stored
      username: ops
  valuesFrom:
    remote.credentials.private_key_pem:
      secretKeyRef: {name: bastion-ssh, key: id_ed25519}
```

The full examples are [`application-http.yaml`](../../api/crd/examples/application-http.yaml) and
[`application-ssh.yaml`](../../api/crd/examples/application-ssh.yaml). Rules:

- The allowed paths are generated from the API; the CRD refuses any other key. A write-only path needs its
  parent object in the spec (`spec.remote.credentials` for `remote.credentials.password`), and only
  `secretKeyRef` is allowed for it.
- The operator sends a value again when the referenced Secret or ConfigMap changes (its UID or resource version,
  kept per path in `.status.valuesFromVersions`) or when the API reports the value as unset. It never stores,
  hashes or logs a secret value.
- A missing Secret, ConfigMap or key reports `Synced=False`, reason `SecretNotFound`.
- ClusterAccessPolicy has no `valuesFrom`: a cluster-scoped object has no namespace to read a Secret from.

**Never write a secret inline in the spec.** The CRD has no such member, so `kubectl` (strict field validation,
the default) refuses it as an unknown field. With validation turned off the API server drops it, but client-side
`kubectl apply` still copies the whole manifest, the secret included, into the annotation
`kubectl.kubernetes.io/last-applied-configuration`. Keep secrets in Secrets, and keep Secrets out of your GitOps
repository unless they are encrypted.

## 8. Status, conditions and Events

```sh
kubectl -n web-team get applications,accesspolicies,raygroups
kubectl -n web-team describe application hello
```

Every custom resource has two conditions:

- **Synced**: the last reconcile of this generation wrote the spec to ZeroRay (reason `Synced`), or why it did not
  (section 14).
- **Ready**: the object is usable (reason `Ready`): an Application when it is synced and its ray group and policy
  are ready, a policy when it is synced and enabled, a RayGroup when it is synced and, with in-cluster rays, at
  least one ray is online. Otherwise the reason is `NotSynced`, `Disabled`, `NoPolicy`, `NoRayOnline` or
  `DependencyNotReady`.

The status also holds `.status.id` (the ZeroRay ID), `.status.etag`, `.status.observedGeneration`,
`.status.lastSyncTime`, read-only API members (`hostname` and `policy_id` of an Application, `version` and
`used_by` of a policy, `ray_count`, `online_count` and `application_count` of a ray group) and, for in-cluster rays,
`.status.rays`. Every condition change emits an Event, as do drift corrections (`DriftCorrected`), releases
(`ResourceReleased`) and the ray lifecycle (`RayEnrolled`, `RayRejected`, `RayRevoked`). No Event, condition or log
line contains a token or secret value.

## 9. Ownership, adoption and drift

### The marker

Every resource the operator writes carries `managed_by`:

```json
{"tool": "kubernetes-operator", "id": "prod-6f1c…/web-team/Application/hello"}
```

The namespace part is empty for a ClusterAccessPolicy (`prod-6f1c…//ClusterAccessPolicy/web-operations`). The
admin UI shows it as **Managed by kubernetes-operator** with the reference, and the Admin API finds such
resources with the filters `managed_by_tool` and `managed_by_id`.

The operator writes, adopts and deletes only resources whose marker is exactly that of the custom resource. A
resource whose marker names another tool or another reference is not touched: the custom resource reports
`Synced=False`, reason `OwnershipConflict`. The operator never takes a resource back silently. It checks every item
it reads itself and does not trust the API's filters; an Admin API older than 1.1.0, which ignores the marker,
is detected (`ServerUnsupported`) before anything is written.

### Drift correction

At every reconcile (the custom resource or a referenced Secret changed, and every `resyncPeriod`, 10 minutes by
default) the operator reads the resource, compares every member that the CRD exposes with the declared state and
writes the difference in one merge patch with `If-Match`. Members the spec leaves out are set to the API's
default or cleared. Each correction of a change made elsewhere emits the Event `DriftCorrected` with the member
paths (never values), and the audit log records it under the operator's token. A marker that someone cleared on a
resource this custom resource owns is put back as well.

So a change made in the admin UI or with the Admin API to a managed resource lasts at most until the next
resync. Make lasting changes in the custom resource.

### Adopting existing resources

Adoption is off by default: a namespace user must not be able to take over a resource someone else created and
rewrite its target or policy with the operator's tokens. An existing resource is adopted only in one of two
ways:

1. **Hand-over by an administrator.** A ZeroRay administrator sets the resource's marker to exactly the marker of
   the custom resource that should own it, through the Admin API:

   ```sh
   curl -sS -X PATCH "$ADMIN/applications/<id>" -H "Authorization: Bearer $(cat token)" \
     -H 'Content-Type: application/merge-patch+json' -H "If-Match: <etag>" \
     -d '{"managed_by": {"tool": "kubernetes-operator", "id": "prod-6f1c…/web-team/Application/hello"}}'
   ```

   Placing the marker is the consent; the custom resource finds the resource before it would create a new one.
   The admin UI shows markers but never edits them.
2. **Adoption list.** The cluster administrator lists the resource in the chart value `adoption`, with the
   custom resource that may adopt it:

   ```yaml
   adoption:
     - id: 0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a72
       kind: Application         # Application, AccessPolicy, ClusterAccessPolicy or RayGroup
       namespace: web-team       # empty for ClusterAccessPolicy
       name: hello
   ```

   and the custom resource carries the annotation `zeroray.io/adopt-id: <id>`. This adopts only a resource without
   a marker or one already marked for this custom resource. A resource that another tool or reference claims
   needs a hand-over (way 1) first.

An `adopt-id` annotation in any other case is ignored with `Synced=False`, reason `OwnershipConflict`, and nothing
is written. Once adopted, the custom resource's spec is the declared state: write the spec from the resource's
current values (`GET $ADMIN/applications/<id>`) before you add the annotation, or the first reconcile overwrites
them.

## 10. Deleting custom resources

The operator adds the finalizer `zeroray.io/finalizer` before it creates anything. When the custom resource is
deleted, it reads the resource again, checks the marker and deletes the resource in ZeroRay with `If-Match`; then
Kubernetes removes the custom resource. A ray group that applications still use cannot be deleted: the RayGroup
waits (with backoff) until they are gone, so delete Applications before their RayGroup. A RayGroup's in-cluster
rays are revoked and deleted first in every case.

**Retain.** With the annotation `zeroray.io/deletion-policy: Retain` the operator clears the marker instead of
deleting, so the resource stays in ZeroRay, unmanaged (Event `ResourceReleased`). Use it to move a resource to
another tool or back to the admin UI.

**A resource someone else took over.** If, at deletion, the resource's marker no longer names this custom
resource (an administrator handed it to another tool, or cleared the marker), the operator neither deletes nor
clears it: it reports `OwnershipConflict`, emits a warning Event, counts it in
`zeroray_operator_released_resources_total` and removes the finalizer. Clearing a resource's marker while its
custom resource is being deleted therefore leaves the resource live in ZeroRay.

**Manual escape.** If the operator cannot finish a deletion (Admin API unreachable, token revoked, operator
uninstalled), a cluster administrator removes the finalizer by hand:

```sh
kubectl -n web-team patch application hello --type=merge -p '{"metadata":{"finalizers":null}}'
```

The resource then stays in ZeroRay and keeps its marker. A new custom resource with the same namespace, kind and
name would adopt it again. Unless you want that, clear the marker afterwards with the Admin API (`PATCH` with
`{"managed_by": null}`) and decide whether to delete the resource.

**Uninstalling the operator** removes neither the CRDs nor your custom resources (`helm.sh/resource-policy:
keep`). Delete the custom resources first, while the operator still runs, if their resources should go too.
Otherwise they stay in ZeroRay with their markers.

## 11. The admin UI and the OpenTofu provider

**Admin UI.** Lists and detail pages show a managed resource as **Managed by** *tool* with the tool's reference. For
the Kubernetes operator the detail page also names the custom resource (kind, namespace and name) and the operator
instance; for the OpenTofu provider it names the configuration's `managed_by_id`. A change or deletion in the admin
UI is possible, for example in an incident when the cluster is unavailable, but only after a warning: the next sync
of the tool overwrites the change or creates the resource again. The Admin API does not block such writes.

**OpenTofu provider.** The provider (ADR-0070) and the operator are both thin clients of Admin API v1. The provider
suits infrastructure as code outside the cluster, the operator GitOps inside it. One tool owns a resource:

- The provider marks the resources it creates with `{tool: opentofu, id: <managed_by_id>}` (one value per provider
  configuration) and warns in its plan before it changes a resource that another tool's marker claims.
- The operator never writes a resource with the provider's marker (`OwnershipConflict`).
- A typical split: the provider manages identity providers, settings and external ray groups; the operator
  manages the applications and policies of application teams, with the external ray groups listed in
  `externalRayGroups`.
- To move a resource between the two, release it from its current owner (OpenTofu: remove it from the state;
  operator: delete the custom resource with `Retain`), then hand it over with the marker (section 9).

## 12. The Ingress adapter

With `ingress.enabled=true` the chart creates the IngressClass `zeroray` (controller
`zeroray.io/ingress-controller`, never the cluster's default class), and the operator publishes every Ingress of
that class in a watched namespace as ZeroRay applications. Application teams keep using stock Ingress objects; the
adapter turns each host rule into an `Application` custom resource that the Ingress owns, and the Application is
reconciled like any other.

### Parameters (cluster administrator)

The IngressClass names a cluster-scoped `ZeroRayIngressParameters` object. A chart cannot create it in the same
release as its CRD, so the cluster administrator creates it after the install. Until it exists every Ingress of the
class is rejected (`RejectedParameters`).

```yaml
# zerorayingressparameters.yaml
apiVersion: zeroray.io/v1alpha1
kind: ZeroRayIngressParameters
metadata:
  name: zeroray
spec:
  allowedNamespaces:              # Ingresses of other namespaces are rejected
    matchLabels:
      zeroray.io/ingress-allowed: "true"
  defaultRayGroupRef:             # a RayGroup of the Ingress's own namespace, or {id: <external ray group>}
    name: web
  clusterAccessPolicies:          # ClusterAccessPolicies that Ingresses may name as cluster/<name>
  - web-operations
  statusHostname: tunnel.<domain> # written to the status of accepted Ingresses
```

Setting the parameters does not bypass the consent rules: a default RayGroup is always one of the Ingress's own
namespace, an external default must be admitted for the namespace in `externalRayGroups`, and each listed
ClusterAccessPolicy must admit the namespace in its own `allowedNamespaces`.

### An Ingress

```yaml
# ingress.yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: hello
  namespace: web-team
  annotations:
    zeroray.io/policy: engineering   # required
    zeroray.io/name: Hello (Ingress)
spec:
  ingressClassName: zeroray
  rules:
  - host: hello-ingress.<domain>
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: hello
            port:
              name: http
```

This publishes `https://hello-ingress.<domain>/` through the generated Application `hello-hello-ingress`
(`<ingress>-<slug>`, label `zeroray.io/ingress: hello`), with the target
`hello.web-team.svc.cluster.local` and the port that the Service names `http`. Deleting the Ingress deletes the
Application, and the operator then deletes the application in ZeroRay. The generated Application is declared by
the Ingress: a change made to it is put back.

| Annotation | Meaning |
| --- | --- |
| `zeroray.io/policy` | Required. `<name>` of an AccessPolicy of the namespace, or `cluster/<name>` of a ClusterAccessPolicy listed in the parameters that admits the namespace. The policy must exist and be of kind `policy`. |
| `zeroray.io/ray-group` | `<name>` of a RayGroup of the namespace, or `external/<id>` of an external ray group admitted for the namespace. Default: the parameters' `defaultRayGroupRef`. |
| `zeroray.io/backend-protocol` | `http` (default) or `https`. |
| `zeroray.io/tls-verify` | `true` or `false` (upstream certificate verification with `https`). |
| `zeroray.io/ca-bundle-secret` | `<secret>` or `<secret>/<key>` (default key `ca.crt`) of the namespace: the upstream CA bundle. |
| `zeroray.io/name`, `zeroray.io/description` | The portal tile's name (default: the slug) and description, for every rule of the Ingress. |

### Guards and limits

The Ingress is checked as a whole before anything is written. One violation rejects all of it: a warning Event on
the Ingress whose reason names the rule and whose message starts with `Rule <rule>:`, nothing is created, the
Applications it generated before are deleted (so a guard that starts failing unpublishes) and its status address is
cleared. A forgotten policy annotation therefore never publishes an open application.

| Event reason | Rejected because |
| --- | --- |
| `RejectedParameters` | The IngressClass names no existing `ZeroRayIngressParameters`. |
| `RejectedNamespace` | The parameters do not admit the Ingress's namespace. |
| `RejectedHost` | No host, a wildcard host, or a host other than `<slug>.<domain>`. Custom hostnames are not supported. |
| `RejectedPath` | A path other than exactly one `/` with `pathType: Prefix` (ZeroRay routes per host name). |
| `RejectedBackend` | `defaultBackend`, a resource backend, or two rules for one host. |
| `RejectedPolicy` | No `zeroray.io/policy`, a policy that does not exist, or a policy not allowed in the namespace. |
| `RejectedRayGroup` | No ray group, a RayGroup of another namespace, or an external ray group not admitted for the namespace. |
| `RejectedProtocol` | A backend protocol other than `http` or `https`. Remote protocols stay `Application`-only. |
| `RejectedAnnotation` | A malformed `zeroray.io/tls-verify` or `zeroray.io/ca-bundle-secret`, or an Application the API server refuses (for example a name that is too long). |
| `RejectedConflict` | An Application of the generated name exists and this Ingress does not control it. Checked again every 30 seconds. |

Other Events on the Ingress: `Published`, `ApplicationRemoved`, `TLSIgnored` (`spec.tls` is ignored; the data
plane terminates TLS with the installation's certificate), `ServicePortUnresolved` (a named port whose Service or
port does not exist yet; that rule waits, the others are applied) and `ApplicationNotSynced` (a generated
Application reports `Synced=False`, for example a slug another application already has).

Limits:

- Hosts are `<slug>.<domain>` only, the path is `/` with `Prefix` only, one backend per host.
- `status.loadBalancer.ingress[].hostname` is the parameters' `statusHostname`, never the application's own host
  name, so DNS automation does not point the application's name at itself.
- The deprecated annotation `kubernetes.io/ingress.class` is not read; use `ingressClassName`.
- Generated names can collide between Ingresses of one namespace (Ingress `a` with host `b-c.<domain>` and
  Ingress `a-b` with host `c.<domain>` both generate `a-b-c`); the second is rejected with `RejectedConflict`.
- `kubectl delete ingress --cascade=orphan` keeps the generated Applications, and with them the published
  applications. Delete them too: `kubectl -n <ns> delete applications -l zeroray.io/ingress=<ingress>`.

## 13. Security notes

- **Network reach.** The operator needs the Admin API, which belongs on the management network. Restrict the
  operator's egress (`networkPolicy.adminApi.to`, `networkPolicy.apiServer.to`).
- **Two tokens, one pod.** See section 3: restrict Secret access in the operator's namespace to cluster
  administrators, and leave out the Policy Administrator token where policies are managed elsewhere.
- **RayGroup editors are trusted at ray level.** Whoever can edit a RayGroup's `spec.rays` (image,
  `dataPlaneURL`, scheduling such as `tolerations`, `nodeSelector` and `priorityClassName`) decides what runs with
  the group's ray identities and where. Grant `zeroray-application-editor` accordingly.
- **Enrollment Secret readers are trusted at ray level.** All enrollment tokens of a RayGroup are keys of one Secret
  in its namespace. Whoever can read Secrets there can enroll a ray into that group. Tokens live one hour at most
  and work once, and the operator revokes a ray that does not match its pod, but treat Secret readers of the
  namespace as trusted for that group.
- **Harden the rays' egress.** `rays.networkPolicy.dataPlane.to` is empty by default, which allows in-cluster rays
  any destination on port 443. Set it to the data plane's address (`ipBlock`) or, for an in-cluster data plane, its
  `namespaceSelector` and `podSelector`.
- **Ingress editors and Secrets.** `zeroray.io/ca-bundle-secret` can name any Secret of the Ingress's namespace,
  and the operator reads it. Whoever may edit Ingresses in a namespace may use that namespace's Secrets as CA
  bundles; grant Ingress editing accordingly.
- **Orphaned Ingress Applications.** `--cascade=orphan` leaves applications published (section 12).
- **Status is the operator's.** Never grant the `status` subresource of `zeroray.io` kinds to people or other
  controllers (section 5).
- **Labels are consent.** The labels that `allowedNamespaces` selectors match admit namespaces to policies and to
  the Ingress class. Restrict who may label namespaces.
- **Instance names.** Keep them unique (section 4); a reused name lets two operators take over each other's
  resources.
- **No inline secrets** (section 7).

## 14. Troubleshooting

Start with the custom resource's conditions and Events:

```sh
kubectl -n web-team get applications,accesspolicies,raygroups
kubectl -n web-team describe application hello      # conditions and recent Events
kubectl -n web-team get events --field-selector involvedObject.name=hello
kubectl -n zeroray-operator logs deploy/zeroray-operator   # JSON logs of the leader (and the other replica)
```

### By condition reason

| Condition and reason | Meaning | What to do |
| --- | --- | --- |
| `Synced=False` `Forbidden` | The token for this kind is missing, or its role may not do this. | Create the token Secret (section 3); check the token's role. |
| `Synced=False` `Unauthorized` | The Admin API refused the token (revoked, expired, wrong value). | Replace the token Secret's value. |
| `Synced=False` `ApiError` | The Admin API refused the request; the message has the API's problem code and detail, for example a slug that is taken (`409`) or an invalid policy document. | Fix the spec. |
| `Synced=False` `InvalidSpec` | The spec cannot be written: an explicit name with another namespace, a default name over 100 characters, in-cluster rays without image or data plane URL or with a name over 48 characters, a `storage` change while rays run, or `spec.rays` with `rays.enabled=false`. | Fix the spec or the operator configuration. |
| `Synced=False` `DependencyNotReady` | A referenced RayGroup or policy has no ZeroRay ID yet, or its marker does not match it. | Look at the referenced custom resource first. |
| `Synced=False` `PolicyNotAllowed` | The ClusterAccessPolicy does not admit the namespace (any more); an existing assignment was cleared. | Ask the policy's author to admit the namespace, or use another policy. |
| `Synced=False` `RayGroupNotAllowed` | `rayGroupRef.id` is not listed in `externalRayGroups` for the namespace. | Ask the cluster administrator, or use a RayGroup of the namespace. |
| `Synced=False` `SecretNotFound` | A `valuesFrom` Secret, ConfigMap or key is missing. | Create it in the custom resource's namespace. |
| `Synced=False` `OwnershipConflict` | The resource's marker names another tool or reference, or an `adopt-id` annotation is not allowed. Nothing is written. | Decide who owns it; hand it over (section 9) or remove the annotation. |
| `Synced=False` `ServerUnsupported` | The Admin API does not store the marker: its contract is older than version 1.1.0 of `api/openapi/admin.yaml` (`info.version`, not the ZeroRay release number). | Upgrade ZeroRay to the release of the operator before using it. |
| `Ready=False` `NotSynced` | `Synced` is not true. | See the `Synced` reason. |
| `Ready=False` `NoPolicy` | The Application has no `policyRef`; it is denied. | Add a `policyRef`. |
| `Ready=False` `Disabled` | The policy has `enabled: false`. | Enable it. |
| `Ready=False` `NoRayOnline` | None of the RayGroup's in-cluster rays is online. | `kubectl -n <ns> get pods -l zeroray.io/ray-group=<name>`, the pods' logs, `status.rays`, the rays' NetworkPolicy and the data plane URL and CA. |
| `Ready=False` `DependencyNotReady` | The Application's ray group or policy is not ready. | Look at those custom resources. |

### By Event

| Event | On | Meaning |
| --- | --- | --- |
| `DriftCorrected` | custom resource | A change made outside the cluster was overwritten; the message lists the member paths. Make the change in the custom resource instead. |
| `ResourceReleased` | custom resource | Deleted with `Retain`: the marker was cleared and the resource stays in ZeroRay, unmanaged. |
| `TokenExpiring` | custom resource | The operator's API token for this kind expires within 30 days; rotate it (section 3). |
| `RayEnrolled`, `RayRevoked` | RayGroup | An in-cluster ray enrolled for its pod, or was revoked (scale-down, deletion, lost identity). |
| `RayRejected` | RayGroup | A ray enrolled with a pod's token but did not match the pod; it was revoked and a new token issued. Check who can read the enrollment Secret. |
| `Rejected*` | Ingress | The Ingress violates the rule the reason names (section 12); nothing is published. |
| `ApplicationNotSynced` | Ingress | The generated Application reports `Synced=False`; see its condition. |
| `ServicePortUnresolved` | Ingress | A named port's Service or port does not exist yet. |
| `TLSIgnored` | Ingress | `spec.tls` is ignored; nothing to do. |

### Common cases

- **The custom resource has no status at all.** The namespace is not in `watchNamespaces`, or the operator is not
  running (`kubectl -n zeroray-operator get pods`).
- **A deletion hangs.** The custom resource waits for its finalizer: a RayGroup that applications still use, or an
  operator that cannot reach the Admin API. Delete the Applications first, or restore the connection; only as a
  last resort use the manual escape of section 10.
- **The application is published but users are denied.** Check `Ready` (`NoPolicy`, `PolicyNotAllowed`) and the
  policy document's groups and identity provider; a dry run in the admin UI (*Policies*, the policy, **Dry-run**) shows the
  decision.
- **An admin UI change keeps coming back.** That is drift correction (section 9). Change the custom resource.
- **An Ingress publishes nothing.** `kubectl describe ingress` shows the `Rejected*` Event; with none, check that
  the Ingress uses `ingressClassName: zeroray` and is in a watched namespace.

## 15. Monitoring, upgrades and cluster rebuilds

The operator logs JSON and serves `/healthz`, `/readyz` and `/metrics` like every ZeroRay component. With
`metrics.enabled` the chart serves the metrics with TLS on port 9090 (and, separately switched on, a
`ServiceMonitor`). Metrics of the operator: `zeroray_operator_reconciles_total{kind,result}`,
`zeroray_operator_drift_corrections_total{kind}`, `zeroray_operator_released_resources_total{kind,reason}` and
`zeroray_operator_api_token_expiry_timestamp_seconds{role}` ([operator README](../../cmd/operator/README.md#metrics)).
Alert on reconciles with a result other than `synced` that persist, and on a token expiry within 30 days.

**Upgrades.** The operator chart and image are released with ZeroRay. `helm upgrade` updates the CRDs with it (they are in
the chart's templates); with `crds.install=false` apply `api/crd/zeroray.io_*.yaml` of the new version yourself
first. Upgrade ZeroRay before the operator, because the operator relies on the Admin API of its own version.

**Cluster rebuild or restore.** See section 4: keep the old instance suffix (`instanceSuffix: <old kube-system
UID>`) when you restore custom resources into a new cluster, or the new operator creates new resources next to
the old ones, whose slugs then conflict.
