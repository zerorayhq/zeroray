# operator

The ZeroRay Kubernetes operator (ADR-0085, FR-ADM-08). How to install and use it, with examples, is in the
[Kubernetes operator guide](../../docs/manuals/kubernetes-operator.md); this README is the reference. It reconciles the custom resources `Application`,
`AccessPolicy`, `ClusterAccessPolicy` and `RayGroup` (`zeroray.io/v1alpha1`, CRDs in `api/crd/`) through
Admin API v1, and talks to ZeroRay only over that API. The reconcile logic lives in `internal/operator`.

A `RayGroup` with `spec.rays` also runs its rays in the cluster and enrolls them itself (see "In-cluster
rays" below). With `operator.ingress.enabled` the Ingress adapter turns Ingresses of an IngressClass with the
controller `zeroray.io/ingress-controller` into operator-owned `Application` objects (see "Ingress adapter"
below, FR-ADM-09).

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
| `ZERORAY_OPERATOR_RAYS_ENABLED` | `operator.rays.enabled` | `true` | In-cluster rays of `RayGroup` `spec.rays`. `false`: the operator neither watches nor writes StatefulSets, Services, NetworkPolicies or enrollment Secrets (the chart's `rays.enabled=false` also drops those permissions), and a RayGroup with `spec.rays` reports `InvalidSpec`. Switch it off only while no RayGroup has in-cluster rays: a RayGroup whose `status.rays` is not empty then cannot be deleted. |
| `ZERORAY_OPERATOR_RAYS_IMAGE` | `operator.rays.image` | none (the chart sets the ray image of its version) | Default ray image of `RayGroup` `spec.rays`. |
| `ZERORAY_OPERATOR_RAYS_DATA_PLANE_URL` | `operator.rays.data_plane_url` | none | Default tunnel host of in-cluster rays, `https://tunnel.<base domain>`. |
| `ZERORAY_OPERATOR_RAYS_ENROLLMENT_TOKEN_LIFETIME` | `operator.rays.enrollment_token_lifetime` | `1h` | Lifetime of the ray enrollment tokens the operator issues, `5m` to `24h` (section 4.5). |
| `ZERORAY_OPERATOR_RAYS_POLL_INTERVAL` | `operator.rays.poll_interval` | `10s` | How often a RayGroup is checked while one of its rays is not online (the Admin API has no watch); with all rays online it is checked every 5 minutes (at most the resync period). |
| `ZERORAY_OPERATOR_RAYS_NETWORK_POLICY_ENABLED` | `operator.rays.network_policy.enabled` | `true` | Create the rays' NetworkPolicy. |
| `ZERORAY_OPERATOR_RAYS_NETWORK_POLICY_DNS_PORTS` | `operator.rays.network_policy.dns.ports` | `53` | DNS ports (UDP and TCP). |
| `ZERORAY_OPERATOR_RAYS_NETWORK_POLICY_DNS_TO` | `operator.rays.network_policy.dns.to` | `kube-system` pods `k8s-app: kube-dns` | File only. NetworkPolicy peers of the cluster DNS (Kubernetes field names). |
| `ZERORAY_OPERATOR_RAYS_NETWORK_POLICY_DATA_PLANE_PORTS` | `operator.rays.network_policy.data_plane.ports` | `443` | Tunnel endpoint ports (TCP). NetworkPolicies see the pod port after a Service's translation, so an in-cluster data plane also needs its pod port (`10443` in the `zeroray` chart). |
| `ZERORAY_OPERATOR_RAYS_NETWORK_POLICY_DATA_PLANE_TO` | `operator.rays.network_policy.data_plane.to` | any destination | File only. NetworkPolicy peers of the tunnel endpoint. The default admits any destination on the data plane ports; set it to the data plane's address (`ipBlock`) or pods (`namespaceSelector`, `podSelector`) to harden the rays' egress. |
| `ZERORAY_OPERATOR_INGRESS_ENABLED` | `operator.ingress.enabled` | `false` | The Ingress adapter (ADR-0085 decision 11). `false`: the operator neither watches Ingresses, IngressClasses, Services and `ZeroRayIngressParameters` nor writes Applications for them (the chart's `ingress.enabled=false` also drops those permissions). |
| `ZERORAY_OPERATOR_INGRESS_CLUSTER_DOMAIN` | `operator.ingress.cluster_domain` | `cluster.local` | Cluster DNS domain of the targets: a backend Service becomes `<service>.<namespace>.svc.<cluster domain>`. |

At least one token Secret is required. A kind whose token is missing reports `Synced=False`, reason
`Forbidden`, and is not written (ADR-0085 decision 7). Such an object gets no finalizer, so it can always be
deleted, and it is tried again after each token refresh interval. An object that still carries the
finalizer from an earlier run without a recorded `.status.id` loses it with a warning Event; one with a
recorded ID keeps it until the token is back or an administrator removes the finalizer by hand. The common `log.*` and `observability.*` settings are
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
  rays:
    image: ghcr.io/zerorayhq/zeroray/ray:1.0.0
    data_plane_url: https://tunnel.access.example.com
    network_policy:
      data_plane:
        ports: [443]
        to:
          - ipBlock: {cidr: 203.0.113.10/32}
```

## In-cluster rays

A `RayGroup` with `spec.rays.replicas` > 0 runs that many rays in its namespace (ADR-0085 decision 3.4,
FR-CON-01, FR-CON-02); it replaces the manual steps of `deploy/kubernetes/ray.yaml`. All objects are owned by
the RayGroup and carry the label `zeroray.io/ray-group: <name>`:

| Object | Name | Content |
| --- | --- | --- |
| StatefulSet | `<name>-ray` | Pods `<name>-ray-<ordinal>` (`serviceName: <name>-ray`), started in parallel, with the pod security settings of `ray.yaml` (non-root, read-only root file system, no capabilities, no ServiceAccount token). One identity volume per pod (`state-<pod>`, `spec.rays.storage`, 64Mi by default), deleted on scale-down and with the StatefulSet. |
| Secret | `<name>-ray-enrollment` | Key `<pod name>`: the pod's enrollment token while one is outstanding, otherwise the empty string. The pod reads it through `ZERORAY_ENROLLMENT_TOKEN_FILE=/etc/zeroray/enrollment/$(POD_NAME)`; the operator needs no special ray image. Once the RayGroup is pinned (see below), the token is in `<pod name>.token` instead, `<pod name>` stays empty, and `<pod name>.ca-fingerprints` holds the CA fingerprints of the pod's last token (`ca_fingerprints`, comma-separated, public). |
| Service | `<name>-ray` | Headless (`clusterIP: None`) and without ports: the Service that governs the StatefulSet. A ray accepts no connection. |
| NetworkPolicy | `<name>-ray` | No ingress. Egress only to the cluster DNS, to the data plane's tunnel endpoint (`operator.rays.network_policy`) and to pods of the RayGroup's own namespace, where the Applications that publish through the group are. NetworkPolicies are additive: a target in another namespace needs a NetworkPolicy of your own that selects the ray pods. |

For every ordinal without an enrolled ray the operator issues one ray enrollment token (`POST
/enrollment-tokens`, kind `ray`, lifetime `operator.rays.enrollment_token_lifetime`) and writes it to the
pod's key before the StatefulSet starts the pod. It records the token ID per ordinal in `status.rays`. The key
name is only a delivery address: when the token reports `used`, the operator accepts the ray in `used_by` for
the ordinal only if the ray is in the group and reports the ordinal's pod name as its host name (each token's
description is `kubernetes-operator: in-cluster ray <namespace>/<pod> (RayGroup <uid>)`, with the RayGroup
object's UID). It then
records the ray ID and the uid of the pod's identity volume, and empties the key. A ray that does not match is
revoked and deleted, a warning Event `RayRejected` is emitted, and the ordinal gets a new token. An unused
token is revoked and replaced once it expires, or when its key is missing from the Secret. Tokens appear only
in that Secret, never in logs, Events or the status.

**CA pinning (ADR-0094, NFR-SEC-03).** When the token response carries `ca_fingerprints`, the operator writes
them to the key `<pod name>.ca-fingerprints` and the token to `<pod name>.token`. The pods read them through
`ZERORAY_ENROLLMENT_CA_FINGERPRINTS_FILE=/etc/zeroray/enrollment/$(POD_NAME).ca-fingerprints` and
`ZERORAY_ENROLLMENT_TOKEN_FILE=/etc/zeroray/enrollment/$(POD_NAME).token`. A ray that supports CA pinning (the
ray side of ADR-0094) then keeps only the pinned component CA roots of the enrollment response, so a data plane
cannot hand it another CA; older ray images ignore the fingerprints variable and enroll as before.

A control plane from before ADR-0094 returns no fingerprints: then the Secret has no such keys, the
StatefulSet is unchanged and the rays enroll as before (trust on first use). The pod template changes only
when the first token with fingerprints is issued (a scale-up or a replaced ray), which rolls the pods of that
RayGroup once; an operator upgrade alone, or a control plane upgrade while every ray is enrolled, changes no
StatefulSet. The separate token key closes the gap of that rollout: pods of the old template read only
`<pod name>`, which the operator empties from then on, so a pod that restarts before the rollout reaches it
cannot enroll unpinned with a token meant to be pinned. A token still waiting in `<pod name>` at that moment
is revoked and replaced by a pinned one. From then on every ordinal has both keys, the fingerprints empty for
a token without them (no pin); they stay after enrollment, because the ray reads them only at enrollment. A
token response whose `ca_fingerprints` do not match the Admin API schema is revoked and reported as
`APIError`; the controller's backoff spaces out the retries.

- **Scale-down** shrinks the StatefulSet first, then revokes (`POST /rays/{id}:revoke`) and deletes the ray of
  each removed ordinal and revokes its unused token. `replicas: 0` or no `spec.rays` removes the StatefulSet
  (foreground deletion, so it stays until its pods have stopped), revokes the rays and deletes the Secret
  the same way; the NetworkPolicy and the Service are deleted once the StatefulSet is gone, so with
  `replicas: 0` no ray pod runs without its egress limits. Deleting the RayGroup gives no such guarantee:
  Kubernetes garbage collection removes the NetworkPolicy through its owner reference, possibly before the
  pods have stopped (their rays are revoked first, so they can no longer open tunnels).
- **Lost identity**: when the identity volume of an ordinal has another uid than the one its ray enrolled on,
  the old ray is revoked and deleted before a new token is issued, so an ordinal never has two live rays. A
  ray that was revoked or deleted in ZeroRay is replaced the same way (the pod's ray, which is marked revoked,
  enrolls again with the new token).
- **Lost status**: a token that the operator issued for one of this RayGroup's pods and that no ordinal
  records is revoked once it is two minutes old, and at once while the RayGroup is being deleted. A used one
  whose ray is live is checked like a recorded one, even when the ordinal records a newer token (the status
  write that recorded the older one was lost, or the token was used just as it expired): a matching ray is
  taken for its ordinal and the newer token revoked, a ray that does not match is rejected. When both tokens
  were used by live rays, the identity of the newer token (by `created_at`) is kept, because the pod holds
  only the identity it enrolled last, and the other ray is revoked and deleted with a `RayRevoked` Event. A
  live ray reached that way for an ordinal that must not run is revoked and deleted, on scale-down and on
  deletion, and so is one for a running ordinal that has already accepted another ray (`RayRevoked`).
- **Storage** cannot change while the StatefulSet exists (`InvalidSpec`); set `replicas: 0` first.
- **Deletion** of the RayGroup deletes the StatefulSet, revokes and deletes every ray and unused token it
  recorded or issued, deletes the Secret, then deletes (or with `Retain` releases) the ray group; the
  NetworkPolicy and the Service go with the RayGroup through their owner references. The rays are revoked
  in both cases, because their pods go away.
- `Ready` is true when the ray group is synced and at least one in-cluster ray is `online`; otherwise the
  reason is `NoRayOnline`. While any ray is not online the RayGroup is checked every
  `operator.rays.poll_interval`, otherwise every 5 minutes, so a ray that goes offline shows in
  `status.rays`.
- A RayGroup with `spec.rays` needs a name of at most 48 characters (its pod names).

A pod without identity whose key is empty (its token not written yet, or already used) exits with "not
enrolled and no enrollment token" and is restarted; the kubelet delivers the new key within its Secret sync
period. Whoever can read Secrets in the namespace can enroll a ray into the group (ADR-0085, Consequences);
the hostname check limits which ordinal it takes. Whoever can edit a RayGroup's `spec.rays` (image,
`dataPlaneURL`, scheduling) chooses what runs with the group's ray identities, so RayGroup editors are trusted
at ray level for the group, like readers of the enrollment Secret.

**Stuck pod after a lost identity.** The operator revokes a ray only when the identity volume is replaced or
the ray is revoked or deleted in ZeroRay. When a pod loses its identity but keeps its volume (for example its
certificate expired while it was down, or the state files were damaged), the ray stays `offline` in ZeroRay,
no new token is issued, and the pod restarts in a loop. Recover by revoking the ray through the Admin API
(`POST /rays/{id}:revoke`, the ray ID is in `status.rays`): the operator then deletes it and issues a new
token, with which the pod enrolls again. Deleting the pod's identity volume (`state-<pod>`, then the pod)
has the same effect.

## Ingress adapter

With `operator.ingress.enabled` (chart value `ingress.enabled`) an `Ingress` (`networking.k8s.io/v1`) whose
`ingressClassName` names an IngressClass with `spec.controller: zeroray.io/ingress-controller` publishes its
backend Services as ZeroRay applications (ADR-0085 decision 11, FR-ADM-09). The IngressClass names a
cluster-scoped `ZeroRayIngressParameters` in `spec.parameters` (allowed namespaces, default ray group, usable
ClusterAccessPolicies, status host name); the mapping, the annotations and every guard are listed in
[`api/crd/README.md`](../../api/crd/README.md#ingress-adapter).

- **One Application per host rule**, named `<ingress>-<slug>` in the Ingress's namespace, labelled
  `zeroray.io/ingress: <ingress>` and controlled by the Ingress (owner reference with `blockOwnerDeletion`), so
  Kubernetes deletes it with the Ingress and the Application reconciler then deletes the application in
  ZeroRay. The Application reconciler does all Admin API work, with the consent checks of decisions 3.1 and
  3.2; the adapter itself only reads `base_domain` from `GET /settings` (at most once a minute).
- **The Ingress is the declared state.** A change made to a generated Application is put back, and an
  Application whose host rule is gone is deleted.
- **Guards.** The Ingress is checked as a whole; a violation rejects it with a warning Event whose reason
  names the rule (`RejectedParameters`, `RejectedNamespace`, `RejectedHost`, `RejectedPath`, `RejectedBackend`,
  `RejectedPolicy`, `RejectedRayGroup`, `RejectedProtocol`, `RejectedAnnotation`, `RejectedConflict`). A rejected
  Ingress publishes nothing, the Applications it generated before are deleted, and its status is cleared. An
  Ingress without `zeroray.io/policy` therefore never publishes, and an annotation removed later unpublishes
  (section 7.4 rule 5).
- **Other Events on the Ingress:** `Published` (Applications written), `ApplicationRemoved`, `TLSIgnored`
  (warning, once per generation of the Ingress: `spec.tls` is ignored, the data plane terminates TLS),
  `ServicePortUnresolved` (warning: a named port whose Service or port is missing; that rule's Application
  keeps its current target (Service and port), or is not created yet, until it resolves, while the other rules, removed hosts and
  every other change are applied) and `ApplicationNotSynced`
  (warning, once per change: a generated Application reports `Synced=False`, for example a slug that another
  application has, the API's `409`).
- **Status.** `status.loadBalancer.ingress[0].hostname` is the parameters' `statusHostname` for an accepted
  Ingress and empty otherwise; it is never the application's own host name.
- **Conflicts.** An Ingress rejected with `RejectedConflict` is checked again every 30 seconds, so it publishes
  soon after the other Application is gone. Generated names can collide between Ingresses of one namespace:
  Ingress `a` with host `b-c.<base>` and Ingress `a-b` with host `c.<base>` both generate `a-b-c`, and the
  second is rejected with `RejectedConflict`.
- An Ingress of another class, or without `ingressClassName`, is not touched; one that leaves the class (or
  whose IngressClass is deleted) loses its generated Applications and the status address the adapter wrote.
  The deprecated annotation `kubernetes.io/ingress.class` is not read.
- **Secrets.** `zeroray.io/ca-bundle-secret` names any Secret of the Ingress's namespace, and the operator
  reads it. Whoever may edit Ingresses in a namespace may therefore use that namespace's Secrets as CA
  bundles; grant Ingress editing accordingly.
- **Orphaning.** `kubectl delete ingress --cascade=orphan` keeps the generated Applications, so their
  applications stay published in ZeroRay. Delete the Applications too (label `zeroray.io/ingress=<ingress>`).
- Only Ingresses of the watched namespaces are seen. The IngressClass and its parameters are installed by the
  cluster administrator (the chart's `ingress.enabled` creates the IngressClass; the parameters object is
  created separately, because a chart cannot create a custom resource of a CRD it installs in the same
  release).

## Kubernetes permissions

| API group | Resource | Verbs | Scope |
| --- | --- | --- | --- |
| `zeroray.io` | `applications`, `accesspolicies`, `raygroups` | get, list, watch, update, patch | watched namespaces |
| `zeroray.io` | `applications/status`, `accesspolicies/status`, `raygroups/status` | get, update, patch | watched namespaces |
| `zeroray.io` | `clusteraccesspolicies`, `clusteraccesspolicies/status` | as above | cluster |
| core | `secrets`, `configmaps` | get, list, watch | watched namespaces (`valuesFrom`) |
| core | `secrets` | get (resourceNames: the two token Secrets) | operator namespace |
| core | `namespaces` | get, list, watch | cluster (`allowedNamespaces` selectors and their label changes, `kube-system` UID) |
| core | `secrets` | create, update, delete | watched namespaces (the enrollment Secret of in-cluster rays) |
| `apps` | `statefulsets` | get, list, watch, create, update, delete | watched namespaces (in-cluster rays) |
| `networking.k8s.io` | `networkpolicies` | get, list, watch, create, update, delete | watched namespaces (in-cluster rays) |
| core | `services` | get, list, watch, create, update, delete | watched namespaces (the headless Service of in-cluster rays) |
| core | `persistentvolumeclaims` | get | watched namespaces (identity volume uid of in-cluster rays) |
| `zeroray.io` | `raygroups/finalizers` | update | watched namespaces (owner references with `blockOwnerDeletion`) |
| `events.k8s.io` | `events` | create, patch | watched namespaces (and `default` for cluster-scoped objects) |
| core | `events` | create, patch | watched namespaces (and `default`; the event recorder's fallback) |
| `coordination.k8s.io` | `leases` | get, create, update | operator namespace |
| `networking.k8s.io` | `ingresses` | get, list, watch | watched namespaces (Ingress adapter) |
| `networking.k8s.io` | `ingresses/status` | get, update, patch | watched namespaces (Ingress adapter) |
| `networking.k8s.io` | `ingresses/finalizers` | update | watched namespaces (Ingress adapter: owner references with `blockOwnerDeletion`) |
| `zeroray.io` | `applications` | create, delete | watched namespaces (Ingress adapter: generated Applications) |
| core | `services` | get, list, watch | watched namespaces (Ingress adapter: named ports) |
| `networking.k8s.io` | `ingressclasses` | get, list, watch | cluster (Ingress adapter) |
| `zeroray.io` | `zerorayingressparameters` | get, list, watch | cluster (Ingress adapter) |

`update` on the custom resources adds and removes the finalizer `zeroray.io/finalizer`. With
`operator.rays.enabled: false` the in-cluster ray rows (`secrets` create, update, delete; `statefulsets`;
`services`; `networkpolicies`; `persistentvolumeclaims`; `raygroups/finalizers`) are not needed. Without
`operator.ingress.enabled` the Ingress adapter rows are not needed.

**The `status` subresource is the operator's alone.** The operator trusts `.status.id` of its own custom
resources, so no user role may be granted `*/status` (or `applications/status`, `accesspolicies/status`,
`clusteraccesspolicies/status`, `raygroups/status`) on `zeroray.io` kinds; the chart's aggregated
ClusterRoles grant it to none (ADR-0085, amendments of 2026-12-19, item 9.1a). As defence in depth, before
an Application uses a referenced RayGroup's or policy's `.status.id`, the operator reads that resource and
requires its `managed_by` to be the referenced custom resource's marker; otherwise the Application reports
`DependencyNotReady` and nothing is written. External ray group IDs are checked against
`operator.external_ray_groups`.

## Policy assignment

The declared state is authoritative for the assignment of an Application (ADR-0085, amendments of
2026-12-19, item 9.1). Without `policyRef` the operator clears the assignment with the Policy Administrator
token and `If-Match`, so the application is denied and reports `Ready=False`, reason `NoPolicy`. When a
referenced ClusterAccessPolicy no longer admits the namespace (its `allowedNamespaces` or the namespace's
labels changed), the operator clears the assignment of the existing application, writes nothing else and
reports `Synced=False`, reason `PolicyNotAllowed`. Withdrawn consent for an external ray group
(`operator.external_ray_groups` no longer lists the ID or no longer admits the namespace) is handled the same
way with reason `RayGroupNotAllowed` (item 9.1b), so the application stays on that ray group without a
policy and is denied to everyone. Without the Policy Administrator token it cannot clear an assignment and reports `Forbidden`. On
these withdrawal paths the operator clears only an application that carries this object's `managed_by`
marker; an unmarked one keeps its assignment, and the condition message says so. A conflict while the
operator adds its finalizer (a stale copy of the object) is requeued silently, without a condition.

## Names

Explicit `spec.name` values follow ADR-0085, amendments of 2026-12-19, item 6: on AccessPolicy and RayGroup
the name must start with `<own-namespace>/` (compared case-insensitively); on ClusterAccessPolicy it must
not contain `/`. Anything else reports `Synced=False`, reason `InvalidSpec`, and nothing is written. Leaving
`name` out gives the default `<namespace>/<name>` (`<name>` for ClusterAccessPolicy).

## Metrics

Besides the platform metrics (`zeroray_operator_build_info`, `zeroray_operator_ready{check}`, Go and process):

| Metric | Type | Labels |
| --- | --- | --- |
| `zeroray_operator_reconciles_total` | counter | `kind`, `result` (`synced` or a `Synced` reason) |
| `zeroray_operator_drift_corrections_total` | counter | `kind` |
| `zeroray_operator_released_resources_total` | counter | `kind`, `reason` (`retained`, `claimed_elsewhere`, `marker_cleared`) |
| `zeroray_operator_api_token_expiry_timestamp_seconds` | gauge | `role` |

The table matches `api/spec/observability.md` section 3.5, which a test checks. The `TokenExpiring` warning
Event is emitted at most once a day per token, from 30 days before its expiry; the expiry gauge is reset
when a token Secret changes. `Retry-After` of a `429` or `503` is honoured up to the resync period.

The readiness check `cache` reports whether the informers have synced.

Secrets and ConfigMaps of the watched namespaces are not cached with their data: the operator watches
their metadata only (to notice a change of a referenced one) and reads a referenced Secret or ConfigMap
from the API server when it reconciles. Its memory therefore does not grow with the size of the Secrets
in those namespaces; each reconcile that uses `valuesFrom`, the enrollment Secret or a CA bundle costs one
extra read.
