# ADR-0085: Kubernetes operator and Ingress adapter

- **Status:** accepted (owner decision, 2026-12-19, with the proposed answers to the open questions; see "Owner
  decisions" at the end)
- **Date:** 2026-12-18 (proposed), 2026-12-19 (accepted)
- **Workstream:** WS0 (design, contract IF-1, CRD generator), implemented by WS1 (operator), WS3 (policies), WS7
  (admin UI), WS12 (chart, images, k3d jobs) and WS13 (guide, feature tour)
- **Issues:** #272 (epic: Kubernetes CRDs and operator), #308 (Ingress adapter), contract change #311; phases
  #312 to #316
- **Requirements:** FR-ADM-03 (versioned REST API), FR-ADM-06 (OpenTofu provider, coexistence), FR-ACC-02
  (one hostname per application), section 5.9 (roles), section 7.4 rule 5 (no policy means denied); adds
  FR-ADM-08 and FR-ADM-09 (decision 14)

## Context

The owner wants ZeroRay to be manageable declaratively from Kubernetes, with `kubectl` and GitOps tools (#272,
idea of 2026-12-10). On 2026-12-16 the owner chose to build the operator of #272 together with the Ingress adapter
proposed in #308 for v1.0, to leave a Gateway API adapter for later, and left custom hostnames undecided.

What exists:

- **Admin API v1** (IF-1, `api/openapi/admin.yaml`) is the only management interface (FR-ADM-03). ADR-0083 freezes
  it as v1: it only grows, response enums are open, and the merge patch rules of ADR-0075 are part of the promise.
  Every mutable resource has an `ETag` and requires `If-Match`.
- **The OpenTofu provider** (ADR-0070, FR-ADM-06) is a thin client of the same API in its own repository. Its
  `api/admin-api-coverage.yaml` and `TestAdminAPICoverage` account for every Admin API operation, as used or
  excluded with a reason, so that a new resource is noticed. It keeps secrets write-only and never stores them.
- **Rays in a cluster** are deployed by hand from `deploy/kubernetes/ray.yaml`: one Deployment and volume per
  ray, and an enrollment token pasted into a Secret.
- **Applications** are published only at `<slug>.<base-domain>` (FR-ACC-02, `hostname` is read-only). An
  application without a policy is denied (section 7.4 rule 5).
- **Roles** (section 5.9) separate who points an application somewhere (System Administrator) from who grants
  access to it (Policy Administrator). API tokens carry exactly one role.

The specification is silent on Kubernetes-native management, on how a resource records which tool owns it, and
on how two tools avoid fighting over one resource. The Admin API has no ownership marker.

## Decision

1. **One operator, two front doors in v1.0.** A single operator (`zeroray-operator`) reconciles ZeroRay custom
   resources through Admin API v1. The Ingress adapter (decision 11) is a thin front door that turns an `Ingress`
   into one of those custom resources. A Gateway API adapter (`HTTPRoute`) is a later, separate decision (v1.1 or
   later, on demand). It would also map onto `Application`. Custom hostnames are out of scope for 1.0 (owner decision 4);
   they need a separate feature request.

2. **API group and version.** Group `zeroray.io`, version `v1alpha1`, served and stored. Annotations and labels
   use the same prefix (`zeroray.io/...`). `v1alpha1` tells users that the kinds may still change between
   ZeroRay minor releases. Because the spec mirrors Admin API v1, which only grows, the expected changes are
   additive. Promotion to `v1` is a later owner decision after pilot feedback, with conversion only if a schema
   actually changes. The project owns the `zeroray.io` domain (owner decision 2).

3. **First resource set.** Each kind maps to exactly one Admin API resource. It adds no feature that the API
   lacks.
   1. **`Application`** (namespaced) maps to `applications`. The spec is `ApplicationCreate` without its write-only
      members and ID references (decision 4). Two operator members replace the references. `rayGroupRef` names a
      `RayGroup` in the same namespace, or holds `id` for an external ray group (one that no custom resource
      manages). An external ray group can be used only from the namespaces its entry in the operator
      configuration admits: the cluster administrator lists external ray group IDs, each with
      `allowedNamespaces` (a namespace selector, default: none). An ID that is not listed, or whose entry does not
      admit the namespace, is refused with `Synced=False`, reason `RayGroupNotAllowed`, and nothing is written.
      That is the same consent model as for a `ClusterAccessPolicy` (decision 3.2): an application editor can
      publish only through ray groups made usable in their namespace, never through any ray group of the
      estate.
      `policyRef` names an `AccessPolicy` in the same namespace or a `ClusterAccessPolicy`. With `policyRef` the
      operator also assigns the policy (`PUT /applications/{id}/policy`). Without it the application stays
      unassigned and therefore denied.
   2. **`AccessPolicy`** (namespaced) and **`ClusterAccessPolicy`** (cluster-scoped) map to `policies`. The spec
      is `PolicyCreate`: `name`, `description`, `kind` (`policy` or `sub_policy`), `enabled` and the `document`
      (`zeroray.policy/v1`, verbatim, validated by the API). There are no rule shortcuts, so there is only one
      policy language. The API `name` defaults to `<namespace>/<name>` (namespaced) or `<name>` (cluster). An
      `AccessPolicy` can be referenced only from its own namespace. A `ClusterAccessPolicy` can be referenced only
      from the namespaces its `spec.allowedNamespaces` (a namespace selector, default: none) admits. That is the
      policy author's consent to its use. `ref` nodes, identity providers and webhook endpoints in the document
      stay resource IDs (section 7.2). A custom resource's ID is in its `.status.id`, and in
      v1.0 a policy document references a sub-policy by that ID (owner decision 5).
   3. **`RayGroup`** (namespaced) maps to `ray-groups`. The spec is `RayGroupCreate` (`name`, `description`)
      plus the optional `rays` block of decision 3.4.
   4. **In-cluster rays with automatic enrollment.** With `spec.rays.replicas` > 0 the operator runs that many
      rays for the group in the RayGroup's namespace, which replaces `deploy/kubernetes/ray.yaml`. The rays run
      as a StatefulSet. Each pod has its own identity volume (`volumeClaimTemplates`, with
      `persistentVolumeClaimRetentionPolicy` `Delete` on scale-down and delete). The pod security settings are
      those of `ray.yaml`. The image defaults to the ray image of the operator's own version. The data plane URL
      defaults to the operator's configuration. For every ordinal that has no enrolled ray yet, the operator
      creates one ray enrollment token (`POST /enrollment-tokens`, kind `ray`, the group's ID, lifetime 1 hour,
      at most 24 hours by section 4.5). It writes the token to the key `<pod name>` of the Secret
      `<name>-ray-enrollment` in that namespace. The pod reads it with `ZERORAY_ENROLLMENT_TOKEN_FILE=/etc/zeroray/enrollment/$(POD_NAME)`,
      so the ray image needs no change. The key name is only a delivery address, not proof of identity: every
      pod that can read the Secret could read every key. The operator therefore records the token ID it issued
      per ordinal in `.status.rays`. When that token reports `used`, it takes the ray from `used_by` and accepts
      it for the ordinal only if the ray's `ray_group_id` is the group's and its reported `hostname` is the pod
      name of that ordinal. Then it records the ray ID per ordinal and removes the key. A ray that does not match
      (for example a pod that used another ordinal's token) is revoked and deleted, a warning Event is emitted, and
      a new token is issued for the ordinal. When an unused token expires, it is replaced.
      Scaling down revokes and deletes the ray of each removed ordinal (`POST /rays/{id}:revoke`, then
      `DELETE`). If an ordinal's identity volume is lost, the operator revokes the old ray before it issues a
      new token, so one ordinal never has two live rays. Tokens appear only in that Secret, never in logs,
      events or status. A NetworkPolicy limits ray egress to DNS, the data plane tunnel endpoint and the
      namespaces that publish applications through the group (#308 gap 4). The ray itself still opens connections only
      to targets of applications of its group (FR-CON-04).

   Identity providers, webhook endpoints, SIEM destinations, certificates, role mappings and settings, listed in
   the sketch of #272, come later. Each gets its kind when there is demand, through the same generator
   (decision 4) and the same marker (decision 8).

4. **CRD schemas are generated from `admin.yaml`.** The Admin API stays the single contract. A generator owned by
   WS0 (`internal/contracts/crdgen`, run by `make generate`) writes the CRD manifests to `api/crd/` and the Go
   types of the custom resources. `make check-generated` fails when they are stale. The rules are mechanical,
   and golden tests cover them:
   - **Spec** = the `<Resource>Create` schema with `$ref`s inlined, converted from OpenAPI 3.1 to a structural
     OpenAPI v3.0 schema: `type: [T, 'null']` and `oneOf` with `null` become `nullable: true`, and `const`
     becomes a one-value `enum`. Constraints (`minLength`, `maxLength`, `pattern`, `minimum`, `maximum`,
     `format`, `enum`) and descriptions are copied. `additionalProperties: false` is dropped, because structural
     schemas prune unknown members and `kubectl --validate=strict` reports them.
   - **Member names stay as in the API** (`snake_case`), so the API reference, the provider and the CRDs use
     the same names. Members that the operator resolves itself are `camelCase` and end in `Ref` or are named
     `valuesFrom`, so they are easy to tell apart from members that go to the API.
   - **`default` is not copied.** An absent member means "the API's default". The operator sends that default
     explicitly when it corrects drift (decision 6). The generator takes the defaults from `admin.yaml`.
   - **Write-only members** (secrets) are removed from the spec. Their values come only from Secrets through
     `spec.valuesFrom`, a map from the member's path in the create body (for example
     `remote.credentials.password`) to a `secretKeyRef`. The allowed paths are generated as an enum. A
     non-secret string member may use `valuesFrom` too, for example `http.ca_bundle_pem` from a Secret or a
     ConfigMap (`configMapKeyRef`).
   - **ID references** (`ray_group_id`) are replaced by `*Ref` members (decision 3). `managed_by` is not in the
     spec, because the operator sets it.
   - **Status** has the Kubernetes shape of decision 6. It also carries a short, generated list of read-only API
     members per kind: `hostname` and `policy_id` for Application; `version` and `used_by` for the policy
     kinds; `ray_count`, `online_count` and `application_count` for RayGroup.
   - The policy `document` is an object with `x-kubernetes-preserve-unknown-fields: true`. The API validates it
     against `zeroray.policy/v1`, and the operator reports errors in the status (decision 6).

5. **Coverage, the same approach as the provider.** `api/crd/coverage.yaml` accounts for every mutable Admin API
   resource (an operation with a required `If-Match`). Each one either has a kind or an exclusion with a reason.
   A test in `make test` fails on a new mutable resource that is neither, on a kind without a resource, on a
   create schema member that is neither in the spec nor excluded by the rules of decision 4, and on an exclusion
   without a reason. This is the CRD counterpart of the provider's `TestAdminAPICoverage` (ADR-0070 decision 6).

6. **Reconcile model.**
   - **Finalizer** `zeroray.io/finalizer` is added before the first create.
   - **Identity and adoption.** Every resource the operator writes carries
     `managed_by: {tool: kubernetes-operator, id: <instance>/<namespace>/<Kind>/<name>}`. `<instance>` is the
     operator's configured instance name, unique per cluster and installation (owner decision 3, which also
     covers why a collision is a security risk and what happens when a cluster is rebuilt), and `<namespace>` is empty for cluster-scoped kinds. Before a create, the
     operator lists the collection with `managed_by_tool` and `managed_by_id`. If it finds exactly one match
     that passes the client-side check below, it adopts it: either the operator crashed after the create and
     before it wrote the ID, or an administrator handed the resource over (case 1 below). More than one match
     is a conflict.
   - **Adoption of existing resources is off by default.** A namespace user must not be able to take over a
     resource that someone else created, because the operator would then rewrite, for example, its
     `target.host` or policy `document` with its own Admin API token. An existing resource is adopted only in
     one of two cases:
     1. the resource already carries `managed_by` with `tool: kubernetes-operator` and exactly the `id` of this
        custom resource (this operator's instance, the CR's namespace, kind and name). A ZeroRay administrator
        places that marker through the Admin API (or the admin UI) as the hand-over. No annotation is needed:
        placing the marker is the consent, and the ordinary pre-create lookup above finds the resource; or
     2. the resource's ID is listed for adoption in the operator configuration, which only the cluster
        administrator sets (with the namespace and name of the CR that may adopt it), and the CR carries the
        annotation `zeroray.io/adopt-id: <id>` naming that ID. This case adopts only a resource without a
        marker or one already marked for this CR. A resource that another tool or another `id` claims is not
        taken over through the allowlist: that needs a marker change through the Admin API first (case 1).

     Any other `adopt-id` annotation is ignored with `Synced=False`, reason `OwnershipConflict`, and nothing is
     written. A resource without a marker, or with any other marker, is never adopted through the annotation
     alone.
   - **No trust in server-side filtering.** The operator checks every item of a list result itself and ignores
     each one whose `managed_by.tool` is not `kubernetes-operator` or whose `managed_by.id` is not exactly the
     expected one. A server that ignores the filters (older than `admin.yaml` 1.1.0, or before #312 lands)
     therefore cannot make it adopt a foreign resource. Before the first create of an object, a filtered list
     result that contains an item failing this check proves that the server ignores the filters: the operator
     sets `Synced=False`, reason `ServerUnsupported`, before it writes anything. If a write response does not
     carry the `managed_by` the operator sent, the server does not support the marker either: the operator sets
     the same reason and stops writing that object. It still records `.status.id` from a successful create, so
     the resource is never orphaned and never created twice. It tries again only at the next spec change or
     periodic resync, and the condition stays until a write response carries the marker.
   - **Status.** `.status.id`, `.status.etag`, `.status.observedGeneration`, `.status.lastSyncTime` and the
     conditions `Synced` and `Ready`, each with `observedGeneration`. `Synced` is true when the last reconcile
     of this generation wrote the spec to ZeroRay. Otherwise its reason is one of `ApiError` (with the problem
     `code` and `detail`, never a secret), `DependencyNotReady`, `OwnershipConflict`, `PolicyNotAllowed`,
     `RayGroupNotAllowed`, `SecretNotFound`, `ServerUnsupported`, `Unauthorized`,
     `Forbidden` or `InvalidSpec` (added by the amendments of 2026-12-19, items 5 and 6). `Ready` is true when the object is usable:
     - Application: synced, and its ray group and policy are ready.
     - Policy kinds: synced and enabled.
     - RayGroup: synced, and with in-cluster rays at least one of them online.

     Every condition change also emits a Kubernetes Event.
   - **Updates and drift correction.** On every reconcile (CR or referenced Secret changed, and a periodic resync,
     10 minutes by default, because the Admin API has no watch), the operator reads the resource (`GET`, which
     also gives the `ETag`). It compares the members the CRD exposes with the desired state and sends one merge
     patch with that `ETag` in `If-Match`. An absent clearable member is sent as `null` (ADR-0075), and an absent
     defaulted member as its default. A `412` means a concurrent change and is retried at once with a new read,
     which runs the ownership check again.
     The operator never writes without `If-Match`. Every correction of a change made elsewhere emits the Event
     `DriftCorrected` with the member paths (no values). ZeroRay's audit log records it as a change by the
     operator's API token (FR-AUD-02).
   - **Secrets.** Write-only values cannot be compared, because the API returns `*_set` booleans. The operator
     sends a value again when the referenced Secret's `uid` or `resourceVersion` changed, which is kept per path
     in `.status.valuesFromVersions`, or when the matching `*_set` is false. No hash of a secret is stored
     anywhere.
   - **Ownership conflict.** If the resource's `managed_by` names another tool or another `id`, the operator
     stops writing it (`Synced=False`, reason `OwnershipConflict`) and never takes it back silently. If someone
     cleared the marker of a resource whose ID is in this CR's `.status.id`, that counts as drift and the
     marker is restored (except while deleting, see below).
   - **Delete.** When the CR is deleted, the operator reads the resource again and sends `DELETE` with that
     read's `If-Match`. A `404` counts as done. A refusal (`409`, for example a ray group that applications
     still use) keeps the finalizer and retries with backoff. The annotation
     `zeroray.io/deletion-policy: Retain` makes it clear `managed_by` (`null`) instead, so the resource stays in
     ZeroRay unmanaged. Before the `DELETE` and before the Retain clear, the operator checks the marker of that
     fresh read: if it no longer names `kubernetes-operator` and exactly this CR's `id` (someone took the
     resource over or cleared the marker), it neither deletes nor clears, sets `OwnershipConflict`, emits a
     warning Event, logs at `warn` with the resource ID and the marker's `tool` and `id`, counts
     `zeroray_operator_released_resources_total{kind,reason}`, and removes the finalizer, so a resource that
     another owner now holds is never deleted. The guide (#316) states that clearing the marker while its CR is
     being deleted leaves the resource live in ZeroRay. A `412` on the `DELETE` or on the Retain clear is never
     retried blindly: the operator reads the resource again and runs the marker check again before the next
     attempt. If `.status.id` is empty (the operator crashed before it recorded the ID, or the CR was created
     again after a manual escape), the operator looks the resource up with the same checked marker list as
     before a create, and deletes or clears what it finds before it removes the finalizer. For a RayGroup with
     in-cluster rays, the rays are revoked first.
   - **Manual escape.** If the operator cannot finish (Admin API unreachable, token revoked, operator
     uninstalled), a cluster administrator removes the finalizer by hand
     (`kubectl patch ... --type=merge -p '{"metadata":{"finalizers":null}}'`). The effect is that of `Retain`
     without the clear: the resource stays in ZeroRay and keeps its marker until an administrator clears it in
     the admin UI or the Admin API. Because the marker still carries the CR's `id`, a new CR with the same
     namespace, kind and name would adopt the resource (case 1 of adoption). The guide (#316) documents this
     procedure and recommends clearing the marker after a manual escape unless that re-adoption is wanted.
   - **Order.** References are resolved through the referenced CR's `.status.id`. Until it exists the reason is
     `DependencyNotReady`. Application → RayGroup and policy, and policy assignment after both exist.
   - `429` and `503` honour `Retry-After`. Errors back off per object (controller-runtime's rate limiter).

7. **Authentication and separation of duties.** The operator calls the Admin API with API tokens from Secrets
   (`Authorization: Bearer`), never with a session cookie. It uses two tokens to keep the split of section 5.9:
   - a **System Administrator** token for applications (except the policy assignment), ray groups, enrollment
     tokens and rays;
   - a **Policy Administrator** token for the policy kinds and the policy assignment.

   Either token can be left out. The kinds it serves then report `Forbidden` and are not written. The chart
   ships aggregated ClusterRoles that mirror the split for people: `zeroray-application-editor` (Application,
   RayGroup), `zeroray-policy-editor` (AccessPolicy, ClusterAccessPolicy) and `zeroray-viewer`. Inside the
   cluster, the policy author's consent of decision 3.2 (namespace scope, `allowedNamespaces`) takes the place
   of a Policy Administrator assigning each policy by hand. An application editor can assign only policies made
   usable in their namespace (owner decision 6) and publish only through ray groups of their namespace or
   external ray groups listed for it (decision 3.1). Tokens expire within 365 days. The operator reads them again
   when the Secret changes, exposes the expiry as a metric, and emits a warning Event 30 days before expiry.
   Both token Secrets live in the operator's own namespace, and the chart's RBAC lets only the operator's
   ServiceAccount read them (no Role of the operator namespace grants Secret access to anyone else).

8. **Ownership marker (contract change #311).** `admin.yaml` 1.0.0 → 1.1.0, additive (ADR-0083):
   - schema `ManagedBy` `{tool, id}`: `tool` is required and is a lowercase DNS label (`kubernetes-operator`,
     `opentofu` or another tool's own name, open set). `id` is the tool's opaque reference, at most 512
     characters;
   - optional `managed_by` on `Application`, `Policy`, `RayGroup` and their create schemas; clearable with `null`
     on their update schemas (ADR-0075 list extended);
   - **merge patch exception.** Unlike other nested objects, which merge member by member (ADR-0075 decision 3),
     a `managed_by` object in a merge patch replaces the stored marker as a whole, like arrays and the policy
     `document`. A marker is one claim; merging `{tool}` into another tool's `{tool, id}` would produce a claim
     that no tool made. The top-level conventions of `admin.yaml` list it with the members replaced as a whole.
     Every client sends the marker whole: the operator, the provider, and the admin UI (WS7, #312) when an
     administrator edits or hands over a marker;
   - exact-match filters `managed_by_tool` and `managed_by_id` on the three list operations. Filters combine
     with AND. `managed_by_id` may be used alone, but `id` values are opaque and unique only within one tool, so
     a tool sends both. Clients check every returned item anyway (decision 6);
   - a `PolicyUpdate` that changes only `managed_by` does not create a new immutable policy version. Only a
     changed `document` does, as before.

   The marker is data. The Admin API stores, returns and audits it and does not restrict writes to managed
   resources. **The admin UI shows a managed resource as managed**, naming the tool and the `id`, and allows
   edits and deletion only after an explicit warning and confirmation that the next sync of that tool will
   overwrite the change (owner decision 1 of 2026-12-18). Further kinds get the marker through
   further additive changes when they get a CRD.

9. **Coexistence with the OpenTofu provider** (amended on acceptance, 2026-12-19, to match the provider
   implementation of #320). One tool owns a resource. Both are thin clients of Admin API v1 and share its
   compatibility promise. The provider suits infrastructure as code outside the cluster, and the operator suits
   GitOps inside it. The operator never writes a resource that another tool's marker claims (decision 6).
   **Provider side** (WS1, provider repository, implemented in #320 and merged to the provider's `main`): the
   provider sets `managed_by {tool: opentofu, id: <managed_by_id>}` on the resources it creates. `managed_by_id` is one value
   per provider configuration (a provider-level attribute), because a provider cannot see the resource
   addresses of the configuration that uses it. The provider shows `managed_by` as a computed attribute and
   warns in the plan when it would change a resource whose marker names another tool, or `opentofu` with
   another configuration's `managed_by_id`. Two OpenTofu configurations that manage the same ZeroRay
   installation therefore need different `managed_by_id` values. Its coverage file was updated for `admin.yaml`
   1.1.0, and its acceptance test covers the marker on k3d.

10. **Packaging.**
    - A new chart, `deploy/helm/zeroray-operator`, installs the operator into any cluster that can reach the
      Admin API, including application clusters of the split topology (ADR-0051). The `zeroray` chart has it as
      a dependency behind `operator.enabled` (default `false`). The single-node installer leaves it off by default
      and turns it on with an installer switch (owner decision 7).
    - The CRDs are in the chart's `templates/` (not `crds/`), so `helm upgrade` updates them with the chart's
      version. They carry `helm.sh/resource-policy: keep`, so uninstalling never deletes users' custom
      resources. `crds.install: false` leaves CRD management to the cluster administrator.
    - RBAC: by default the operator watches the namespaces listed in `operator.watchNamespaces` with a Role in
      each. Cluster-wide watching is opt-in. It may read Secrets only in watched namespaces, and it may create
      only the StatefulSets, Secrets, Services and NetworkPolicies of decision 3.4. It reads Ingresses and
      IngressClasses, writes Ingress status and creates Events. Two replicas with leader election; the operator
      exposes `/healthz` and `/metrics` like every component (`api/spec/observability.md`) and logs JSON.
    - Configuration: the Admin API URL and its CA bundle (Secret or ConfigMap), the two token Secrets, the
      instance name, the default data plane URL for rays and the resync period.
    - Image `ghcr.io/zerorayhq/zeroray/operator`, built, scanned (ADR-0078) and signed (ADR-0079) like the
      other release images, cgo-free.

11. **Ingress adapter** (#308; mapping and guards as proposed there).
    - **Class.** An `IngressClass` with controller `zeroray.io/ingress-controller`, which the chart installs
      only on request. Its `parameters` point to a cluster-scoped `ZeroRayIngressParameters` (a CRD of
      `zeroray.io/v1alpha1` with no Admin API counterpart, because it configures the adapter) with:
      - `allowedNamespaces` (a namespace selector, default: none): Ingresses in other namespaces are ignored
        with an Event;
      - `defaultRayGroupRef`: a `RayGroup` (namespace and name) or an external ray group ID. The generated
        `Application` goes through the same consent check as any other: a `RayGroup` of another namespace is not
        allowed (a `rayGroupRef` names only a RayGroup of its own namespace), and an external ID must admit the
        Ingress's namespace in the operator configuration (decision 3.1), otherwise `RayGroupNotAllowed`. Setting
        the parameters is a cluster administrator's act, but it does not bypass the ray group consent;
      - `clusterAccessPolicies`: the `ClusterAccessPolicy` names that Ingresses of this class may use. Each
        policy's own `allowedNamespaces` must admit the namespace too.
    - **Mapping.** Each host rule of an Ingress becomes one `Application` CR, owned by the Ingress through an
      owner reference, so Kubernetes garbage collection removes it with the Ingress. Ingress fields map as
      follows:

      | Ingress | Application |
      | --- | --- |
      | `spec.rules[].host` | must be `<slug>.<base-domain>` (the base domain is read from `GET /settings`); the first label becomes `slug` |
      | `paths` | only `/` with path type `Prefix`, one backend per host |
      | `backend.service` | `target.host` = `<service>.<namespace>.svc.<cluster domain>`, `target.port` = the port (a named port is resolved from the Service) |
      | `zeroray.io/policy` (required) | `policyRef`: an `AccessPolicy` of the namespace, or an allowed `ClusterAccessPolicy` (`cluster/<name>`) |
      | `zeroray.io/ray-group` | `rayGroupRef`; default from the parameters |
      | `zeroray.io/backend-protocol: https` | `protocol: https` (default `http`) |
      | `zeroray.io/tls-verify` | `http.tls_verify` |
      | `zeroray.io/ca-bundle-secret` | `valuesFrom["http.ca_bundle_pem"]` |
      | `zeroray.io/name`, `zeroray.io/description` | `name` (default: the slug), `description` |
    - **Guards.** Anything else is rejected with an Event that names the rule, and nothing is created:
      - another host, a wildcard host or no host;
      - another path or path type, or several backends;
      - `defaultBackend`;
      - no policy annotation, a policy that does not exist, or a policy that is not allowed in the namespace;
      - a ray group (annotation or default) that is not allowed in the namespace;
      - a namespace that the class does not allow;
      - remote protocols (RDP, SSH, VNC, telnet), which stay `Application`-only.

      So a forgotten annotation never publishes an open application, and rule 5 of section 7.4 would deny it
      anyway. `spec.tls` is ignored with a warning Event, because the data plane terminates TLS with the
      installation's certificate. A slug that is already taken fails with the API's `409` in the generated
      Application's `Synced` condition, and an Event on the Ingress. No per-rule policy annotations exist.
    - **Ingress status.** `status.loadBalancer.ingress[].hostname` is set only when the parameters name a
      `statusHostname` (the public data plane address). The adapter never writes the application's own hostname
      there, so DNS automation does not point a name at itself.

12. **Implementation and tests.**
    - **Language and framework.** Go, in the main module (`cmd/operator`, `internal/operator`), with
      `sigs.k8s.io/controller-runtime` **v0.25.3** (Apache-2.0, released 2026-11-15; it requires the `k8s.io/*`
      modules v0.37.0, all Apache-2.0, and Go 1.26, while the module uses 1.27). It is the maintained Kubernetes
      SIG library for controllers, and a version at least two weeks old is pinned under the dependency rules.
      No controller-tools or kubebuilder markers are used, because the CRDs come from `admin.yaml` (decision 4).
      The Admin API client is the generated `api/gen/go/openapi/admin` client. The operator imports no server
      package, so it has the same boundary as the provider (ADR-0070 decision 2).
    - **Unit tests** run against the REST fake of `admin.yaml` (`internal/contracts/fakes`), which validates
      every request and response against the contract, and against envtest (a real API server and etcd, pinned
      versions) for finalizers, conditions, owner references and RBAC. Generator golden tests and the coverage
      test of decision 5 are part of `make test`.
    - **k3d job** (`End-to-end on k3d`, `deploy/ci/k3d-install.sh` with `operator.enabled`):
      1. Apply a RayGroup with one in-cluster ray, an AccessPolicy and an Application for the tour kit's echo
         target, and an Ingress for a second echo Service.
      2. Check them in the Admin API, with `managed_by` set.
      3. Run flow A through both applications.
      4. Change one application through the Admin API and wait until the operator corrects the drift.
      5. Run the guard cases (other host, other path, no policy, namespace not allowed, ray group not allowed).
      6. Run the ownership guards: an `adopt-id` annotation on an unmarked resource and on a resource marked by
         another tool or another `id` is refused with `OwnershipConflict` and the resource is unchanged; a
         resource that an administrator marked for this CR is adopted without an annotation; an unmarked
         resource listed in the operator configuration is adopted through `adopt-id`, and a listed resource
         that another tool claims is not; an external `rayGroupRef.id` that is not listed for the namespace reports
         `RayGroupNotAllowed`; a resource whose marker was handed to another tool is neither deleted nor cleared
         when its CR is deleted.
      7. Delete everything, and require that nothing is left in the API and that the in-cluster ray is revoked.
    - **Feature tour** (ADR-0061): a new area `kubernetes` (`test/e2e/tour/catalogue/kubernetes.yaml`,
      `scenarios/kubernetes/`) with operator application, in-cluster ray group, Ingress and the managed-resource
      warning in the admin UI. Each feature is added to the catalogue as an active feature when its phase
      lands, not earlier as a `status: planned` placeholder, so the feature tour release gate (NFR-QA-02,
      `--require-all-pass`) does not block releases made before v1.0. The milestone v1.0 release gate
      (specification section 11) requires the features for FR-ADM-08 and FR-ADM-09 to be active and to pass.

13. **Phased delivery.** Each phase is one or more pull requests with its own issue (milestone v1.0):

    | Phase | Issue | Owner (primary, others) | Content |
    | --- | --- | --- | --- |
    | 0 | #311 | WS0 | This ADR and the contract change of decision 8 |
    | 1 | #312 | WS1, WS3, WS7 | `managed_by` stored, filtered and audited; replaced as a whole in a merge patch, and a `PolicyUpdate` that changes only `managed_by` creates no new policy version (tests name FR-ADM-03); admin UI shows managed resources with tool and `id`, and edits and deletes them only after a warning and confirmation that the next sync overwrites the change (owner decision 1) |
    | 2 | #313 | WS1, WS0, WS12 | CRD generator and CRDs; operator core for Application, AccessPolicy, ClusterAccessPolicy, RayGroup (no in-cluster rays); chart; k3d job |
    | 3 | #314 | WS1, WS5, WS12 | RayGroup in-cluster rays with automatic enrollment, NetworkPolicy |
    | 4 | #315 | WS1, WS0, WS12 | Ingress adapter |
    | 5 | #316 | WS13, WS7 | Guide with examples and the feature tour scenarios |

14. **Specification.** On acceptance, WS0 added these as section 3.9 of the specification, with the
    milestone v1.0 release gate in section 11:
    - **FR-ADM-08:** ZeroRay applications, policies and ray groups can be managed as Kubernetes custom
      resources through an operator that uses only Admin API v1.
    - **FR-ADM-09:** An Ingress of the operator's Ingress class (decision 11) publishes a Service as a ZeroRay
      application under the guards of decision 11.

    It also added the operator's paths to section 10 (WS1: `cmd/operator/`, `internal/operator/`; WS12:
    `deploy/helm/zeroray-operator/`; WS0: `api/crd/`, `internal/contracts/crdgen/`). No pull request of phase 2
    or later (#313 onwards) merges operator, generator or chart code before the specification carries these
    section 10 paths and FR-ADM-08 and FR-ADM-09, so path ownership and requirement traceability cover it from
    the first line.

## Consequences

- One contract, three clients. The admin UI, the OpenTofu provider and the operator all use Admin API v1, and the
  CRDs cannot drift from it, because they are generated from it and the coverage test notices new resources. A
  new Admin API member appears in the CRDs with the next `make generate`.
- `admin.yaml` gains `managed_by` (1.1.0). Handlers ignore the member until #312 lands; the operator detects
  that (decision 6, `ServerUnsupported`) instead of trusting the filters. ADR-0083 makes it
  permanent within v1: it can be deprecated, never removed.
- Separation of duties inside a cluster rests on Kubernetes RBAC and on the policy author's consent rules
  (decisions 3.2, 7 and 11). A cluster administrator can grant themselves every role there. That is inherent in
  delegating to a cluster and is stated in the guide. ZeroRay's audit log still attributes every change to the
  operator's token.
- **Token custody.** One operator pod holds both the System Administrator and the Policy Administrator token.
  Someone who compromises that pod, or who can read Secrets in the operator namespace, holds both roles, so
  inside the operator the split of section 5.9 is a split of authority by kind, not of custody. The residual
  risk is accepted for v1.0 and stated in the guide: run the operator in a dedicated namespace, restrict
  Secret access there to the cluster administrator, and leave the Policy Administrator token out where
  policies are managed elsewhere (decision 7).
- **Shared enrollment Secret.** All enrollment tokens of a RayGroup are keys of one Secret in its namespace.
  Whoever can read Secrets in that namespace can enrol a ray into that group, so such readers are trusted at
  ray level for that group. Tokens live at most an hour and are consumed once, and the operator matches each
  enrolled ray to its ordinal by `used_by` and the pod's reported hostname, not by key name, and revokes any
  ray that does not match (decision 3.4). The guide says so. Likewise, whoever can edit a RayGroup's
  `spec.rays` (`image`, `dataPlaneURL`, `scheduling` such as `tolerations`, `nodeSelector` and
  `priorityClassName`) decides what runs with the group's ray identities and where, so RayGroup editors are
  trusted at ray level for that group, like readers of the enrollment Secret (amendment 10).
- The operator needs network access to the Admin API, which is reachable from the management network only
  (FR-ADM-01). A cluster that runs the operator must be on that network or reach it through an approved path.
  The guide says so.
- `go.mod` gains controller-runtime and the `k8s.io` modules. They are linked only into the operator binary.
  Their licences are recorded in the supply-chain notice (ADR-0048, ADR-0066). Dependabot updates them like any
  module. Minor updates of controller-runtime are reviewed by hand, because they track Kubernetes minor
  versions.
- Free hostnames are not supported. An Ingress for `app.customer.com` is rejected until custom hostnames exist
  (owner decision 4: out of scope for 1.0, a separate feature request later).
- `v1alpha1` means the kinds are not yet covered by a compatibility promise like ADR-0083's. The guide says so.
- Revisit when a Gateway API adapter is wanted, when custom hostnames are decided, or when the kinds are promoted
  to `v1`.

## Owner decisions

The ADR was proposed with seven open questions. The owner answered the first on 2026-12-18 and accepted the
ADR with the proposed answers to the others on 2026-12-19 (decision cards in the project thread of #272):

1. **Managed resources in the admin UI: warn, never block** (2026-12-18). The admin UI shows a resource with a
   `managed_by` marker as managed, naming the tool and the `id`, and allows edits and deletion only after an
   explicit warning and confirmation that the next sync of that tool will overwrite the change. The Admin API
   does not block writes, so an administrator can act in an incident even when the cluster is unavailable.
   Implemented in phase 1 (#312, WS7).
2. **API group `zeroray.io`.** The project owns the `zeroray.io` domain. The group is `zeroray.io/v1alpha1`,
   and annotations, labels, the finalizer and the Ingress controller name use the `zeroray.io/` prefix.
3. **Instance name: required, with a cluster suffix by default.** The operator's `<instance>` in
   `managed_by.id` is a required chart value. By default the chart appends the UID of the `kube-system`
   namespace to it, so the name stays readable in the admin UI and is still unique per cluster. The chart
   fails to render when the value is not set, and the guide warns against disabling the suffix or reusing a
   name across clusters. Uniqueness is security-relevant: two operators with the same instance name, for
   example in two clusters, produce the same `id` for CRs with the same namespace, kind and name, so each
   would adopt, rewrite and delete the other's resources. The name must therefore be unique per cluster and
   installation: the suffix separates clusters, but two operators in the same cluster still need different
   instance names. The suffix changes when a cluster is rebuilt or its custom resources are restored into a new
   cluster, so the new operator no longer finds the resources of the old one. The guide covers this case: set
   the suffix explicitly to the old value, or hand the resources over to the new instance through the marker
   (decision 6, case 1).
4. **Custom hostnames: out of scope for 1.0** (#308 gap 1). Applications keep `<slug>.<base-domain>`
   (FR-ACC-02). Custom hostnames, with per-host ACME certificates and DNS guidance, are a separate feature
   request later.
5. **Sub-policies by ID in v1.0.** Policy documents reference sub-policies by ID, taken from the referenced
   custom resource's `.status.id`. There is no `spec.documentRefs` map in v1.0; one can be added later
   (additively) if pilots ask for it.
6. **Policy assignment by application editors: accepted as proposed.** Whoever may edit an `Application` in a
   namespace may assign any policy that its author made usable there: an `AccessPolicy` of the same namespace,
   or a `ClusterAccessPolicy` whose `allowedNamespaces` admits the namespace (decisions 3.2 and 7). The policy
   author's consent takes the place of a Policy Administrator assigning each policy by hand.
7. **Single-node installer: operator off by default**, with an installer switch that turns it on.

## Amendments 2026-12-19

Recorded with the CRD generator (#313, phase 2), after review. They settle details that the decisions above
leave open; none changes a decision.

1. **Go package.** The Go types of the custom resources are generated into `api/gen/go/crd/v1alpha1` (import
   path `github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1`, package `v1alpha1`), next to the other
   generated Go code (ADR-0007). The package also holds the per-resource tables that the operator needs
   (`<Resource>APIDefaults`, `<Resource>ClearableMembers`, `<Resource>ValuesFromPaths`,
   `<Resource>SecretValuesFromPaths`) and the names of decision 6 (`wellknown.go`).
2. **`policyRef`** is an object `{kind, name}`. `kind` is `AccessPolicy` (the CRD default) or
   `ClusterAccessPolicy`; `name` is the custom resource's name. The Ingress annotation `zeroray.io/policy` of
   decision 11 maps to it: `<name>` becomes `{kind: AccessPolicy, name: <name>}` (a policy of the Ingress's
   namespace) and `cluster/<name>` becomes `{kind: ClusterAccessPolicy, name: <name>}`. Kubernetes names
   cannot contain `/`, so the two forms never overlap.
3. **`valuesFrom` keys** are restricted by the CEL rule `self.all(k, k in [<paths>])` on the map, not by an
   `enum`: a structural schema cannot put an enum on map keys. The paths are generated (decision 4). The parent
   object of a write-only path must be in the spec (for example `spec.remote.credentials` for
   `remote.credentials.password`), and cluster-scoped kinds have no `valuesFrom`, because they have no
   namespace to read a Secret from. Write-only members inside arrays or maps are refused by the generator.
4. **RayGroup `name` is operator-defaulted** like the policy kinds (decision 3.2): absent, it is
   `<namespace>/<name>` of the custom resource. Ray group names are unique across the installation
   (case-insensitive), so a plain `<name>` default would collide between two namespaces.
5. **Defaulted names longer than 100 characters** (the API's `maxLength` for policy and ray group names) are not
   truncated, because a truncated name could collide. The operator writes nothing and sets `Synced=False`,
   reason `InvalidSpec` (added to the reasons of decision 6), with a message that asks for an explicit
   `spec.name`.
6. **Name squatting.** Policy and ray group names are unique across the installation, so an explicit
   `spec.name` can take the name that another custom resource's default would produce, for example
   `team-b/web` set in namespace `team-a`. The other custom resource then fails with `ApiError` (a conflict),
   and nothing is overwritten, because the operator adopts only resources marked for that custom resource
   (decision 6). To keep such failures local, the operator refuses, with `Synced=False`, reason `InvalidSpec`
   and nothing written:
   - any explicit `spec.name` that contains `/` and whose part before the first `/`, compared
     case-insensitively (the API compares these names case-insensitively), is not the custom resource's own
     namespace. A cluster-scoped kind (ClusterAccessPolicy) has no namespace, so every explicit name with a
     `/` is refused there;
   - on namespaced kinds (AccessPolicy, RayGroup), every explicit `spec.name` without a `/`: such a name
     could take the default name of a ClusterAccessPolicy. An explicit name on a namespaced kind must
     therefore start with `<own-namespace>/` (case-insensitive).

   The guide (#316) recommends leaving `name` to the default.
7. **Immutable members.** A spec member that the update schema lacks (today a policy's `kind`) is immutable in
   the CRD too (CEL `self == oldSelf`), so a change is refused at admission instead of failing in the
   reconciler.
8. **Inline secrets.** A write-only member written inline in the spec is pruned by the API server before CEL
   rules run, so no CEL rule can reject it; strict field validation in `kubectl` rejects it as an unknown field.
   With client-side `kubectl apply` and validation turned off, the inline value still lands in the
   `kubectl.kubernetes.io/last-applied-configuration` annotation. The guide (#316) warns against it. An object
   whose declared members are all write-only (or excluded) stays an object without properties and is pruned to
   `{}`; it does not keep unknown fields, so nothing set inline in it is stored. Write-only members must be
   strings, because their values come from Secret keys.
9. **Operator details** settled with the operator core (#313, WS1):
   1. **No `policyRef`, and withdrawn consent.** The declared state is authoritative for the assignment of an
      application this operator manages. Without `policyRef` the operator clears the assignment (with the
      Policy Administrator token, `If-Match` and the ownership check of decision 6), so the application is
      denied (section 7.4 rule 5) and reports `Ready=False`, reason `NoPolicy`. When a referenced policy is no
      longer allowed in the application's namespace (a ClusterAccessPolicy's `allowedNamespaces` or the
      namespace's labels change), the operator likewise clears the assignment and reports `PolicyNotAllowed`:
      consent can be withdrawn. Without the Policy Administrator token it cannot clear and reports
      `Forbidden`. This narrows decision 6's "nothing is written" for `PolicyNotAllowed` to the policy itself.
      The clear on withdrawal (here and in item 1b) applies only to an application that carries this custom
      resource's `managed_by` marker; an unmarked application with the CR's `.status.id` keeps its
      assignment, because the withdrawal path restores no marker, and the condition message says so (#327).
   1b. **Withdrawn ray group consent.** When the operator configuration no longer lists an external ray group
      ID, or its entry no longer admits the application's namespace (decision 3.1), the operator likewise
      clears the assignment of the existing application and reports `RayGroupNotAllowed`; nothing else is
      written, so the application is denied instead of staying live on that ray group. The ray group consent
      is checked before the policy, so the clear does not wait for the policy to resolve. This narrows
      decision 3.1's "nothing is written" to the policy assignment (#327).
   1a. **Status is operator-only.** The operator trusts `.status.id` of its own custom resources, so only the
      operator's service account may write the `status` subresource of `zeroray.io` kinds; the chart grants
      `*/status` to no user role, and the guide says so. As defence in depth, before using a referenced
      policy's or ray group's `.status.id` the operator reads that object and requires its `managed_by` to be
      the referenced custom resource's marker; an external ray group ID is checked against the allowlist.
   2. **Condition reasons besides those of decision 6.** A true `Synced` has reason `Synced`. `Ready` has
      reason `Ready` when true, otherwise `NotSynced` (`Synced` is not true), `Disabled` (a disabled policy
      kind), `NoPolicy` (item 1) or `DependencyNotReady` (a referenced ray group or policy is not ready). The
      names are constants in the Go package of item 1 (`wellknown.go`).
   3. **Instance suffix.** The operator, not the chart, completes its instance name: the configuration
      `operator.instance_suffix` is `kube-system-uid` (the default: `-<UID of the kube-system namespace>` is
      appended), `none` (nothing is appended) or an explicit DNS label (appended as `-<suffix>`, for example
      the old UID after a cluster rebuild; owner decision 3).
   4. **`adopt-id` on a managed object.** An `adopt-id` annotation that names an ID other than the existing
      `.status.id` sets `Synced=False`, reason `OwnershipConflict`, and nothing is written.
   5. **Token rotation.** The operator reads its API token Secrets again every 30 seconds (configurable) with
      `get`; it has no `list` or `watch` permission on Secrets in its own namespace.
   6. **Metrics.** `zeroray_operator_reconciles_total{kind,result}`,
      `zeroray_operator_drift_corrections_total{kind}`,
      `zeroray_operator_released_resources_total{kind,reason}` and
      `zeroray_operator_api_token_expiry_timestamp_seconds{role}`, documented in `api/spec/observability.md`
      section 3.5.
   7. **Events of cluster-scoped objects.** Events about a ClusterAccessPolicy are recorded in the `default`
      namespace, because a cluster-scoped object has no namespace of its own.
10. **In-cluster rays** settled with phase 3 (#314, WS1, WS0, WS12). They detail decision 3.4; item 10.3 empties a
    used token's key instead of removing it, and item 10.4 reads the NetworkPolicy's namespaces.
    1. **Spec.** `spec.rays` has `replicas` (required, 0 to 64), `image`, `imagePullPolicy`,
       `imagePullSecrets`, `dataPlaneURL` (`https://host[:port]`, no path), `dataPlaneCA.configMapKeyRef` (a CA
       bundle the rays trust for the data plane, mounted as `ZERORAY_RAY_SERVER_CA_FILE`), `resources`,
       `storage` (`size`, default 64Mi, and `storageClassName`) and `scheduling` (`nodeSelector`,
       `tolerations`, `affinity`, `priorityClassName`). The generator renders it from builtin types
       (`operator_members` in `coverage.yaml`); `status.rays` (`operator_status_members`) is a list keyed by
       `ordinal` with `pod`, `rayID`, `state`, `tokenID`, `tokenExpiresAt` and `volumeUID`. The image and the
       data plane URL default to the operator configuration (`operator.rays`); without either the RayGroup
       reports `InvalidSpec`. `storage` cannot change while the StatefulSet exists (`InvalidSpec`), because a
       StatefulSet's volume claim templates are immutable. A RayGroup name longer than 48 characters is refused
       with `InvalidSpec` when rays are wanted, so that pod and claim names stay within their limits.
    2. **Objects.** The StatefulSet `<name>-ray` (parallel pod management, `serviceName` `<name>-ray`), its
       headless Service `<name>-ray` (`clusterIP: None`, no ports; the API documents `serviceName` as the
       Service that must govern the set, so the operator provides one rather than rely on an empty name), the
       Secret `<name>-ray-enrollment` and the NetworkPolicy `<name>-ray` carry a controller owner reference to
       the RayGroup, so Kubernetes deletes them with it. An object of that name that the RayGroup does not own
       is never touched: `OwnershipConflict`, checked for the StatefulSet, the Service, the NetworkPolicy and
       the Secret before any token is issued. Volume claims follow the StatefulSet's retention policy
       `Delete`. With no rays wanted the StatefulSet is deleted with foreground propagation, and the
       NetworkPolicy and the Service only once it is gone, so with `replicas: 0` no ray pod runs without its
       egress limits. Deleting the RayGroup gives no such guarantee: garbage collection may remove the
       NetworkPolicy before the pods stop; their rays are revoked before the ray group is deleted (#327).
    3. **Token delivery.** A used token's key is emptied, not removed: the ray reads its token through
       `ZERORAY_ENROLLMENT_TOKEN_FILE`, and a missing file is a configuration error at every start, while an
       empty file means no token. A pod without an identity and without a token exits with the ray's existing
       "not enrolled and no enrollment token" error and is restarted, so the ray image needs no change. A
       lost identity volume is detected by the claim's UID (`volumeUID`), not by asking the pod. After a crash
       between issuing a token and recording it, an active ray token of the group whose description is the
       operator's for this RayGroup object (`kubernetes-operator: in-cluster ray <namespace>/<pod> (RayGroup
       <uid>)`), that no ordinal records and that is older than two minutes is deleted; while the RayGroup is
       being deleted, every such token is deleted regardless of its age. A used token that no
       ordinal records and whose ray is live is matched like a recorded one, also when the ordinal records a
       newer token (the status write was lost, or the token was used as it expired): a matching ray is
       accepted and the newer token deleted. When the recorded token was used by another live ray as well,
       the identity of the token with the later `created_at` is kept, because a pod holds only the identity
       it enrolled last, and the other ray is revoked and deleted. A live ray that enrolled with such a token
       for an ordinal that must not run is revoked and deleted, on scale-down and before deletion, so no ray
       outlives its ordinal; so is one for a running ordinal that has already accepted another ray, so no
       ordinal keeps a second, unmanaged identity. Every such retirement emits a `RayRevoked` Event (#327). A
       token that the Secret no longer holds is deleted and replaced.
    4. **NetworkPolicy.** Decision 3.4 names "the namespaces that publish applications through the group".
       A RayGroup can only be referenced by Applications of its own namespace (`rayGroupRef.name`), so the
       policy allows egress to DNS (UDP and TCP, by default the `kube-dns` pods), to the data plane (TCP, the
       ports and peers of `operator.rays.network_policy.data_plane`) and to every pod of the RayGroup's own
       namespace, and no ingress. Targets elsewhere need an additional NetworkPolicy from the cluster
       administrator (policies are additive). `operator.rays.network_policy.enabled: false` leaves the
       NetworkPolicy out.
    5. **Readiness and polling.** `Ready` is false with reason `NoRayOnline` while rays are wanted and none is
       online. While a wanted ray is not online the operator checks the group again every
       `operator.rays.poll_interval` (default 10s), because enrollment and tunnel state change in ZeroRay, not
       in Kubernetes; with every ray online it checks every 5 minutes (at most the resync period), so a ray
       that goes offline shows in `status.rays`. Events: `RayEnrolled`, `RayRejected` (warning, decision 3.4's mismatch) and
       `RayRevoked`; none names a token.
    6. **Deletion.** Before a RayGroup with in-cluster rays is deleted or released, its rays are revoked and
       deleted and its tokens removed, also with the deletion policy `Retain` and when the ray group was
       handed to another owner, because the pods go away with the custom resource either way.
    7. **Permissions.** The chart's per-namespace Role adds `statefulsets`, `services` and `networkpolicies`
       (get, list, watch, create, update, delete), `secrets` (create, update, delete), `persistentvolumeclaims`
       (get) and `raygroups/finalizers` (update, for the owner references). The operator's own namespace gets
       none of them unless it is also a watched namespace. The chart value `rays.enabled=false` (operator
       `operator.rays.enabled: false`) leaves all of them out; the operator then neither watches nor writes
       these objects, and a RayGroup with `spec.rays` reports `InvalidSpec`.
11. **Ingress adapter** settled with phase 4 (#315, WS0, WS1, WS12). They detail decision 11; none widens its
    guards.
    1. **The parameters kind.** `ZeroRayIngressParameters` is generated like the other kinds, from builtin
       types (`adapter_kinds` in `coverage.yaml`), but has no status, no `Synced`/`Ready` conditions and no
       Admin API version annotation, because it configures the adapter and has no Admin API counterpart.
       `defaultRayGroupRef` is `{namespace, name}` or `{id}`; `namespace` is optional and means the Ingress's
       namespace when absent, so one parameters object serves every admitted namespace with a RayGroup of the
       same name. `statusHostname` is a DNS name. The chart creates the `IngressClass` (`ingress.enabled`,
       never the cluster's default class) but not the parameters object, because a chart cannot create a
       custom resource of a CRD that it installs in the same release; until the cluster administrator
       creates it, every Ingress of the class is rejected with `RejectedParameters`.
    2. **The whole Ingress is the unit.** Every rule is checked before anything is written. One violation
       rejects the Ingress as a whole, its previously generated Applications are deleted (so a guard that
       starts failing, such as withdrawn namespace consent, unpublishes) and its status address is cleared.
       An Ingress that leaves the class (another `ingressClassName`, or none) loses its generated
       Applications without an Event, because another controller now owns it. Each rejection is one Warning
       Event whose reason names the guard (`RejectedParameters`, `RejectedNamespace`, `RejectedHost`,
       `RejectedPath`, `RejectedBackend`, `RejectedPolicy`, `RejectedRayGroup`, `RejectedProtocol`,
       `RejectedAnnotation`, `RejectedConflict`) and whose note starts with `Rule <rule>:`. An Ingress rejected
       with `RejectedConflict` is checked again after 30 seconds, because removing the other Application
       raises no event for the Ingress. Other Events: `Published`, `ApplicationRemoved`, `TLSIgnored` (once
       per generation of the Ingress), `ServicePortUnresolved` and `ApplicationNotSynced` (the generated
       Application's `Synced` condition is `False`, for example the API's `409` for a slug that is taken; once
       per new reason and message).
    3. **Generated Applications.** Each is named `<ingress>-<slug>` (shortened with a hash suffix when longer
       than 253 characters), labelled `zeroray.io/ingress: <ingress>` and carries a controller owner reference
       to the Ingress with `blockOwnerDeletion` (the chart grants `ingresses/finalizers` update for it). An
       Application of that name that the Ingress does not control is never touched (`RejectedConflict`).
       The Application reconciler publishes it like any other (marker, consent checks, conditions); the
       adapter only keeps its spec and labels in line with the Ingress. `zeroray.io/name` and
       `zeroray.io/description` apply to every rule of the Ingress.
    4. **Annotations.** `zeroray.io/policy` is `<AccessPolicy>` or `cluster/<ClusterAccessPolicy>`; the policy
       must exist and be of kind `policy`, and a cluster policy must be listed in `clusterAccessPolicies` and
       admit the namespace. `zeroray.io/ray-group` is `<RayGroup>` of the Ingress's namespace or
       `external/<ray group ID>`, which the operator configuration must admit for the namespace (decision 3.1);
       the adapter does not require the RayGroup to exist, the generated Application reports it like any
       other reference. `zeroray.io/backend-protocol` is `http` or `https`; anything else, including the
       remote protocols, is `RejectedProtocol`. `zeroray.io/tls-verify` is `true` or `false`.
       `zeroray.io/ca-bundle-secret` is `<secret>[/<key>]` (key default `ca.crt`) in the Ingress's namespace.
    5. **Ports and hosts.** Every guard runs over every rule before any named Service port is resolved. A
       named port that cannot be resolved yet (no Service, no such port) affects only its own rule, with a
       `ServicePortUnresolved` warning and a retry: if the rule's generated Application exists, it keeps its
       current `target.port` and gets the rest of the spec (policy, ray group, protocol, annotations); its
       target host changes only when the backend Service is the same, so a new Service is never published on
       the old Service's port number (the whole old target stays until the new port resolves); otherwise the rule is not published until the port resolves. The other rules are applied as
       usual, and Applications of rules that the Ingress no longer has are deleted, so a Service that is
       created after its Ingress does not unpublish anything and an unresolved port never keeps a removed
       host published. The base domain is read with `GET /settings` (System Administrator token, Policy
       Administrator token as fallback) and reused for one minute; host and slug comparisons are
       case-insensitive. Two rules with the same host are `RejectedBackend`.
    6. **Status.** `status.loadBalancer.ingress[0].hostname` is `statusHostname` while the Ingress is
       accepted and publishes at least one rule, and empty otherwise. When an Ingress leaves the class or its IngressClass is deleted, the
       adapter removes the status entries that equal the `statusHostname` of any `ZeroRayIngressParameters`
       and leaves other entries alone.
    7. **Configuration and permissions.** The adapter runs only with `operator.ingress.enabled` (chart value
       `ingress.enabled`); `operator.ingress.cluster_domain` (default `cluster.local`) forms the targets. The
       chart then adds, per watched namespace, `ingresses` (get, list, watch), `ingresses/status` (get, update,
       patch), `ingresses/finalizers` (update), `applications` (create, delete) and `services` (get, list,
       watch), and cluster-wide `ingressclasses` and `zerorayingressparameters` (get, list, watch).
    8. **Known limits.** Generated names can collide between Ingresses of one namespace (`a` with slug `b-c`
       and `a-b` with slug `c` both give `a-b-c`); the second is `RejectedConflict`. Whoever can edit Ingresses
       in a namespace can point `zeroray.io/ca-bundle-secret` at any Secret there, so Ingress editors are
       trusted with that namespace's Secrets for this purpose. `kubectl delete ingress --cascade=orphan` leaves
       the generated Applications, and with them the applications in ZeroRay, published.
