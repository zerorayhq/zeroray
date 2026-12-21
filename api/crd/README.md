# Kubernetes custom resources (`zeroray.io/v1alpha1`)

The CustomResourceDefinitions of the ZeroRay operator ([ADR-0085](../../docs/adr/0085-kubernetes-operator-and-ingress-adapter.md),
FR-ADM-08, FR-ADM-09). They are generated from the Admin API contract [`../openapi/admin.yaml`](../openapi/admin.yaml) by
[`internal/contracts/crdgen`](../../internal/contracts/crdgen) when you run `make generate`; do not edit the
`zeroray.io_*.yaml` files. `make check-generated` fails when they are stale. Owned by WS0 (`contracts-architect`);
changes follow [CONTRACTS.md](../../CONTRACTS.md).

| File | Content |
| --- | --- |
| `coverage.yaml` | Generator input and coverage account: the kinds, the Admin API resource and schemas of each, and every mutable Admin API resource without a kind with the reason (ADR-0085 decision 5) |
| `zeroray.io_applications.yaml` | `Application` (namespaced) → `applications` |
| `zeroray.io_accesspolicies.yaml` | `AccessPolicy` (namespaced) → `policies` |
| `zeroray.io_clusteraccesspolicies.yaml` | `ClusterAccessPolicy` (cluster-scoped) → `policies` |
| `zeroray.io_raygroups.yaml` | `RayGroup` (namespaced) → `ray-groups` |
| `zeroray.io_zerorayingressparameters.yaml` | `ZeroRayIngressParameters` (cluster-scoped): parameters of the Ingress adapter's IngressClass, no Admin API resource (ADR-0085 decision 11) |
| `examples/` | One or more example custom resources per kind; a complete, tested set for one namespace is in [`deploy/kubernetes/operator/`](../../deploy/kubernetes/operator/README.md), explained in the [Kubernetes operator guide](../../docs/manuals/kubernetes-operator.md) |

The Go types are generated into [`../gen/go/crd/v1alpha1`](../gen/go/crd/v1alpha1) (package `v1alpha1`, import
path `github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1`), next to the other generated Go code (ADR-0007).
`api.CRDs` embeds the manifests.

## Conversion rules

ADR-0085 decision 4, covered by the golden test `TestGoldenRules`:

- **Spec** is the `<Resource>Create` schema with `$ref`s inlined, as a structural OpenAPI v3.0 schema:
  `type: [T, 'null']` and a `oneOf` with `null` become `nullable: true`, `const` becomes a one-value `enum`,
  constraints and descriptions are copied, `additionalProperties: false` is dropped. Keywords the rules do not
  cover make the generator fail.
- **Names.** API members keep their `snake_case` names. Members the operator resolves are `camelCase`:
  `rayGroupRef`, `policyRef`, `allowedNamespaces` and `valuesFrom`.
- **Defaults** are not copied: an absent member means the API's default. The generated
  `<Resource>APIDefaults` tables hold them for drift correction, and `<Resource>ClearableMembers` lists the
  members the update schema clears with `null`, also inside nullable objects. A nested default or clear applies
  only when its parent object is present in the spec.
- **Write-only members** are not in the spec, whether `writeOnly` is on the member, on its `$ref` target or
  on the non-null alternative of a nullable `oneOf`. Their values come from `spec.valuesFrom`, a map from the
  member's path in the create body to a `secretKeyRef` or `configMapKeyRef`. CEL rules allow only the generated
  paths (`self.all(k, k in [...])`), allow only `secretKeyRef` for write-only members, forbid setting a member
  both in the spec and in `valuesFrom`, and require the parent object of a write-only path in the spec (for
  example `spec.remote.credentials` for `remote.credentials.password`). The generator refuses a write-only
  schema anywhere else: array items, map values, members of array items or map values (no `valuesFrom` path
  addresses them), required members, members of a `preserve_unknown` object, and every `values_from` or
  write-only member of a cluster-scoped kind (no namespace to read a Secret from).
- **Inline secrets.** A write-only member written inline in the spec is not in the schema, so the API server
  prunes it before it stores the object or runs CEL rules; a CEL rule cannot see it, so none is generated.
  `kubectl` (strict field validation, the default since 1.27) rejects such an object as an unknown field. With
  `--validate=false` or `warn` it is pruned, but client-side `kubectl apply` still copies the whole manifest,
  secret included, into the `kubectl.kubernetes.io/last-applied-configuration` annotation. The operator guide
  (#316) must say: never put a secret inline, always use `valuesFrom`.
- **Immutable members.** A spec member that the update schema lacks (for example a policy's `kind`) gets the
  transition rule `self == oldSelf`; an optional one also may not be added or removed later. Members of
  arrays are not covered: a merge patch replaces an array as a whole. A rule on a nested member holds only
  while its parent object is present in both the old and the new object: removing the parent in one update
  and adding it back with a different value in the next is admitted by the CRD, and the API decides whether
  it accepts the change.
- **Nullable members with a default** are refused: a Go pointer cannot tell an explicit `null` (clear) from an
  absent member (the default), so the two must mean the same.
- **`deprecated: true`** is kept as "Deprecated." at the end of the description.
- **ID references** are replaced: `ray_group_id` by `rayGroupRef` (`name` of a RayGroup in the namespace or
  `id` of an external ray group, exactly one). `policyRef` (`kind` `AccessPolicy`, the default, or
  `ClusterAccessPolicy`, and `name`) stands for `PUT /applications/{id}/policy`. `managed_by` is not in the
  spec; the operator sets it.
- **Operator-defaulted names.** `name` is optional for the policy kinds and RayGroup: the operator uses `<namespace>/<name>`
  (namespaced kinds) or `<name>` (ClusterAccessPolicy), because policy and ray group names are unique across
  the installation. A default longer than 100 characters is not truncated; the operator reports
  `Synced=False`, reason `InvalidSpec`.
- **Policy kinds.** `document` keeps unknown members (`x-kubernetes-preserve-unknown-fields`); the API validates
  it against `zeroray.policy/v1`.
- **Operator members** are not API members: `operator_members` and `operator_status_members` in `coverage.yaml`
  add builtin schemas (`internal/contracts/crdgen/builtin.go`) that the operator itself acts on, today
  `spec.rays` and `status.rays` of RayGroup (in-cluster rays, ADR-0085 decision 3.4 and amendment 10). Their Go
  types may use Kubernetes types (`corev1.ResourceRequirements`, `corev1.Toleration`, `corev1.Affinity`,
  `resource.Quantity`).
- **Adapter kinds** (`adapter_kinds` in `coverage.yaml`) have no Admin API counterpart: they configure a front
  door of the operator, today `ZeroRayIngressParameters` of the Ingress adapter. Their spec is a builtin shape,
  they have no status, no status subresource, no `Synced`/`Ready` columns and no `zeroray.io/admin-api-version`
  annotation, and the coverage account does not list them.
- **Status** has `id`, `etag`, `observedGeneration`, `lastSyncTime`, `conditions` (`Synced`, `Ready`),
  `valuesFromVersions` where the kind has `valuesFrom`, and the read-only API members listed per kind in
  `coverage.yaml`. The status subresource is on.

## Ingress adapter

An `Ingress` (`networking.k8s.io/v1`) whose `ingressClassName` names an `IngressClass` with
`spec.controller: zeroray.io/ingress-controller` is published as ZeroRay applications (ADR-0085 decision 11,
FR-ADM-09): the operator creates one `Application` per host rule, controlled by the Ingress (owner reference),
and the Application reconciler does the Admin API work. The `IngressClass` names its parameters:

```yaml
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata: {name: zeroray}
spec:
  controller: zeroray.io/ingress-controller
  parameters: {apiGroup: zeroray.io, kind: ZeroRayIngressParameters, name: zeroray, scope: Cluster}
```

`ZeroRayIngressParameters` (example `examples/zerorayingressparameters.yaml`):

| Member | Meaning |
| --- | --- |
| `allowedNamespaces` | Namespace selector of the Ingresses that may publish. Absent admits no namespace, `{}` every namespace. |
| `defaultRayGroupRef` | Ray group of Ingresses without `zeroray.io/ray-group`: `name` (and optionally `namespace`) of a RayGroup, which only Ingresses of the RayGroup's own namespace can use, or `id` of an external ray group, which the operator configuration must admit for the Ingress's namespace. |
| `clusterAccessPolicies` | ClusterAccessPolicy names that Ingresses of the class may use as `cluster/<name>`; each policy's own `allowedNamespaces` must admit the namespace too. |
| `statusHostname` | Written to `status.loadBalancer.ingress[].hostname` of accepted Ingresses (normally the data plane's public address). Absent: the status stays empty. Never the application's own host name. |

### Mapping

| Ingress | Application |
| --- | --- |
| `spec.rules[].host` | Must be `<slug>.<base-domain>` (`base_domain` of `GET /settings`); `slug` is the first label. One Application per rule, named `<ingress>-<slug>` and labelled `zeroray.io/ingress: <ingress>`. |
| `paths` | Exactly one path `/` with `pathType` `Prefix` (every path of the host, because ZeroRay routes per host name). |
| `backend.service` | `target.host` `<service>.<namespace>.svc.<cluster domain>`, `target.port` the port number, or a named port resolved from the Service's `spec.ports[].name`. |
| `zeroray.io/policy` (required) | `policyRef`: `<name>` is an AccessPolicy of the Ingress's namespace, `cluster/<name>` a ClusterAccessPolicy listed in the parameters that admits the namespace. The policy must exist. |
| `zeroray.io/ray-group` | `rayGroupRef`: `<name>` is a RayGroup of the Ingress's namespace, `external/<id>` an external ray group that the operator configuration admits for the namespace. Absent: `defaultRayGroupRef`. |
| `zeroray.io/backend-protocol` | `protocol`: `http` (default) or `https`. Remote protocols (`rdp`, `ssh`, `vnc`, `telnet`) are rejected; they stay `Application`-only. |
| `zeroray.io/tls-verify` | `http.tls_verify`: `true` or `false`. |
| `zeroray.io/ca-bundle-secret` | `valuesFrom["http.ca_bundle_pem"]`: `<secret>` (key `ca.crt`) or `<secret>/<key>`, a Secret of the Ingress's namespace. |
| `zeroray.io/name` | `name` (the portal tile); absent: the slug. |
| `zeroray.io/description` | `description`. |
| `spec.tls` | Ignored with a warning Event `TLSIgnored`: the data plane terminates TLS with the installation's certificate. |

### Guards

The Ingress is checked as a whole. Any violation rejects it: a warning Event on the Ingress whose reason names
the rule, nothing is created or changed, and Applications the Ingress generated before are deleted (with them
the applications in ZeroRay).

| Event reason | Rule |
| --- | --- |
| `RejectedParameters` | The IngressClass has no valid `parameters` naming an existing `ZeroRayIngressParameters`. |
| `RejectedNamespace` | The parameters' `allowedNamespaces` do not admit the Ingress's namespace. |
| `RejectedHost` | A rule without host, a wildcard host, a host other than `<slug>.<base-domain>`, a slug that is not a DNS label, or no rule at all. |
| `RejectedPath` | No path, several paths, a path other than `/`, or path type `Exact`. |
| `RejectedBackend` | `spec.defaultBackend`, a resource backend, or two rules for one host. |
| `RejectedPolicy` | No `zeroray.io/policy`, a policy that does not exist, a ClusterAccessPolicy that the parameters do not list or that does not admit the namespace. |
| `RejectedRayGroup` | No ray group (annotation or default), a RayGroup of another namespace, or an external ray group that the operator configuration does not admit for the namespace. |
| `RejectedProtocol` | `zeroray.io/backend-protocol` other than `http` or `https`. |
| `RejectedAnnotation` | `zeroray.io/tls-verify` not `true` or `false`, a malformed `zeroray.io/ca-bundle-secret`, or a generated Application that the API server refuses (for example a `zeroray.io/name` that is too long). |
| `RejectedConflict` | An Application of the generated name exists and is not controlled by this Ingress (it is left alone; checked again every 30 seconds). Generated names can collide between Ingresses of one namespace: `a` with host `b-c.<base>` and `a-b` with host `c.<base>` both generate `a-b-c`. |

Other Events on the Ingress: `Published` (Applications created or changed), `ApplicationRemoved`,
`TLSIgnored` (once per generation of the Ingress), `ServicePortUnresolved` (a named port whose Service or
port is missing: that rule's Application keeps its current target (Service and port), or is not created yet, until it resolves;
every other rule and change is applied, and removed hosts are unpublished), and
`ApplicationNotSynced` (a generated Application reports `Synced=False`, for example a slug that is already
taken, with the API's `409`). The Application reconciler checks the policy and ray group consent again
(ADR-0085 decisions 3.1 and 3.2).

Notes:

- `zeroray.io/ca-bundle-secret` can name any Secret of the Ingress's namespace, and the operator reads it, so
  whoever may edit Ingresses in a namespace may use that namespace's Secrets as CA bundles.
- `kubectl delete ingress --cascade=orphan` keeps the generated Applications (label
  `zeroray.io/ingress=<ingress>`), so their applications stay published until they are deleted too.
- An Ingress that leaves the class, or whose IngressClass is deleted, loses its generated Applications and
  the status address that the adapter wrote.

## Tests

`go test ./internal/contracts/crdgen` (part of `make test`):

- `TestCRDsPassAPIServerValidation` runs the API server's own CRD validation
  (`k8s.io/apiextensions-apiserver`): structural schema, extensions, CEL compilation and cost.
- `TestExamplesAreAdmitted` prunes, defaults and validates every example as the API server does, decodes it
  strictly into the Go types and validates policy documents against `../schema/policy.json`.
- `TestIngressParametersSchemaRules` checks `ZeroRayIngressParameters` the same way.
- `TestSchemaRules` checks the operator members and the copied constraints with accepted and rejected objects.
- `TestCoverage` and `TestCoverageDetectsGaps` are the coverage check of ADR-0085 decision 5. They also check
  that `update_schema` is the PATCH body and `read_schema` the GET response, and walk nullable objects, array
  items and map values.
- `TestDeepCopyIsIndependentForAllKinds`, `TestJSONRoundTripForAllKinds` and `TestExplicitNullIsAbsent` fill
  every member of every kind by reflection.
- `TestGoldenRules`, `TestGeneratorRejects` and `TestGeneratedFilesAreCurrent` cover the generator.
