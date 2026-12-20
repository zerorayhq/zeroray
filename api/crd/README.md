# Kubernetes custom resources (`zeroray.io/v1alpha1`)

The CustomResourceDefinitions of the ZeroRay operator ([ADR-0085](../../docs/adr/0085-kubernetes-operator-and-ingress-adapter.md),
FR-ADM-08). They are generated from the Admin API contract [`../openapi/admin.yaml`](../openapi/admin.yaml) by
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
| `examples/` | One or more example custom resources per kind |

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
- **Status** has `id`, `etag`, `observedGeneration`, `lastSyncTime`, `conditions` (`Synced`, `Ready`),
  `valuesFromVersions` where the kind has `valuesFrom`, and the read-only API members listed per kind in
  `coverage.yaml`. The status subresource is on.

## Tests

`go test ./internal/contracts/crdgen` (part of `make test`):

- `TestCRDsPassAPIServerValidation` runs the API server's own CRD validation
  (`k8s.io/apiextensions-apiserver`): structural schema, extensions, CEL compilation and cost.
- `TestExamplesAreAdmitted` prunes, defaults and validates every example as the API server does, decodes it
  strictly into the Go types and validates policy documents against `../schema/policy.json`.
- `TestSchemaRules` checks the operator members and the copied constraints with accepted and rejected objects.
- `TestCoverage` and `TestCoverageDetectsGaps` are the coverage check of ADR-0085 decision 5. They also check
  that `update_schema` is the PATCH body and `read_schema` the GET response, and walk nullable objects, array
  items and map values.
- `TestDeepCopyIsIndependentForAllKinds`, `TestJSONRoundTripForAllKinds` and `TestExplicitNullIsAbsent` fill
  every member of every kind by reflection.
- `TestGoldenRules`, `TestGeneratorRejects` and `TestGeneratedFilesAreCurrent` cover the generator.
