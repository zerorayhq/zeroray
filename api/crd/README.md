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
  members the update schema clears with `null`.
- **Write-only members** are not in the spec. Their values come from `spec.valuesFrom`, a map from the
  member's path in the create body to a `secretKeyRef` or `configMapKeyRef`. CEL rules allow only the generated
  paths, allow only `secretKeyRef` for write-only members, and forbid setting a member both in the spec and in
  `valuesFrom`.
- **ID references** are replaced: `ray_group_id` by `rayGroupRef` (`name` of a RayGroup in the namespace or
  `id` of an external ray group, exactly one). `policyRef` (`kind` `AccessPolicy`, the default, or
  `ClusterAccessPolicy`, and `name`) stands for `PUT /applications/{id}/policy`. `managed_by` is not in the
  spec; the operator sets it.
- **Policy kinds.** `name` is optional (the operator uses `<namespace>/<name>` or `<name>`), and `document` keeps
  unknown members (`x-kubernetes-preserve-unknown-fields`); the API validates it against
  `zeroray.policy/v1`.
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
- `TestCoverage` and `TestCoverageDetectsGaps` are the coverage check of ADR-0085 decision 5.
- `TestGoldenRules`, `TestGeneratorRejects` and `TestGeneratedFilesAreCurrent` cover the generator.
