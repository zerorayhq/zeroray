// Package crdgen generates the Kubernetes CustomResourceDefinitions of the
// ZeroRay operator (group zeroray.io, version v1alpha1) and their Go types
// from the Admin API contract api/openapi/admin.yaml (IF-1), as ADR-0085
// decisions 3 to 5 state (FR-ADM-08).
//
// The input is api/crd/coverage.yaml, which names the kinds, the Admin API
// resource and schemas of each, and the mutable resources that have no kind
// with a reason. The outputs are:
//
//   - api/crd/zeroray.io_<plural>.yaml: one CRD manifest per kind;
//   - api/gen/go/crd/v1alpha1/*.gen.go: the Go types of the custom resources,
//     their deep-copy functions (no controller-tools, ADR-0085 decision 12),
//     the scheme registration and per-kind tables the operator needs (API
//     defaults, clearable members, valuesFrom paths).
//
// The conversion rules (ADR-0085 decision 4):
//
//   - The spec is the <Resource>Create schema with $refs inlined, converted
//     from OpenAPI 3.1 to a structural OpenAPI v3.0 schema: type [T, null] and
//     oneOf with null become nullable, const becomes a one-value enum,
//     constraints and descriptions are copied, additionalProperties: false is
//     dropped.
//   - API member names stay snake_case; operator-resolved members are
//     camelCase and end in Ref or are named valuesFrom.
//   - default is not copied; the defaults go to the generated
//     <Kind>APIDefaults table instead.
//   - Write-only members are removed from the spec; their values come from
//     Secrets through spec.valuesFrom, whose allowed paths are generated.
//     Write-only schemas under arrays or maps, and valuesFrom on
//     cluster-scoped kinds, are refused.
//   - Members that the update schema lacks are immutable (self == oldSelf).
//   - A nullable create member with a default is refused; deprecated: true
//     appends "Deprecated." to the description.
//   - ID references are replaced by *Ref members; managed_by is left out,
//     because the operator sets it.
//   - The status has the shape of ADR-0085 decision 6 plus the read-only API
//     members listed per kind.
//
// Run it with make generate (go generate in internal/contracts).
package crdgen
