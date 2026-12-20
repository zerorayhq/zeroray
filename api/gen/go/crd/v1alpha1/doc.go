// Package v1alpha1 holds the Go types of the ZeroRay custom resources
// (group zeroray.io, version v1alpha1): Application, AccessPolicy,
// ClusterAccessPolicy and RayGroup (ADR-0085, FR-ADM-08), and
// ZeroRayIngressParameters, the parameters of the Ingress adapter's
// IngressClass, which has no Admin API resource (decision 11, FR-ADM-09).
//
// The *.gen.go files are generated with the CRD manifests in api/crd/ by
// internal/contracts/crdgen from api/openapi/admin.yaml and
// api/crd/coverage.yaml; regenerate with make generate and do not edit them.
// They hold the types, their deep-copy functions, the scheme registration
// (AddToScheme) and per-resource tables: <Resource>APIDefaults,
// <Resource>ClearableMembers and, where the spec has valuesFrom,
// <Resource>ValuesFromPaths and <Resource>SecretValuesFromPaths.
//
// API members keep their snake_case JSON names; optional scalars are
// pointers, so an absent member (the API's default) differs from a zero
// value. Members that the operator resolves itself are camelCase: rayGroupRef,
// policyRef, allowedNamespaces and valuesFrom. wellknown.go holds the names
// that ADR-0085 fixes for the operator: finalizer, annotations, condition
// types and reasons, the managed_by tool, and the Ingress controller name,
// annotations and Event reasons of the Ingress adapter.
package v1alpha1
