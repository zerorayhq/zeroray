// Package api holds the ZeroRay interface contracts IF-1 to IF-10 as
// machine-readable files and the tests that validate them.
//
// Layout (specification section 6 and section 9):
//
//	openapi/  OpenAPI 3.1 documents (IF-1, IF-4, IF-6, IF-9 webhook)
//	proto/    Protobuf packages linted and generated with buf (IF-2, IF-3, IF-10)
//	schema/   JSON Schemas, draft 2020-12 (IF-8, IF-9 policy)
//	spec/     Prose specifications with test vectors (IF-5, IF-7, IF-10, observability)
//	crd/      Kubernetes CRDs generated from openapi/admin.yaml (ADR-0085)
//	gen/      Code generated from the contracts by make generate (ADR-0007)
//
// The contracts are frozen after gate G0. Changes follow CONTRACTS.md.
package api
