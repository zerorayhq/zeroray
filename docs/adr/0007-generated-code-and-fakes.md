# ADR-0007: Generated code, internal/contracts and contract fakes

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS0
- **Issue:** #9

## Context

Section 9 names the generators (`buf` for Protobuf, `oapi-codegen` for Go servers from OpenAPI,
`openapi-typescript` for TypeScript clients). Section 10 says workstreams build against fakes that WS0
generates until a dependency lands, section 7.1 says cross-workstream reads go through interfaces in
`internal/contracts`, and section 12 asks for tests first at the boundary. None of them fixes where generated
code lives, which generator options are used, how fakes are built and programmed, what a "contract test
suite" checks, or how the Admin API is split between the workstreams WS1 hosts.

## Decision

1. **Layout.** Generated code lives under `api/gen/`, owned by WS0 with the contracts it comes from:
   - `api/gen/go/zeroray/{edge,tunnel,common}/v1`: Go messages and gRPC stubs from `buf generate`
     (`protoc-gen-go`, `protoc-gen-go-grpc` with `require_unimplemented_servers`). Managed mode sets
     `go_package`, so the `.proto` files carry no language options.
   - `api/gen/go/openapi/{admin,enroll,portal,webhook}`: Go types, chi server interface, strict server
     adapter and client from `oapi-codegen`, packages `adminapi`, `enrollapi`, `portalapi`, `webhookapi`.
   - `api/gen/ts`: the npm package `@zeroray/api` with types from `openapi-typescript` (`src/<contract>.ts`)
     and typed `openapi-fetch` clients (`src/client.ts`). `web/ui-kit` (WS7) imports it by relative path or
     as a workspace package; it is not published.
2. **Pinned generators.** `buf`, `protoc-gen-go`, `protoc-gen-go-grpc` and `oapi-codegen` are Go tools in
   `go.mod` and run with `go tool`; `openapi-typescript`, `typescript` and `openapi-fetch` are pinned in
   `api/gen/ts/package-lock.json` and installed with `npm ci`. `make generate` is deterministic (verified by
   running it twice) and CI's `make check-generated` fails on any diff.
3. **chi router for the REST servers.** The specification's custom methods (`/policies/{id}:evaluate`,
   `/applications/{id}:launch`, ...) put a literal after a path parameter in the same segment, which the
   standard library `ServeMux` cannot route. The generated servers therefore use
   `github.com/go-chi/chi/v5` (MIT), which matches these segments. The generated code also needs
   `github.com/oapi-codegen/runtime` (Apache-2.0).
4. **Admin API split.** `internal/contracts/admin_handlers.gen.go` is generated from the tags of
   `admin.yaml`: one interface per resource area (for example `PoliciesHandlers`, owned by WS3) and the
   `AdminHandlers` struct that embeds them. A compile-time assertion that `AdminHandlers` implements
   `adminapi.StrictServerInterface` fails when an operation is missing from the areas or listed in two.
   WS1 builds the Admin API server from it and plugs in the areas other workstreams implement.
5. **Hand-written interfaces** in `internal/contracts` reuse generated types instead of defining their own:
   readers return `adminapi` resources (which already omit secrets), sinks take Edge API messages. They
   cover the Edge API services WS1 hosts (`EdgeImplementations`), the IF-9 verdict API, audit and component
   state sinks, revision notification, grant revocation and session termination, and read interfaces for
   applications, identity providers, sessions, policies, rays, certificates and settings. Data that
   carries secrets or key material is not in the Admin API representation, so separate providers supply what
   the WatchConfig snapshot and credential sealing need: server certificates with keys and the trust bundle
   (WS11), grant keys (WS3), signing of ray payloads (WS11, key in the PKCS#11 token), application
   credentials (WS1) and ray credential keys (WS11).
6. **No Go types from the JSON Schemas.** The policy and audit documents travel as JSON
   (`PolicyDocument` in the Admin API, `AuditRecord.event_json` on the edge link) and are validated against
   the JSON Schemas by the owning workstream. A Go type generator for draft 2020-12 would add a dependency
   without a consumer in phase 0; WS3 and WS9 may add one in their own packages.
7. **Inline `PolicyDocument` and `AuditEvent` in `admin.yaml`.** `oapi-codegen` cannot resolve `$defs`
   inside an external JSON Schema (`$ref: ../schema/policy.json` fails with "unexpected reference depth").
   The two schemas stay inline and looser than the JSON Schemas, which remain authoritative, and
   `TestAdminSchemasAcceptTheJSONSchemaExamples` checks that every valid JSON Schema example validates against
   the inline schema.
8. **Fakes are driven by the contracts, not hand-written per operation.** In `internal/contracts/fakes`:
   - REST fakes (`StartAdminAPI`, `StartEnrollAPI`, `StartPortalAPI`, `StartWebhookAPI`) load the embedded
     OpenAPI document, route every operation including custom methods and webhooks, validate requests with
     `libopenapi-validator` (parameters, body, presence of documented credentials: 401 when missing, 400 for
     other violations), answer with a programmed handler or the documented example, and validate every
     response they send; an invalid programmed response fails the test.
   - The Edge API fake (`StartEdgeAPI`) serves all seven services on an in-memory gRPC connection
     (`bufconn`) through one generic handler, with typed `Unary`, `ServerStream`, `ClientStream` and
     `BidiStream` handler builders that `Handle` checks against the method's types and streaming kind. Default
     answers come from `api/proto/examples`. Messages are checked by `protocheck`.
   - Tunnel fakes (`StartTunnelDataPlane`, `StartTunnelRay`) speak IF-3 framing over yamux
     (`github.com/hashicorp/yamux`, MPL-2.0, which the specification already mandates) on `net.Pipe`. TLS and
     ALPN are left to the test.
   - Every fake records calls for assertions.
9. **Proto conventions as validation.** Protobuf has no validation annotations in these contracts.
   `protocheck.Validate` enforces the rules written in `api/proto/README.md`: `*_id` fields hold canonical
   UUIDv7 values except request IDs (ADR-0005 pattern), key IDs (22 base64url characters) and the listed
   names; every oneof declared on the message itself has a case set. Every contract example passes it. Adding
   `protovalidate` annotations would be a contract change and can follow through `CONTRACTS.md`.
10. **Contract test suites** in `internal/contracts/contracttest` are functions that take a target, so the
    same suite runs against a fake in `make test` and against the real implementation in its workstream:
    `RunREST` (documented statuses, response schemas, malformed body gives 400 with problem details, missing
    credentials give 401, unknown path gives 404), `RunEdge` (every request example answered with valid
    messages or a refusal code, malformed resource ID gives `InvalidArgument`, every method has an example),
    `RunTunnelDataPlane` and `RunTunnelRay` (handshake, keepalive values, Pong nonce, version refusal,
    oversized frame, streams without a grant rejected). A documented refusal passes by default, so a real
    implementation seeds data and lists the covered operations in `RequireSuccess` or `RequireOK`; the fakes
    run with every operation required. Behavior beyond that is tested by each workstream on top.
11. **IF-3 framing as shared code.** `internal/contracts/tunnelframe` implements the length-prefixed framing
    and the 4 MiB and 64 KiB limits once; WS5 uses it on both tunnel ends.

## Consequences

- A contract change regenerates Go, TypeScript and the Admin API split in one `make generate`, and the
  fakes and suites follow automatically because they read the embedded contracts.
- CI needs Node.js (22) for generation and the TypeScript type check.
- New dependencies: chi v5.5.0 (MIT), oapi-codegen runtime v1.9.1 (Apache-2.0), kin-openapi v0.153.0 (MIT,
  used by the generated `GetSwagger` functions of `embedded-spec`), yamux v0.1.2 (MPL-2.0, weak copyleft,
  mandated by the specification), protoc-gen-go-grpc v1.6.2 (Apache-2.0, tool only); npm: openapi-typescript 7.13.0 (MIT), typescript 5.9.3
  (Apache-2.0), openapi-fetch 0.17.0 (MIT).
- The tags in `admin.yaml` name WS5 as owner of rays and ray groups, while WS5 owns no control
  plane path and WS1's scope lists ray groups. The generated split follows the tags; the coordinator
  decides who implements those handlers.

## Alternatives considered

- **Hand-written fakes per service.** Simple to read, but more than 110 operations and RPCs to keep in sync; the contract-driven
  fakes cannot drift.
- **Standard library router with path rewriting.** Possible, but the generated code would not match the
  documented paths and every workstream would need the rewrite.
- **Referencing the JSON Schemas from `admin.yaml`.** Correct in OpenAPI 3.1, but blocks Go code generation
  (decision 7).
