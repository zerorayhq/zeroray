# ADR-0001: Build, contract validation and ownership tooling

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS0
- **Issue:** #4

## Context

Section 9 of the specification fixes Go, `buf`, `oapi-codegen`, `openapi-typescript`, `sqlc` and GitHub
Actions, and the WS0 acceptance criteria require OpenAPI and JSON Schema validation, a path ownership check
in CI (section 11) and traceability of tests to requirement IDs (NFR-QA-01). The specification does not name
the validators, how tools are pinned, or where the owner map lives.

## Decision

1. **Go version.** The module targets Go 1.27 with `toolchain go1.27.4`, the current stable release on
   2026-11-23. CI reads the version from `go.mod`.
2. **Tool pinning.** `buf` (v1.75.0) and `oapi-codegen` (v2.9.0) are Go tool dependencies in `go.mod`, run
   with `go tool <name>`. `golangci-lint` (v2.15.0) is installed into `./bin` by `make tools`, as its
   maintainers recommend against module tracking; it is a development tool and is not linked into any
   ZeroRay binary. `openapi-typescript` is pinned in `web/` when the generated TypeScript clients land
   (#9); `sqlc` is pinned by the first workstream that adds queries.
3. **Contract validation runs as Go tests in `api/`.** OpenAPI documents are validated against the
   OpenAPI 3.1 schema with `github.com/pb33f/libopenapi` and `libopenapi-validator` (MIT). JSON Schemas are
   compiled and checked against the draft 2020-12 meta-schema with
   `github.com/santhosh-tekuri/jsonschema/v6` (Apache-2.0). A self-test proves both validators reject broken
   input. `make lint` runs the validators; `make test` also validates examples.
4. **Ownership map.** `.github/ownership.json` maps path prefixes to workstreams (longest prefix wins).
   `.github/scripts/check_ownership.py` (Python standard library only) derives the workstream from the branch
   name `ws<N>/<topic>`, or from the single `ws<N>` label on the pull request when the branch name cannot
   follow the pattern; otherwise the pull request counts as coordinator work. `go.mod`, `go.sum`,
   `db/migrations/SEQUENCE.md` and `docs/adr/` are shared. During phase 0, WS0 co-owns `cmd/controlplane/`,
   `cmd/dataplane/` and `cmd/ray/` to deliver the skeleton binaries (#8); the coordinator removes this
   co-ownership at gate G0.
5. **Requirement tracing.** `internal/platform/reqtrace` scans Go tests for requirement IDs in test names,
   doc comments and string literals; `make trace` lists coverage against the specification. Tests that
   mention IDs only as data opt out with `//reqtrace:ignore`. WS13 extends it to other test runners.

## Consequences

- Contributors need only Go and Python 3 on the host; every other tool is pinned in the repository.
- Tool upgrades are ordinary pull requests that change `go.mod` or the `Makefile`.
- Changing the owner map changes who may edit what; such pull requests need the coordinator's review.
