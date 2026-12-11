# Contract change process

The ten interface contracts IF-1 to IF-10 in [`api/`](api/README.md) are the only coupling between the
ZeroRay workstreams (section 6 of the [specification](docs/spec/zeroray-specification.md)). This file
describes how they change. It restates section 12 of the specification; if the two ever differ, the
specification wins and this file is corrected.

## Before gate G0

Phase 0 is WS0 alone. `contracts-architect` writes and changes the contracts through pull requests that
reference their phase 0 issue. The owner approves the contracts as part of gate G0.

## After gate G0: contracts are frozen

1. **Ask.** A workstream that needs a contract change writes a comment on its own issue, addressed to the
   coordinator (`orchestrator`). It states what it needs and why. Workstreams never create issues for each
   other and never edit `api/` or `internal/contracts/` themselves; CI rejects such changes.
2. **Issue.** The coordinator creates an issue labeled `contract-change`, assigned to `contracts-architect`
   (`agent:contracts-architect`, `ws0`). The issue names every affected workstream and links the requesting
   issue.
3. **Prefer additive changes.** New optional fields, new RPCs, new enum values with a safe default and new
   endpoints are additive. Renames, removals, type changes and changed semantics are breaking.
4. **Breaking changes** need the coordinator's explicit approval on the `contract-change` issue, and a note
   on the open issue of every consuming workstream before the change merges. Protobuf changes are checked
   with `buf breaking` against `main`.
5. **Implement.** `contracts-architect` changes the contract, regenerates code and fakes (`make generate`),
   updates examples and test vectors, and opens a pull request that closes the `contract-change` issue.
6. **Review and merge.** The pull request needs passing CI and reviewer approval like any other.
   Consumers then adopt the change in their own workstreams.

## Compatibility of the public OpenAPI contracts

The Admin API (IF-1) and the webhook API (IF-9) are public: scripts, external systems and the OpenTofu provider
depend on them. [ADR-0083](docs/adr/0083-admin-api-v1-compatibility-policy.md) defines what `/api/admin/v1`
promises, what counts as breaking, how elements are deprecated (`deprecated: true` with `x-sunset`) and how
`info.version` is raised; the same rules guard the enrollment API (IF-4) and the portal API (IF-6).
`make lint` compares `api/openapi/*.yaml` with the copies of the last release in `api/compat/baseline/` and fails
on a breaking change, on a missing `info.version` bump and on a deprecation without sunset. Before release 1.0.0
a breaking change approved under step 4 above is recorded in `api/compat/accepted-breaking-changes.yaml` with
the approving issue; from 1.0.0 on an Admin API entry also needs an ADR. Semantic changes that the schema does
not show (defaults, error codes, roles, merge patch rules of ADR-0075) are breaking too and are the reviewer's
to catch.

## Ownership

| Path | Editor |
| --- | --- |
| `api/` | `contracts-architect` only, in every phase |
| `internal/contracts/` | `contracts-architect` only, in every phase |

Section 10 of the specification lists the paths each workstream owns; reviewers check them on every pull
request.
