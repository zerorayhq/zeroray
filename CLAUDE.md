# ZeroRay

Self-hosted, clientless zero-trust access gateway. Three runtime components: control plane, data plane, ray.

ZeroRay was written by AI coding agents. This file and `.claude/agents/` are the instructions those agents work from; human contributors are welcome to read them too, and `CONTRIBUTING.md` is the short version for people.

## Source of truth

`docs/spec/zeroray-specification.md` holds the requirements (IDs `FR-*`, `NFR-*`), the architecture, the ten interface contracts (`IF-1` to `IF-10`), the 14 workstreams (`WS0` to `WS13`) with acceptance criteria, and the phase gates (`G0`, `M1`, `M2`, `M3`). Read the relevant sections before changing anything. If the specification is wrong or silent, raise it in an issue instead of improvising.

## Rules for every agent

- **English only** in everything written to the repository: code, comments, commits, pull requests, issues, documentation.
- **Original product.** Never copy names, text, graphics or UI from another vendor's product.
- **Work comes from GitHub issues** in `zerorayhq/zeroray`. Agent work is assigned with the labels `agent:<name>` and `ws<N>`; raise needs, blockers and contract-change requests as comments on your own issue. Pull requests reference their issue with `Closes #<n>`.
- **Path ownership.** Each workstream edits only its owned paths (section 10 of the specification and the agent definitions in `.claude/agents/`).
- **Contracts are stable.** `api/` and `internal/contracts/` change only through an issue labeled `contract-change`; additive changes are preferred.
- **Commits.** Conventional Commits with the workstream as scope where one applies, naming the requirement IDs they cover, for example `feat(ws5): reject streams with expired grant (FR-CON-04)`.
- **Definition of done.** Code, tests that name requirement IDs, updated documentation, green CI, review approval. A pull request that adds or changes a user-visible feature also adds or extends its feature tour scenario: the catalogue entry in `test/e2e/tour/catalogue/<area>.yaml` and the spec in `test/e2e/tour/scenarios/<area>/`, written by the owning workstream (shared paths, ADR-0061). Features no test installation can exercise yet get `status: planned` with a note. The tour-coverage guard in `make test` checks coverage, and the reviewer checks that changed features have updated scenarios. CI rules: `ci/README.md`.
- **Decisions** not covered by the specification are recorded as ADRs in `docs/adr/` before dependent code merges.
- **No secrets** in the repository, logs or fixtures.

## Environments

- Development: Linux or macOS with Go, Node.js and Docker. `make dev` starts PostgreSQL, Keycloak with a seeded realm, the binaries and the sample targets.
- Integration and end-to-end: k3d (`deploy/ci/k3d-install.sh`), locally and in GitHub Actions.
- Demo: single-node K3s with the chart's `demo` profile (`deploy/single-node/`).

## Keeping agent definitions in sync

The agent definitions copy their workstream section and the conventions from the specification. After changing the specification run `python3 tools/sync-agents.py`.
