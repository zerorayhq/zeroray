# ADR-0070: OpenTofu provider in a separate repository, with an MPL-2.0 licence exception

- **Status:** accepted
- **Date:** 2026-12-04 (amended 2026-12-07, #160: one-time-secret tokens)
- **Workstream:** WS0 (specification); implemented by WS1 (control plane core and Admin API), with WS13
- **Issue:** #156 (part of the v0.1.0 tracking issue #155)
- **Requirements:** FR-ADM-06, FR-ADM-07 (priority R, exit criteria of release v0.1.0)

## Context

The owner made an OpenTofu provider an exit criterion of release v0.1.0 (#155): administrators manage ZeroRay
resources as code. The specification was silent on infrastructure as code; section 3.8 now holds FR-ADM-06
(what the provider does) and FR-ADM-07 (where it lives, how it is tested and released).

Three forces decide where the provider lives and what it may link:

1. **Registries.** The OpenTofu registry and the Terraform registry index providers from public GitHub
   repositories named `terraform-provider-<name>`, one provider per repository, and publish the signed release
   assets of that repository. A provider inside the monorepo cannot be published there without a mirror.
2. **Plugin libraries.** Every provider speaks the plugin protocol of OpenTofu and Terraform through
   HashiCorp's Go libraries: `terraform-plugin-framework` and `terraform-plugin-go`, with
   `terraform-plugin-log`, `terraform-plugin-testing` for acceptance tests and `hashicorp/go-plugin` as a
   transitive dependency. All are licensed MPL-2.0. There is no maintained alternative with a permissive
   licence, and writing the protocol from scratch would be a large, unreviewed surface. (OpenTofu itself is
   MPL-2.0; the Terraform CLI is BUSL-1.1, but the plugin libraries stayed MPL-2.0.)
3. **Licences.** ZeroRay is licensed AGPL-3.0-only, and the conventions of section 12 allow new dependencies
   with permissive licences only. MPL-2.0 is a file-level copyleft licence. It is compatible with AGPL-3.0:
   section 3.3 of MPL-2.0 allows combining covered files with works under the GNU GPL family ("Secondary
   Licenses"), and none of the libraries above carries the "Incompatible With Secondary Licenses" notice. The
   obligation it adds is limited to the MPL-2.0 files themselves: their source must stay available under
   MPL-2.0, including any change made to them.

The owner decided on 2026-12-04 that the provider lives in a separate repository and uses only the public Admin
API (IF-1) with API tokens, and that the provider is licensed MPL-2.0 while the Admin API description in
`api/openapi/` is additionally licensed Apache-2.0.

## Decision

1. **Repository.** The provider is developed and released from `github.com/zerorayhq/terraform-provider-zeroray`,
   provider address `zerorayhq/zeroray` in both registries. It is the one exception to the monorepo of section
   13. WS1 (`controlplane-engineer`) owns it as the owner of the Admin API; its issues are created and assigned
   by the coordinator like any other WS1 work, in `zerorayhq/zeroray` (labels and milestones live there); provider
   pull requests reference them with a cross-repository `Closes zerorayhq/zeroray#<n>`.
2. **Boundary.** The provider uses only the public Admin API at `/api/admin/v1` with an API token (`Authorization:
   Bearer`), never the admin session cookie, the edge link or the database. It imports no Go package from this
   repository; its HTTP client is generated or written in the provider repository from the published
   `api/openapi/admin.yaml` of the ZeroRay versions it supports. A gap in the Admin API is fixed in the Admin API
   through a `contract-change` issue, never by a side channel in the provider.
3. **Licence exception.** The provider may depend on `terraform-plugin-framework`, `terraform-plugin-go`,
   `terraform-plugin-log`, `terraform-plugin-testing`, `terraform-plugin-docs` and their HashiCorp dependencies
   under MPL-2.0, unmodified. The exception applies only to the provider repository and its binaries, which are
   distributed separately from the ZeroRay images and charts. Each provider release lists its dependencies and
   their licences, with the source location of every MPL-2.0 module, in a notice shipped with the release
   assets. Code in this repository does not gain an MPL-2.0 dependency through this ADR.
4. **Licences (owner decision 2026-12-04).** The provider is licensed MPL-2.0, the licence used by most
   providers in both registries, so that it can be combined with users' configurations and other tooling
   without AGPL obligations. The documents in `api/openapi/` (the published API descriptions) are licensed
   under AGPL-3.0-only and, in addition, under Apache-2.0 (`api/openapi/LICENSE`, contract change #164), so that a client generated
   from `admin.yaml` carries no AGPL obligations into the provider. The rest of this repository stays
   AGPL-3.0-only.
5. **Behaviour (FR-ADM-06).**
   - A resource for every mutable Admin API resource (those with `ETag` and `If-Match`, `admin.yaml`), and a
     data source for each of them. Singletons such as settings are resources with a fixed ID whose delete
     restores the defaults or only removes them from state, as the provider documentation states per
     resource.
   - Import of every resource by its Admin API ID, through `tofu import` and `import` blocks.
   - The `ETag` of the last read is kept in state; updates and deletes send it in `If-Match`. A `412` fails the
     apply with a message that names the resource and asks for a refresh; the provider never retries the write
     without `If-Match`.
   - Secret values (IdP client secrets, target credentials, webhook secrets, uploaded private keys) are
     write-only attributes with a companion version attribute that triggers a new write. They are never read
     back from the API (which does not return them) and never stored in plan or state. Write-only attributes
     need OpenTofu 1.11 or Terraform 1.11 or later; that is the provider's minimum version.
   - Problem details (RFC 9457) from the API are shown as diagnostics with their `type`, `title` and `detail`.
6. **Tests and releases (FR-ADM-07).**
   - Acceptance tests (`terraform-plugin-testing`, run with the OpenTofu CLI) create, update, import and delete
     every resource and read every data source against ZeroRay installed on k3d with
     `deploy/ci/k3d-install.sh` of the ZeroRay version under test. Tests name the requirement IDs as in this
     repository (NFR-QA-01).
   - A check in the provider repository fails when `admin.yaml` of a supported ZeroRay version has a mutable
     resource without a provider resource.
   - Releases are built with GoReleaser for the platforms both registries list, with a `SHA256SUMS` file
     signed with the project's release key, as the registries require, and published to the OpenTofu and
     Terraform registries with documentation and an example for every resource and data source. The release
     key is a secret of the provider repository and never enters either repository.
   - Provider versions state the ZeroRay versions they support (Admin API `v1`).

## Consequences

- WS1 work for release v0.1.0 includes a second repository; the WS1 agent definition says so. The reviewer
  reviews provider pull requests against this specification like any other.
- Every Admin API change that adds or changes a mutable resource now has a second consumer. `contract-change`
  issues for `admin.yaml` name WS1's provider work as affected, and the provider's resource check makes a
  forgotten resource visible.
- The v0.1.0 release gate (section 11) needs a published provider release that passes its acceptance tests
  against the release candidate, so the provider repository's CI must be able to install a ZeroRay release
  candidate on k3d.
- The requirements of section 3.8 have priority R: the v0.1.0 release checklist (#162) checks them, and the
  strict V1 traceability job on `main` does not count them yet, so `main` stays green while they are built.
  WS13 later makes the traceability report count the provider repository's acceptance test results for
  FR-ADM-06 and FR-ADM-07 (for example the `go test -json` output attached to the provider release); then
  they move into the strict gate.
- The supply-chain notice of ADR-0048 and ADR-0066 does not cover the provider; the provider release carries
  its own notice (decision 3).
- Decided by the owner on 2026-12-07 (was an open question, #160): create-only resources whose secret the API
  returns once are managed only as ephemeral resources (`zeroray_api_token` for API tokens;
  `zeroray_enrollment_token` with `kind = "ray"` or `kind = "dataplane"` for ray enrollment and data plane join
  tokens). The secret never sits in plan or state, every plan and apply that uses them creates a new token, and
  the token has a required time to live. The provider revokes it when the run ends (`revoke_on_close`, default
  `true`) unless the configuration sets `revoke_on_close = false`. Revocation is best effort: a failed
  revocation is a warning and the token expires at its time to live, and a ray enrollment token that a ray has
  already used cannot be revoked. They are not managed resources with the secret in state.
- Revisit if the registries accept monorepo providers, if a permissively licensed plugin library becomes
  available, or if the owner changes the licences of decision 4.
