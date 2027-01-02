# ADR-0083: Admin API v1 compatibility policy

- **Status:** accepted (owner decision of 2 Jan 2027)
- **Date:** 2026-12-11
- **Workstream:** WS0 (contracts IF-1, IF-4, IF-6, IF-9 and the CI check), with WS1 (Admin API and the OpenTofu
  provider) and WS13 (documentation)
- **Issue:** #258 (part of #247, milestone v1.0)
- **Requirements:** FR-ADM-03 (versioned REST API), NFR-OPS-01 (rolling upgrades)

## Context

Release 1.0 freezes the management API: operators, scripts and the OpenTofu provider (FR-ADM-06, ADR-0070) must
be able to rely on `api/openapi/admin.yaml` across ZeroRay releases (#247). The specification fixes the base path
`/api/admin/v1` (section 6.1, FR-ADM-03) and says that contracts are frozen after G0 and that additive changes are
preferred (section 12, `CONTRACTS.md`), but it is silent on:

- what "v1" promises to clients outside this repository, and what counts as a breaking change;
- whether and how an element is deprecated or removed;
- what `info.version` of a contract means and when the base path changes;
- how a breaking change is caught before it merges. `CONTRACTS.md` asked for `buf breaking` on the Protobuf
  contracts, but no target ran it, and nothing guarded the OpenAPI documents.

Release v0.1.0 (2026-12-06) shipped `admin.yaml` with `info.version: 1.0.0`, and the OpenTofu provider already
generates its client from it (ADR-0070 decision 2). ADR-0075 fixed the merge patch semantics the provider depends
on (which members `null` clears). The pending contract change #223 (an optional `sort` parameter on
`listAccessRequests`) is additive.

## Decision

1. **Scope.** The promise below applies to the Admin API (`admin.yaml`, IF-1, including the recording endpoints of
   IF-10) and the webhook API (`webhook.yaml`, IF-9), which external systems call (`paths`) or implement
   (`webhooks`). The same rules and the same check also guard the enrollment API (`enroll.yaml`, IF-4), because
   rays are upgraded after the cluster and an older ray must keep enrolling (section 6.3, NFR-OPS-01), and the
   portal API (`portal.yaml`, IF-6), because during a rolling upgrade an old portal page can talk to a new data
   plane. The portal API has no consumers outside ZeroRay and is not advertised to users. The Protobuf contracts
   are guarded by `buf breaking` against the same release (decision 6). The JSON Schemas (IF-8, IF-9 policy) are
   out of scope of this ADR and of the check.

2. **What v1 promises.** Within `/api/admin/v1`, a client written against any earlier release of v1 keeps working:
   every request it sends stays valid with the same meaning, and every response member it reads is still sent
   with the same type and meaning. **Nothing is removed within v1**, deprecated or not. Only these changes are
   allowed within v1 (additive changes):
   - new endpoints, new operations on existing paths, new actions (`<resource>:<verb>`);
   - new optional request members, query parameters and headers; a request constraint that gets looser (a
     longer maximum, a new accepted value, a member that becomes optional);
   - new response members and headers; clients must ignore members they do not know;
   - **new values of response enums.** Clients must accept a value of a response enum that they do not know
     (show it, pass it through, or treat it as "other"), and the OpenTofu provider must not validate values it
     reads back (computed attributes) against a list of allowed values. Request enums only grow too: a value
     that was accepted stays accepted. For webhooks the same holds in the other direction: a receiver must accept
     members and enum values it does not know in ZeroRay's request;
   - new error responses for new failure cases (a problem `code` that a client does not know is handled like
     any other error of its status), new optional media types;
   - a request that failed before (4xx) and now succeeds, for example `null` resetting a defaulted member, which
     ADR-0075 decision 2 names as a possible later additive change;
   - marking an element `deprecated: true` (decision 4);
   - documentation that clarifies behaviour without changing it.

   **Breaking** is anything else, in particular: removing or renaming a path, operation, parameter, request or
   response member, header or media type, also after a deprecation; changing a member's type or format; making
   an optional request member required or adding a required one; tightening a request constraint (shorter
   maximum, narrower pattern, removed enum value); removing a response member even if it was optional, or making
   a required response member optional or nullable; changing an `operationId` (generated clients name their
   methods after it); changing authentication, required roles or the meaning of a status code; and changing the
   semantics of an existing member, including the merge patch rules of ADR-0075 (which members `null` clears,
   that arrays are replaced as a whole). For webhooks the directions swap: ZeroRay sends the request and reads
   the response, so ZeroRay sending less, or requiring more in the response, is breaking. The schema-level part
   of this list is checked by CI (decision 6); semantic changes are the reviewer's to catch. A plain
   `oasdiff breaking` run on `webhook.yaml` reads its webhooks in the client-to-server direction, the opposite of
   the project check; only the project check (`make lint`) is authoritative for webhooks.

3. **Versions.**
   - The base path keeps the major version (`/api/admin/v1`). A change that v1 does not allow after 1.0 means a
     new major version: a new document (`admin-v2.yaml`) and base path `/api/admin/v2`, served next to v1.
     When a v2 is released, v1 gets its sunset: it stays for at least six months and two minor ZeroRay releases,
     announced in the release notes. No v2 is planned.
   - `info.version` is the contract's own semantic version, independent of the ZeroRay release number. Its
     major equals the base path's major (1). The first pull request after a release that adds something raises
     the minor version; one that only fixes the description of existing behaviour may raise the patch version.
     Further changes before the next release need no further bump. The check enforces that a document with any
     change that oasdiff reports since the baseline release (additive, accepted breaking or not) has a higher
     `info.version` with the same major, and that the version never goes down.
   - The release notes of each ZeroRay release name the `info.version` of `admin.yaml` and `webhook.yaml` it
     serves and list the contract changes (`make api-changelog`).

4. **Deprecation.** An element that has a better replacement gets `deprecated: true`, and its description names
   the replacement and the release that deprecated it. The release notes announce it. A deprecated element keeps
   working unchanged and stays in v1 until v1 itself is retired after a v2 (decision 3). There is no removal date
   within v1, so `x-sunset` is not used: it would promise a removal that v1 does not allow (and oasdiff would
   start reporting an element whose sunset date has passed, which would make the check depend on the day it runs).
   WS1 may add a `Deprecation` response header (RFC 9745) to deprecated operations (follow-up issue, not part of
   this ADR's check). `x-stability-level` is not used either: oasdiff would exempt `alpha` and `draft` operations
   from its checks, and v1 has no unstable part. A feature that is not ready is not in the contract yet.

5. **Breaking changes before and after 1.0.**
   - **Before release 1.0.0** a breaking change, a removal included, is still possible as today (`CONTRACTS.md`
     step 4): a `contract-change` issue with the coordinator's approval and a note on every consumer's issue,
     including the OpenTofu provider's (WS1), plus an entry in `api/compat/accepted-breaking-changes.yaml` that
     names the finding (document, rule id, operation, and text that tells it apart, so that each entry matches
     exactly one finding), the approving issue and the reason. The reviewer confirms that the issue carries the
     `contract-change` label and the approval.
   - **From release 1.0.0 on** there is no breaking change within `/api/admin/v1`. The only exception is a fix
     for a vulnerability that cannot be fixed compatibly; it needs an ADR that approves the exception, and the
     accepted entry of an `admin` finding must name that ADR (`adr: ADR-NNNN`, an existing file in `docs/adr/`),
     which the check enforces once the baseline is v1.0.0 or later. The other documents keep the pre-1.0 rule.
   - **Protobuf.** An approved pre-1.0 break of a Protobuf contract (same approval as above) adds a
     `breaking.ignore_only` entry to `api/buf.yaml`, `{RULE: [file]}` with the narrowest rule and file, and a
     comment on the entry that names the issue and the baseline (`# contract-change #123, baseline v0.1.0`). The
     check refuses an entry without them, and one whose baseline is not the current one, so the entries are removed
     in the pull request that moves the baseline. Rolling upgrades still need the previous protocol version where
     section 6.3 says so; an ignore entry does not change that.
   - `make api-baseline` empties the accepted list when the baseline moves to a new release, so accepted entries
     never outlive the release that shipped them.

6. **CI checks.** `make lint` (step `Lint` of `CI`) runs both against the release named in
   `api/compat/baseline/baseline.yaml`; `CI` fetches that tag first.
   - **OpenAPI:** `internal/contracts/apicompat` (also part of `make test`) compares each document in
     `api/openapi/` with its copy from the release in `api/compat/baseline/`, using oasdiff
     (`github.com/oasdiff/oasdiff`, Apache-2.0) as a Go library, pinned in `go.mod` and also available as
     `go tool oasdiff`. It runs offline: it reads two files and never resolves external references.
   - Before the comparison, each webhook operation is rewritten into a synthetic path operation
     `<method> /webhooks/<name>/<status>` with request and response swapped and its security requirements kept, so
     that oasdiff's request rules apply to what the external system sends and its response rules to what ZeroRay
     sends. A webhook call that ZeroRay stops authenticating is breaking. One change to a webhook request shows up
     once per response status.
   - Every oasdiff finding of level warning or error fails, unless exactly one accepted entry covers it. oasdiff's
     levels are adjusted to decision 2: removals that oasdiff allows after a deprecation (paths, operations,
     parameters, request properties, required response properties), a removed optional response property or
     header, and a changed `operationId` are errors; a new value of a response enum is information.
   - It also fails on: an accepted entry without issue or reason, with a malformed or unknown `adr`, that matches
     no finding (stale), more than one finding, or the finding of another entry; `x-sunset` or
     `x-stability-level` (example values and extension contents are skipped); an `info.version` that is not
     `MAJOR.MINOR.PATCH`, changes the major, goes down, or stays the same although the document changed; a
     document of the baseline that no longer exists.
   - The baseline is a committed copy (`api/compat/baseline/<document>.yaml` and `baseline.yaml` with the
     release tag and its date) rather than `git show <tag>:...`, so the OpenAPI check needs no git history. A test
     compares the copy with the tag; in CI's `Lint` step it fails when the tag is missing. After each stable
     release a pull request runs `make api-baseline RELEASE=<tag>` (release step in `ci/README.md`).
   - **Protobuf:** `buf breaking` (category `FILE`, `api/buf.yaml`) against `api/` of the same tag, with the
     documented `ignore_only` entries of decision 5. Locally `make lint` skips it with a message when the tag has
     not been fetched; in CI (`ZERORAY_REQUIRE_BASELINE_TAG`) a missing tag fails.
   - Dependabot does not propose minor or major oasdiff updates, because they can add rules; they are made
     deliberately in their own pull request.

7. **The OpenTofu provider.** The provider (ADR-0070) is a v1 client like any other and relies on decision 2; its
   resources and attributes follow the Admin API, and the merge patch semantics of ADR-0075 are part of the
   promise. The promise to the provider holds from the 1.0.0 baseline on; before that, an approved breaking
   change notes the provider's issue (decision 5). A provider release states the ZeroRay versions it supports as
   "Admin API v1, `info.version` 1.N or later". Because v1 only grows, a provider built for 1.N works with every
   ZeroRay release that serves 1.N or later; a newer provider that uses an element added in 1.M needs a ZeroRay
   release that serves 1.M, and says so. An additive change can still create provider work: a new mutable
   resource needs a provider resource, which the provider repository's resource check reports (ADR-0070 decision
   6). A deprecated attribute is deprecated in the provider in the same release cycle.

8. **Pending contract changes.** #223 (optional `sort` on `listAccessRequests`) is additive and may land before
   or after 1.0 like any additive change, raising the minor version. A change that would be breaking (decision 2)
   and is wanted for v1 must land before the 1.0.0 baseline.

## Consequences

- A pull request that changes a public OpenAPI document gets a precise report in `make lint` (rule id, operation,
  message) when the change is not additive, and a reminder to raise `info.version`. Contributors who need a
  breaking change before 1.0 add a reviewed entry instead of disabling the check.
- Mistakes in v1 are permanent until a v2: a member added by mistake can only be deprecated. Additions to
  `admin.yaml` deserve the same review as a public API release.
- Clients, the admin UI and the provider must tolerate unknown response enum values; generated TypeScript unions
  and Go enum types are not exhaustive. The same applies inside ZeroRay during a rolling upgrade (NFR-OPS-01): an
  older portal page reading `portal.yaml` responses and an older ray reading `enroll.yaml` responses meet values
  added by a newer data plane or control plane. The reviewer checks that a new enum value in `portal.yaml` or
  `enroll.yaml` is handled by the released portal and ray (`CONTRACTS.md`).
- `go.mod` gains `github.com/oasdiff/oasdiff` (Apache-2.0) and its dependencies (MIT, BSD and Apache-2.0
  licensed: `cloud.google.com/go` for its date type, `spf13/viper`, `tidwall/gjson`, `wI2L/jsondiff`,
  `yuin/goldmark` and others); none is linked into a ZeroRay binary. oasdiff is maintained with frequent releases
  and uses the same `kin-openapi` version as this repository.
- The release process gains one step: refresh the baseline after a stable release.
- Semantic compatibility (behaviour, defaults applied by the server, error codes, roles) is not machine-checked;
  `CONTRACTS.md` and the reviewer carry it.
- Revisit when a v2 is planned, if the JSON Schemas of IF-8 and IF-9 need the same guard, or if oasdiff stops
  being maintained (the check's rules are small enough to rewrite on `kin-openapi`).
