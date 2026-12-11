# ADR-0083: Admin API v1 compatibility policy

- **Status:** proposed (review on the pull request)
- **Date:** 2026-12-11
- **Workstream:** WS0 (contracts IF-1, IF-4, IF-6, IF-9 and the CI check), with WS1 (Admin API and the OpenTofu
  provider) and WS13 (documentation)
- **Issue:** #258 (part of #247, milestone v1.0)

## Context

Release 1.0 freezes the management API: operators, scripts and the OpenTofu provider (FR-ADM-06, ADR-0070) must
be able to rely on `api/openapi/admin.yaml` across ZeroRay releases (#247). The specification fixes the base path
`/api/admin/v1` (section 6.1) and says that contracts are frozen after G0 and that additive changes are preferred
(section 12, `CONTRACTS.md`), but it is silent on:

- what "v1" promises to clients outside this repository, and what counts as a breaking change;
- how an element is deprecated and how long it stays;
- what `info.version` of a contract means and when the base path changes;
- how a breaking change is caught before it merges. `buf breaking` guards the Protobuf contracts; nothing guards
  the OpenAPI documents.

Release v0.1.0 (2026-12-06) shipped `admin.yaml` with `info.version: 1.0.0`, and the OpenTofu provider already
generates its client from it (ADR-0070 decision 2). ADR-0075 fixed the merge patch semantics the provider depends
on (which members `null` clears). The pending contract change #223 (an optional `sort` parameter on
`listAccessRequests`) is additive.

## Decision

1. **Scope.** The promise below applies to the Admin API (`admin.yaml`, IF-1, including the recording endpoints of
   IF-10) and the webhook API (`webhook.yaml`, IF-9), which external systems call or serve. The same rules and the
   same check also guard the enrollment API (`enroll.yaml`, IF-4), because rays are upgraded after the cluster and
   an older ray must keep enrolling (section 6.3), and the portal API (`portal.yaml`, IF-6), because during a
   rolling upgrade an old portal page can talk to a new data plane. The portal API has no consumers outside
   ZeroRay and is not advertised to users. The Protobuf contracts keep `buf breaking`; the JSON Schemas (IF-8,
   IF-9 policy) are out of scope of this ADR and of the check.

2. **What v1 promises.** Within `/api/admin/v1`, a client written against any earlier release of v1 keeps working:
   every request it sends stays valid with the same meaning, and every response member it reads is still sent
   with the same type and meaning. Only these changes are allowed within v1 (additive changes):
   - new endpoints, new operations on existing paths, new actions (`<resource>:<verb>`);
   - new optional request members, query parameters and headers; a request constraint that gets looser (a
     longer maximum, a new accepted value, a member that becomes optional);
   - new response members and headers; clients must ignore members they do not know;
   - new values of an enum **only where the contract marks the enum as open** with `x-extensible-enum` instead of
     `enum`. Every `enum` in a response is closed: adding a value is breaking. An enum that is expected to grow
     (for example an issue category or an audit class) is changed to `x-extensible-enum` before 1.0;
   - new error responses for new failure cases (a problem `code` that a client does not know is handled like
     any other error of its status), new optional media types;
   - a request that failed before (4xx) and now succeeds, for example `null` resetting a defaulted member, which
     ADR-0075 decision 2 names as a possible later additive change;
   - documentation that clarifies behaviour without changing it.

   **Breaking** is anything else, in particular: removing or renaming a path, operation, parameter, request or
   response member, header or media type; changing a member's type or format; making an optional request member
   required or adding a required one; tightening a request constraint (shorter maximum, narrower pattern,
   removed enum value); removing a response member even if it was optional, or making a required response
   member optional or nullable; adding a value to a closed response enum; changing an `operationId` (generated
   clients name their methods after it); changing authentication, required roles or the meaning of a status
   code; and changing the semantics of an existing member, including the merge patch rules of ADR-0075 (which
   members `null` clears, that arrays are replaced as a whole). The schema-level part of this list is checked
   by CI (decision 6); semantic changes are the reviewer's to catch.

3. **Versions.**
   - The base path keeps the major version (`/api/admin/v1`). A breaking change after 1.0 means a new major
     version: a new document (`admin-v2.yaml`) and base path `/api/admin/v2`, served next to v1 for at least
     the deprecation period of decision 4. No v2 is planned.
   - `info.version` is the contract's own semantic version, independent of the ZeroRay release number. Its
     major equals the base path's major (1). The first pull request after a release that adds something raises
     the minor version; one that only fixes the description of existing behaviour may raise the patch version.
     Further changes before the next release need no further bump. The check enforces that a document with any
     change reported by oasdiff since the baseline release has a higher `info.version` with the same major.
   - The release notes of each ZeroRay release name the `info.version` of `admin.yaml` and `webhook.yaml` it
     serves and list the contract changes (`make api-changelog`).

4. **Deprecation.** An element that is to be removed in a future major version, or after 1.0 needs to go for a
   security reason (decision 5), is first deprecated:
   - it gets `deprecated: true` and `x-sunset: 'YYYY-MM-DD'` (the earliest removal date) in the contract, and its
     description names the replacement. `x-sunset` is the extension the check's tool reads (oasdiff), and its
     meaning matches the `Sunset` HTTP header of RFC 8594;
   - it stays for at least **six months and two minor releases** after the first release that carries the
     deprecation. The check requires a sunset at least six months after the baseline release for every new
     deprecation and refuses a removal of an element that the baseline release did not mark deprecated or whose
     sunset has not passed; the two releases are checked by the reviewer;
   - the deprecation is announced in the release notes (`docs/releases/<tag>.md`, linked from `CHANGELOG.md`) of
     the release that introduces it, and again in the release that removes it;
   - WS1 should add `Deprecation` (RFC 9745) and `Sunset` (RFC 8594) response headers to deprecated operations
     (follow-up issue, not part of this ADR's check);
   - `x-stability-level` is not used: the check's tool would exempt `alpha` and `draft` operations from its
     checks, and v1 has no unstable part. A feature that is not ready is not in the contract yet.

5. **Breaking changes before and after 1.0.**
   - **Before release 1.0.0** a breaking change is still possible as today (`CONTRACTS.md` step 4): a
     `contract-change` issue with the coordinator's approval and a note on every consumer's issue, including the
     OpenTofu provider's (WS1), plus an entry in `api/compat/accepted-breaking-changes.yaml` that names the
     finding, the approving issue and the reason. The entry is reviewed with the pull request.
   - **From release 1.0.0 on** there is no breaking change within `/api/admin/v1`. The only exception is a fix
     for a vulnerability that cannot be fixed compatibly; it needs an ADR that approves the exception, and the
     accepted entry of an `admin` finding must name that ADR (`adr`), which the check enforces once the baseline
     is v1.0.0 or later. The other documents keep the pre-1.0 rule.
   - `make api-baseline` empties the accepted list when the baseline moves to a new release, so accepted entries
     never outlive the release that shipped them.

6. **CI check.** `make lint` (step `Lint` of `CI`) and `make test` run
   `internal/contracts/apicompat`, which compares each document in `api/openapi/` with its copy from the last
   release in `api/compat/baseline/`:
   - The comparison uses oasdiff (`github.com/oasdiff/oasdiff`, Apache-2.0) as a Go library and as a `go tool`,
     pinned in `go.mod`. It runs offline: it reads two files and never resolves external references.
   - Every oasdiff finding of level warning or error fails, unless an accepted entry matches its document, rule
     id, operation and (optionally) message text. Three oasdiff rules that oasdiff reports as information are
     raised to errors by decision 2: an optional response property removed, an optional response header removed,
     an `operationId` changed or removed.
   - It also fails on: an accepted entry without issue or reason, or one that matches no finding (stale);
     `deprecated: true` without a valid `x-sunset`; a new sunset less than six months after the baseline
     release; `x-stability-level`; an `info.version` that is not `MAJOR.MINOR.PATCH`, changes the major, goes
     down, or stays the same although the document changed; a document of the baseline that no longer exists.
   - The baseline is a committed copy (`api/compat/baseline/<document>.yaml` and `baseline.yaml` with the
     release tag and date) rather than `git show <tag>:...`, so the check needs no tags in CI's shallow checkout.
     A test compares the copy with the tag whenever the tag is present. After each release, a pull request runs
     `make api-baseline RELEASE=<tag>` (release step in `ci/README.md`).
   - `go tool oasdiff breaking api/compat/baseline/admin.yaml api/openapi/admin.yaml` and `make api-changelog`
     show the same comparison for people.

7. **The OpenTofu provider.** The provider (ADR-0070) is a v1 client like any other and relies on decision 2;
   its resources and attributes follow the Admin API, and the merge patch semantics of ADR-0075 are part of the
   promise. A provider release states the ZeroRay versions it supports as "Admin API v1, `info.version` 1.N or
   later". Because v1 only grows, a provider built for `info.version` 1.N works with every ZeroRay release that
   serves 1.N or later; a newer provider that uses an element added in 1.M needs a ZeroRay release that serves
   1.M, and says so in its documentation. A deprecated attribute is deprecated in the provider in the same
   release cycle.

8. **Pending contract changes.** #223 (optional `sort` on `listAccessRequests`) is additive and may land before
   or after 1.0 like any additive change, raising the minor version. A change that would be breaking (decision 2)
   and is wanted for v1 must land before the 1.0.0 baseline. Before 1.0.0, the response enums of `admin.yaml` and
   `webhook.yaml` are reviewed once and the ones expected to grow are made open (decision 2); that is a
   `contract-change` issue of its own.

## Consequences

- A pull request that changes a public OpenAPI document gets a precise report in `make lint` (rule id, operation,
  message) when the change is not additive, and a reminder to raise `info.version`. Contributors who need a
  breaking change before 1.0 add a reviewed entry instead of disabling the check.
- `go.mod` gains `github.com/oasdiff/oasdiff` (Apache-2.0) and its dependencies (MIT, BSD and Apache-2.0
  licensed: `cloud.google.com/go` for its date type, `spf13/viper`, `tidwall/gjson`, `wI2L/jsondiff`,
  `yuin/goldmark` and others); none is linked into a ZeroRay binary. oasdiff is maintained with frequent releases
  and uses the same `kin-openapi` version as this repository. Dependabot proposes updates; a new oasdiff
  version can add rules, which can make the check stricter.
- The release process gains one step: refresh the baseline after the release.
- Semantic compatibility (behaviour, defaults applied by the server, error codes, roles) is not machine-checked;
  `CONTRACTS.md` and the reviewer checklist carry it.
- Revisit when a v2 is planned, if the JSON Schemas of IF-8 and IF-9 need the same guard, or if oasdiff stops
  being maintained (the check's rules are small enough to rewrite on `kin-openapi`).
