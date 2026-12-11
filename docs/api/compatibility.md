# Admin API compatibility

The Admin API at `https://admin.<domain>/api/admin/v1` is the interface that the admin UI, your scripts and the
[OpenTofu provider](https://github.com/zerorayhq/terraform-provider-zeroray) use. Its description is
[`api/openapi/admin.yaml`](../../api/openapi/admin.yaml) (OpenAPI 3.1), published with every release. This page
says what you can rely on when you upgrade ZeroRay. The decision behind it is
[ADR-0083](../adr/0083-admin-api-v1-compatibility-policy.md) (proposed); the same rules apply to the webhook API
(`webhook.yaml`) that your policy webhooks implement and call.

## What stays the same within v1

A client written for an earlier release of v1 keeps working with later releases. Every request it sends stays
valid with the same meaning, and every response member it reads is still sent with the same type and meaning.

Later releases may **add**:

- endpoints, operations and actions;
- optional request members, query parameters and headers, and accept values or lengths that were refused before;
- response members and headers;
- new values of enums in responses (for example a new state or category);
- error responses for new failure cases, with new problem `code` values.

Write your client so that these additions do not break it:

- ignore response members you do not know;
- treat an unknown problem `code` like any other error of its HTTP status;
- accept enum values in responses that you do not know (for example, show them as they are or treat them as
  "other"); do not reject a response because of one. A tool that reads values back, such as the OpenTofu
  provider for computed attributes, must not check them against a list of allowed values;
- send only the members you mean to change in a `PATCH` (JSON merge patch, RFC 7396); `null` clears a member
  only where the description says so.

Within v1 ZeroRay does **not** remove or rename endpoints, parameters or members (not even deprecated ones),
change their types, make an optional request member required, add a required one, narrow what a request may
contain, stop accepting an enum value in a request, stop sending a response member, change an `operationId`, or
change the roles an operation needs or the meaning of a field.

For the webhook API the roles are reversed where your system implements the webhook: ZeroRay keeps sending every
member it sent before, keeps signing its calls, and does not start requiring more in your response. ZeroRay may
add members and enum values to its request, so your receiver must accept members and values it does not know.

## Versions

- The base path carries the major version, `v1`. An incompatible API would get a new base path (`/api/admin/v2`)
  served next to v1 for at least six months and two minor releases after the release that introduces v2. No v2
  is planned.
- `info.version` in `admin.yaml` is the API's own version (`1.MINOR.PATCH`), independent of the ZeroRay release
  number. The minor version grows with additions. The release notes of each ZeroRay release name the Admin API
  version it serves and list what changed.
- A client that needs an addition from Admin API 1.N needs a ZeroRay release that serves 1.N or later. The
  OpenTofu provider states the Admin API version it needs in the same way.

## Deprecation

When an element has a better replacement it is marked `deprecated: true`, and its description names the
replacement and the release that deprecated it. The release notes ([`CHANGELOG.md`](../../CHANGELOG.md) and
`docs/releases/`) announce it. A deprecated element keeps working unchanged and is **not removed within v1**; move
to the replacement at your own pace. It goes away only with v1 itself, after a v2 has been served next to it for the
period above.

Within v1 an element could be removed only in the exceptional case of a security fix that cannot be made
compatibly, decided in an ADR and announced in the release notes.

## Before release 1.0

Release 0.1.0 already served Admin API 1.0.0. Until ZeroRay 1.0.0 is released, a reviewed incompatible change is
still possible; each one is listed in the release notes of the release that ships it. From ZeroRay 1.0.0 on, the
promise above holds without that exception.

## How it is checked

Every change to the API descriptions runs an automated comparison with the last release in the project's CI and
fails on any incompatible change, removals of deprecated elements included, that has not been reviewed and
recorded. To compare two versions yourself, use
any OpenAPI diff tool on the `admin.yaml` files of the two releases, for example
`go tool oasdiff breaking old/admin.yaml new/admin.yaml` in a checkout of this repository. Such a tool reads the
`webhooks` of `webhook.yaml` as if ZeroRay were the server, the opposite of their real direction, so its verdict
on webhook changes does not apply; the project's check swaps the direction.
