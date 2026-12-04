# ADR-0075: Admin API merge patch null semantics and write response timestamps

- **Status:** accepted
- **Date:** 2026-12-04
- **Workstream:** WS0 (contract IF-1), with WS1, WS2, WS3, WS9 and WS11 (handlers)
- **Issue:** #190 (contract-change, found by the OpenTofu provider, #160)

## Context

Every `PATCH` of the Admin API (IF-1, section 6.1) declares `application/merge-patch+json` (RFC 7396). In a merge
patch an absent member keeps its value and a `null` member removes it. The contract typed most optional members of
the `*Update` schemas as plain strings, so `null` failed schema validation with 422, and the generated Go types
(`*string`) could not tell `null` from an absent member, so the handlers treated both as "no change". A client
therefore could not clear an optional value such as an application's `http.tls_server_name` without deleting the
resource. The OpenTofu provider (FR-ADM-06) needs exactly that when an attribute is removed from the
configuration, and the admin UI already sends `null` when an administrator empties a field (its merge patch is
computed by `@zeroray/ui-kit` `mergePatch.diff`), which failed with 422 for the same members. One member,
`remote.recording.retention_days`, admitted `null`, but its Go type had no `omitempty`, so a patch of
`remote.recording.mode` alone cleared the retention as a side effect.

Write responses of identity providers, admin role mappings and API tokens carried timestamps with nanosecond
precision taken from the Go clock, while a read returns what PostgreSQL stored (microseconds), so the write
response and the next read of the same resource disagreed. A client that compares them (the provider's state)
sees a spurious change.

The specification names the media type and is silent on which members can be cleared and on timestamp precision.

## Decision

1. **Null clears an optional member that has no default.** These members admit `null` in the `*Update` schemas
   (`type: [<type>, 'null']`) and say in their description what `null` does. The full list is in
   `api/merge_patch_null_test.go` (`clearable`) and is checked against `admin.yaml`:
   - applications: `description`, `http.ca_bundle_pem`, `http.tls_server_name`, `remote.credentials.username`,
     `remote.rdp.domain`, `remote.recording.retention_days` (and `remote.ssh_host_key`, ADR-0050);
   - certificates: `acme.account_email`, `acme.dns_provider` (needed to move from dns-01 to http-01 or
     tls-alpn-01);
   - identity providers: `admin_client` (removes the admin client and its sealed secret, so admin login through
     the provider ends; mappings and the approver setting that name the provider stay), `email_domains` (like an
     empty list), `person_id_claim` (back to the default `sub` for keycloak);
   - policies, ray groups, rays: `description`;
   - settings: `upstream_trust.ca_bundle_pem` (and `policy.access_approver_idp_id`, ADR-0069);
   - SIEM destinations: `tls` (both settings), `tls.ca_bundle_pem`, `tls.server_name`, `classes` (all classes);
   - webhook endpoints: `ca_bundle_pem`, `inbound_client_identity`, `inbound_client_ca_pem` (422 while
     `inbound_auth` is `mutual_tls`, which needs them);
   - admin role mappings: `group_display_name` (filled again from the known group).
2. **Null is rejected for everything else** with 422 `validation_failed` and a pointer: required members, members
   with a server default (for example `http.tls_verify`, `session.idle_timeout_seconds`) and objects the resource
   always has (`ApplicationUpdate.http`, `remote`, `remote.credentials`, `IdentityProviderUpdate.claims`).
   `IdentityProviderUpdate.entra` cannot be cleared because the provider type cannot change: it is required for
   type entra and absent otherwise. Resetting a defaulted member to its default with `null` is a possible later
   additive change.
3. **Arrays and the policy `document` are replaced as a whole**, as RFC 7396 does for arrays; nested objects merge
   member by member.
4. **Go clients can send null.** Every clearable member is generated as `nullable.Nullable[T]` with `omitempty`
   (`x-go-type`, `x-go-type-skip-optional-pointer`, `x-omitempty`), the pattern of ADR-0050 and ADR-0069, so a Go
   client that leaves a member unset never sends it, and `SetNull` sends `null`. The two clearable objects get
   named component schemas for this (`IdentityProviderAdminClientUpdate`, `SiemDestinationTlsUpdate`). Handlers
   apply the members with `internal/platform/mergepatch`.
5. **Write responses equal the following read.** Handlers that return a resource without reading the row back
   take timestamps at the stored precision (microseconds, `Truncate(time.Microsecond)` before the write) so
   PostgreSQL stores exactly the value returned; a client-supplied timestamp that is stored (API token
   `expires_at`) is truncated the same way. Handlers that already truncate to milliseconds or seconds, or read the
   row back, are unchanged.

## Consequences

- The change is additive on the wire: every request that was valid stays valid with the same meaning, except that
  a `remote.recording` patch without `retention_days` now keeps the retention instead of clearing it.
- The generated Go types of the listed members change from `*T` to `nullable.Nullable[T]` (and two inline structs
  become named types), which is a source change for Go code that builds these updates; all in-repository callers
  are updated with this change, and the OpenTofu provider regenerates its client from the new contract. The
  TypeScript types widen to `T | null`, which needs no change in the admin UI.
- The admin UI can now clear these fields; the feature tour scenario `http-publishing.clear-optional-field` covers
  it.
