# Migration sequence

This file fixes the global order of all database migrations (specification section 7.1, ADR-0006). The
control plane applies them at startup with `internal/platform/migrate` (NFR-OPS-01).

Rules:

- A migration is a forward-only SQL file `db/migrations/<workstream>/NNNN_name.sql`, where `NNNN` is its
  four-digit global sequence number and `name` is lowercase letters, digits and underscores.
- A workstream reserves the next sequence number by adding a row to the table below in the same pull request
  that adds the file. Numbers start at 0001 and have no gaps; a merge conflict on this file means someone else
  took the number, so take the next one.
- A merged migration is never edited, renamed or removed. The runner stores a SHA-256 checksum per applied
  migration and refuses to start when a file changed. Fix mistakes with a new migration.
- A workstream writes only its own tables (section 7.1).
- A file whose first line is `-- zeroray:no-transaction` runs outside a transaction (for example
  `CREATE INDEX CONCURRENTLY`); keep such a file to a single statement. A `CREATE INDEX CONCURRENTLY` must
  name its index and be the only kind of statement in its file, so the runner can resume an interrupted
  build (ADR-0073); the runner refuses other files with it.
- Only the table between the markers is read by the runner. Keep the four columns; the description is
  required.

<!-- migrations:begin -->
| Seq | Workstream | File | Description |
| --- | --- | --- | --- |
| 0001 | ws0 | 0001_init.sql | Baseline: document the schema_migrations bookkeeping table |
| 0002 | ws9 | 0002_audit_events.sql | Append-only, hash-chained audit_events table with INSERT and SELECT for the runtime role |
| 0003 | ws11 | 0003_pki.sql | PKI: CA and signer key records, issued component certificates, enrollment tokens, server certificates |
| 0004 | ws3 | 0004_policy_engine.sql | Policy engine: policies, versions, grants, session token hashes, revocations, grant keys |
| 0005 | ws1 | 0005_control_plane_core.sql | Applications, ray groups, rays, settings, configuration revisions, admin audit outbox, tunnel reports |
| 0006 | ws3 | 0006_policy_engine_contracts.sql | Drop grant_keys and policy_session_tokens: WS11 signs grants, WS2 provides session token hashes |
| 0007 | ws2 | 0007_identity.sql | Identity providers, shadow users and groups, sessions, login transactions, API tokens, admin role mappings, outbox |
| 0008 | ws11 | 0008_token_reuse.sql | Reusable data plane join tokens: use_count and revoked_at on enrollment_tokens |
| 0009 | ws1 | 0009_application_revocations.sql | Outbox of application grant revocations (FR-POL-01) |
| 0010 | ws11 | 0010_pki_grants.sql | Runtime GRANTs for zeroray_app on the PKI tables (ADR-0006) |
| 0011 | ws3 | 0011_policy_engine_grants.sql | Runtime privileges of zeroray_app on the policy engine tables (ADR-0006) |
| 0012 | ws10 | 0012_observability.sql | Component registry, data plane tunnel state, replica metric samples and dashboard issues |
| 0013 | ws9 | 0013_audit_checkpoints.sql | Signed audit checkpoint index with INSERT and SELECT for the runtime role |
| 0014 | ws9 | 0014_recordings.sql | Recording store index: recordings and recording_chunks with full DML for the runtime role |
| 0015 | ws3 | 0015_policy_webhooks.sql | Webhook endpoints, verdict cache, decisions, deliveries; user identity on grants (ADR-0036) |
| 0016 | ws9 | 0016_recording_replay_tokens.sql | Hashed recording replay tokens bound to recording and caller, SELECT, INSERT and DELETE for the runtime role |
| 0017 | ws9 | 0017_siem_export.sql | SIEM export: siem_destinations and siem_cursors with full DML for the runtime role |
| 0018 | ws9 | 0018_audit_retention.sql | Audit retention: checkpoint-bounded audit_prune() for the runtime role, stored_at set by the database |
| 0019 | ws2 | 0019_admin_auth.sql | Break-glass account lockout state and break-glass admin sessions |
| 0020 | ws11 | 0020_acme.sql | ACME accounts and ACME scheduling columns on certificates, with runtime GRANTs |
| 0021 | ws11 | 0021_master_keys.sql | Master key labels and rotation state, UPDATE of acme_accounts.key_sealed for the runtime role |
| 0022 | ws11 | 0022_dataplane_records.sql | Data plane replica records: join time and token, tombstone for DELETE /dataplanes/{id} (ADR-0049) |
| 0023 | ws1 | 0023_schema_migrations_read.sql | SELECT on schema_migrations.version for the runtime role (control plane readiness check) |
| 0024 | ws1 | 0024_ssh_host_key_pinning.sql | SSH host key pinning: last pin reset time and mismatch audit rate limit on applications (ADR-0050) |
| 0025 | ws1 | 0025_edge_links.sql | Edge links held by each control plane replica, for the IF-1 data plane state (ADR-0063) |
| 0026 | ws2 | 0026_session_logout_hint.sql | Entra ID login_hint of a portal session for logout_hint at logout (ADR-0062) |
| 0027 | ws1 | 0027_config_issued_at.sql | issued_at of the signed ray configuration per configuration revision, kept monotonic across replicas |
| 0028 | ws2 | 0028_login_prompt.sql | Forced re-authentication flag on login transactions (prompt=login, FR-IDN-04) |
| 0029 | ws1 | 0029_ssh_host_key_reset_revision.sql | Pin reset revision of SSH host key pinning on applications, backfilled with the latest revision (ADR-0050 decision 12) |
| 0030 | ws9 | 0030_audit_events_class_action_time_idx.sql | Index audit_events on (class, action, time, seq) for time-windowed list queries, built concurrently (ADR-0067) |
| 0031 | ws2 | 0031_person_key.sql | Person identifier claim on identity providers, person_key on users with backfill, Access Approver role on role mappings and API tokens (ADR-0069) |
| 0032 | ws3 | 0032_temporary_access.sql | Access requests, temporary grants, temporary grant uses and access_grants.temporary_grant_id (ADR-0069) |
| 0033 | ws1 | 0033_acme_challenges.sql | Pending ACME TLS-ALPN-01 challenges, the WatchConfig streams with data plane capabilities and the reported configuration revision of tunnel reports, with runtime GRANTs (ADR-0053, ADR-0076) |
| 0034 | ws9 | 0034_recording_integrity_result.sql | Result and time of the last recording integrity check on recordings, returned as integrity.verified (FR-REC-03, #218) |
| 0035 | ws3 | 0035_webhook_verdict_inputs.sql | Webhook verdict cache keyed by a digest of the request inputs, single-use ttl 0 verdicts; cached rows dropped (FR-POL-05, #273, #274) |
| 0036 | ws1 | 0036_managed_by.sql | Ownership marker managed_by (tool, id) on applications and ray groups with partial indexes for the list filters (ADR-0085, FR-ADM-03, #312) |
| 0037 | ws3 | 0037_policy_managed_by.sql | Ownership marker managed_by (tool, id) on policies with a partial index for the list filters (ADR-0085, FR-ADM-03, #312) |
| 0038 | ws11 | 0038_ray_trust.sql | Signed ray trust (ADR-0094): CA fingerprints on enrollment tokens, root rotation links, endorsement certificates, signed RootRotation and RayRevocation messages |
<!-- migrations:end -->
