-- WS1 SSH host key pinning on first use (ADR-0050, section 5.6, #166).
--
-- The pinned key itself lives in applications.remote_options as
-- ssh_host_key (the Admin API representation). These columns hold the
-- state the pinning rules need besides the key:
--
-- ssh_host_key_reset_at: the last pin reset, from the database clock:
--   an administrator cleared or replaced the key, or changed the target
--   host, port or protocol. A ray report pins only when its grant
--   was issued after this time (ADR-0050 decision 5). Existing rows and
--   new applications start at the time of the migration or the insert, so
--   no grant issued before them can pin.
-- ssh_host_key_mismatch_audited_at: when the last system.host_key_mismatch
--   with detected_by "report" was written, which limits it to one per
--   application per 10 minutes across control plane replicas (decision 6).
--
-- The runtime role already has SELECT and UPDATE on applications (0005).
ALTER TABLE applications
    ADD COLUMN ssh_host_key_reset_at            timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN ssh_host_key_mismatch_audited_at timestamptz;
