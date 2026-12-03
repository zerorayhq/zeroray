-- WS1 pin reset revision of SSH host key pinning (ADR-0050 decision 12,
-- api/spec/remote-channel.md section 5, #123).
--
-- ssh_host_key_reset_revision: the configuration revision published by the
--   transaction that recorded the application's last pin reset
--   (ssh_host_key_reset_at), or by the one that created the application.
--   Revisions commit in order under one lock, so every ray configuration
--   from this revision on carries the target after the reset. The control
--   plane drops an SshHostKeyReport whose config_revision is not 0 and lower
--   than this value: the ray dialed a target from before the reset.
--
-- Backfill: the revision of an existing row's last reset is not recorded.
--   It is at most the current latest revision, so existing rows take that
--   value: the smallest one that never accepts a report the rule would drop.
--   A ray still on an older configuration at upgrade time has its reports
--   dropped until it applies a current revision (seconds; the control plane
--   re-signs at least every 60 seconds), which only defers a first-use pin
--   to a later stream. 0 would instead leave the windows of decision 12 open
--   for every application until its next reset. New rows default to 0 until
--   the creating transaction sets the revision it published.
--
-- The runtime role already has SELECT and UPDATE on applications (0005).
ALTER TABLE applications ADD COLUMN ssh_host_key_reset_revision bigint NOT NULL DEFAULT 0;

UPDATE applications
   SET ssh_host_key_reset_revision = (SELECT coalesce(max(revision), 0) FROM config_revisions);
