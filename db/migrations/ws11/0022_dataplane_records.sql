-- Data plane replica records for the Admin API area "Data planes" (IF-1,
-- section 8.4, ADR-0049, issue #128).
--
-- joined_at and join_token_id describe the latest join of a replica name.
-- deleted_at is the tombstone of DELETE /dataplanes/{id}: ca_subjects and
-- ca_issued_certificates are never deleted from (0010), so the revoked
-- serials stay in the revocation list until they expire and the history
-- stays auditable, while the replica name is free for a new join.
ALTER TABLE ca_subjects
    ADD COLUMN joined_at     timestamptz,
    ADD COLUMN join_token_id uuid,
    ADD COLUMN deleted_at    timestamptz,
    ADD CONSTRAINT ca_subjects_deleted_dataplane CHECK (deleted_at IS NULL OR role = 'dataplane');

UPDATE ca_subjects s SET
    joined_at = s.created_at,
    join_token_id = (SELECT t.id FROM enrollment_tokens t WHERE t.used_by = s.id ORDER BY t.used_at DESC NULLS LAST LIMIT 1)
WHERE s.role = 'dataplane';

ALTER TABLE ca_subjects DROP CONSTRAINT ca_subjects_role_name_key;
CREATE UNIQUE INDEX ca_subjects_live_name_idx ON ca_subjects (role, name) WHERE deleted_at IS NULL;

COMMENT ON COLUMN ca_subjects.deleted_at IS 'WS11: tombstone of a deleted data plane replica record (ADR-0049).';
