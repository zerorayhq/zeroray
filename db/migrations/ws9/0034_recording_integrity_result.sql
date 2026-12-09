-- WS9: result and time of the last integrity check of a recording (issue
-- #218; FR-REC-03; specification section 5.12; api/spec/recording.md
-- section 5; Admin API Recording.integrity.verified).
--
-- integrity_verified is true when the last full check found every chunk
-- matching its indexed hash and the hash list matching its audit anchor,
-- false when a check found a mismatch, and NULL until a check ran.
-- integrity_checked_at is the start of that check. The runtime role already
-- has UPDATE on recordings (0014_recordings.sql).
--
-- The constraint is added NOT VALID so that the migration does not scan the
-- whole table under ACCESS EXCLUSIVE: every existing row has both new
-- columns NULL and satisfies it, and inserts and updates are still checked.

ALTER TABLE recordings
    ADD COLUMN integrity_verified   boolean,
    ADD COLUMN integrity_checked_at timestamptz,
    ADD CONSTRAINT recordings_integrity_check_time
        CHECK ((integrity_verified IS NULL) = (integrity_checked_at IS NULL)) NOT VALID;

COMMENT ON COLUMN recordings.integrity_verified IS
    'Result of the last integrity check of the chunk hashes against the audit chain; NULL if not checked yet (FR-REC-03).';
COMMENT ON COLUMN recordings.integrity_checked_at IS
    'Start of the last integrity check whose result is stored; NULL if not checked yet.';
