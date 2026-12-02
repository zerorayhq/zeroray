-- Reusable data plane join tokens (section 5.13, issue #64): joins are
-- counted, and deleting a token revokes it instead of removing the row.
ALTER TABLE enrollment_tokens
    ADD COLUMN use_count integer NOT NULL DEFAULT 0 CHECK (use_count >= 0),
    ADD COLUMN revoked_at timestamptz;

UPDATE enrollment_tokens SET use_count = 1 WHERE used_at IS NOT NULL;

-- A data plane token used before this migration was issued as single use;
-- keep that meaning instead of making it reusable again.
UPDATE enrollment_tokens SET revoked_at = used_at WHERE kind = 'dataplane' AND used_at IS NOT NULL;
