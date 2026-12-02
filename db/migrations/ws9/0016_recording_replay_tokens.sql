-- WS9: recording replay tokens (issue #125; FR-REC-04; IF-1
-- POST /recordings/{id}:replay and GET /recordings/{id}/stream;
-- api/spec/recording.md section 6; ADR-0034).
--
-- A replay token is 256 random bits returned once by the audited start
-- call. Only its SHA-256 is stored, bound to the recording and to the
-- caller (principal type and ID, and the admin session for admin users),
-- valid for at most one hour.

CREATE TABLE recording_replay_tokens (
    token_hash     bytea       PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    replay_id      uuid        NOT NULL UNIQUE,
    recording_id   uuid        NOT NULL REFERENCES recordings (id) ON DELETE CASCADE,
    principal_type text        NOT NULL,
    principal_id   text        NOT NULL,
    session_id     text        NOT NULL DEFAULT '',
    expires_at     timestamptz NOT NULL,
    created_at     timestamptz NOT NULL,
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '1 hour')
);

COMMENT ON TABLE recording_replay_tokens IS
    'Hashed replay tokens bound to a recording and a caller (WS9, FR-REC-04). The token itself is never stored.';

CREATE INDEX recording_replay_tokens_expiry_idx ON recording_replay_tokens (expires_at);

REVOKE ALL ON recording_replay_tokens FROM PUBLIC;

-- Conditional grant (ADR-0006 item 9, ADR-0020 item 6).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, DELETE ON recording_replay_tokens TO zeroray_app;
    END IF;
END
$$;
