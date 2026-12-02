-- WS9: recording store index (issue #113; FR-REC-03, FR-REC-04;
-- specification sections 5.12, 6.10 and 7.1; api/spec/recording.md;
-- ADR-0034).
--
-- One row per session recording and one row per stored chunk. The chunk
-- ciphertext lives in object storage under
-- recordings/<recording_id>/<sequence, 10 digits>.chunk; the recording key
-- is stored only wrapped by the master key (NFR-SEC-04). Retention and
-- administrator deletion remove the rows, so the runtime role has DELETE
-- here; the deletions are audited in audit_events (FR-REC-03).

CREATE TABLE recordings (
    id                uuid        PRIMARY KEY,
    session_id        uuid        NOT NULL,
    user_ref          jsonb       NOT NULL,
    user_id           uuid        NOT NULL,
    application_id    uuid        NOT NULL,
    application_name  text,
    protocol          text        NOT NULL CHECK (protocol IN ('rdp', 'vnc', 'ssh', 'telnet')),
    mode              text        NOT NULL CHECK (mode IN ('on', 'required')),
    grant_jti         uuid,
    request_id        text,
    state             text        NOT NULL CHECK (state IN ('recording', 'complete', 'failed')),
    started_at        timestamptz NOT NULL,
    ended_at          timestamptz,
    end_reason        text,
    chunk_count       bigint      NOT NULL DEFAULT 0 CHECK (chunk_count >= 0),
    size_bytes        bigint      NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    chunk_list_sha256 text        CHECK (chunk_list_sha256 ~ '^[0-9a-f]{64}$'),
    audit_event_id    uuid,
    -- A deletion in progress: the ID and the IF-8 JSON of its audit event
    -- (admin.delete or system.recording_delete), claimed before the event
    -- is appended, so that only one deleter audits a recording and an
    -- interrupted deletion is finished with the same event (ADR-0034).
    delete_event_id   uuid,
    delete_event      text,
    CHECK ((delete_event_id IS NULL) = (delete_event IS NULL)),
    wrapped_key       bytea       NOT NULL,
    retention_days    integer     NOT NULL CHECK (retention_days > 0),
    retention_until   timestamptz,
    last_activity_at  timestamptz NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE recordings IS
    'Index of session recordings stored in object storage (WS9, IF-10, ADR-0034). wrapped_key is the recording key sealed by the master key.';

CREATE INDEX recordings_started_idx     ON recordings (started_at DESC, id DESC);
CREATE INDEX recordings_user_idx        ON recordings (user_id, started_at DESC);
CREATE INDEX recordings_application_idx ON recordings (application_id, started_at DESC);
CREATE INDEX recordings_session_idx     ON recordings (session_id);
CREATE INDEX recordings_retention_idx   ON recordings (retention_until) WHERE retention_until IS NOT NULL;
CREATE INDEX recordings_open_idx        ON recordings (last_activity_at) WHERE state = 'recording';

CREATE TABLE recording_chunks (
    recording_id     uuid        NOT NULL REFERENCES recordings (id) ON DELETE CASCADE,
    sequence         bigint      NOT NULL CHECK (sequence >= 0),
    plaintext_sha256 bytea       NOT NULL CHECK (length(plaintext_sha256) = 32),
    plaintext_bytes  integer     NOT NULL CHECK (plaintext_bytes > 0),
    ciphertext_bytes integer     NOT NULL CHECK (ciphertext_bytes > 16),
    first_frame_at   timestamptz,
    last_frame_at    timestamptz,
    stored_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (recording_id, sequence)
);

COMMENT ON TABLE recording_chunks IS
    'Plaintext hash and sizes of every stored recording chunk (WS9, IF-10, api/spec/recording.md section 5).';

REVOKE ALL ON recordings, recording_chunks FROM PUBLIC;

-- Conditional grant (ADR-0006 item 9, ADR-0020 item 6).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON recordings, recording_chunks TO zeroray_app;
    END IF;
END
$$;
