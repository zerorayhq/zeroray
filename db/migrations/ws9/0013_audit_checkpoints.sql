-- WS9: signed audit checkpoints (issue #113; FR-AUD-03; specification
-- sections 5.10 and 7.1; api/spec/audit-cef-mapping.md section 2.1;
-- ADR-0009, ADR-0033).
--
-- Every system.checkpoint event is stored twice: in audit_events as part of
-- the chain, and here as an index row that verification and the future
-- retention job use to find the checkpoint that covers a chain position.
-- The row is written in the same transaction as the event.

CREATE TABLE audit_checkpoints (
    event_id         uuid        PRIMARY KEY,
    event_seq        bigint      NOT NULL UNIQUE,
    time             timestamptz NOT NULL,
    through_event_id uuid        NOT NULL,
    through_seq      bigint      NOT NULL,
    through_hash     text        NOT NULL CHECK (through_hash ~ '^[0-9a-f]{64}$'),
    event_count      bigint      NOT NULL CHECK (event_count > 0),
    hash             text        NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
    CHECK (through_seq < event_seq)
);

COMMENT ON TABLE audit_checkpoints IS
    'Index of the signed system.checkpoint events in audit_events (WS9, ADR-0009, ADR-0033). Append-only.';

CREATE INDEX audit_checkpoints_through_hash_idx ON audit_checkpoints (through_hash);

-- Same defense in depth as audit_events (ADR-0020 item 5), with its own
-- function so the error names this table.
CREATE FUNCTION audit_checkpoints_refuse_change() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only: % refused', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER audit_checkpoints_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_checkpoints
    FOR EACH ROW EXECUTE FUNCTION audit_checkpoints_refuse_change();

CREATE TRIGGER audit_checkpoints_no_truncate
    BEFORE TRUNCATE ON audit_checkpoints
    FOR EACH STATEMENT EXECUTE FUNCTION audit_checkpoints_refuse_change();

REVOKE ALL ON audit_checkpoints FROM PUBLIC;

-- Conditional grant (ADR-0006 item 9, ADR-0020 item 6).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT INSERT, SELECT ON audit_checkpoints TO zeroray_app;
    END IF;
END
$$;
