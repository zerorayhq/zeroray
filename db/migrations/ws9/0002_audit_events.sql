-- WS9: append-only audit store (issue #36; FR-AUD-01, FR-AUD-03;
-- specification sections 5.10 and 7.1; api/spec/audit-cef-mapping.md
-- section 2; ADR-0006 item 9; ADR-0020).
--
-- One row per IF-8 event in the single total order of the hash chain. The
-- column "event" holds the RFC 8785 canonical JSON of the stored event,
-- including prev_hash and hash, exactly as hashed; the other columns are
-- copies used for filtering and chain linking.

CREATE TABLE audit_events (
    seq        bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id         uuid        NOT NULL UNIQUE,
    time       timestamptz NOT NULL,
    class      text        NOT NULL CHECK (class IN ('access', 'auth', 'admin', 'system')),
    action     text        NOT NULL,
    outcome    text        NOT NULL CHECK (outcome IN ('success', 'failure')),
    actor_type text        NOT NULL,
    actor_id   text        NOT NULL,
    target_type text,
    target_id  text,
    session_id uuid,
    request_id text,
    component  text        NOT NULL,
    prev_hash  text        NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
    hash       text        NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
    event      text        NOT NULL,
    stored_at  timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE audit_events IS
    'IF-8 audit events, append-only and hash-chained (WS9). The runtime role has INSERT and SELECT only; a trigger refuses UPDATE, DELETE and TRUNCATE for every role.';
COMMENT ON COLUMN audit_events.event IS
    'RFC 8785 canonical JSON of the stored event including prev_hash and hash, exactly as hashed.';

CREATE INDEX audit_events_time_idx    ON audit_events (time);
CREATE INDEX audit_events_actor_idx   ON audit_events (actor_id, seq);
CREATE INDEX audit_events_target_idx  ON audit_events (target_id, seq) WHERE target_id IS NOT NULL;
CREATE INDEX audit_events_session_idx ON audit_events (session_id, seq) WHERE session_id IS NOT NULL;
CREATE INDEX audit_events_class_idx   ON audit_events (class, action, seq);

-- Defense in depth on top of the missing privileges: even the owning
-- migration role cannot change or remove an event without first dropping
-- this trigger in a migration, which is reviewed and checksummed. Retention
-- pruning (M2) will replace the DELETE part with a checkpoint-bounded rule.
CREATE FUNCTION audit_events_refuse_change() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only: % refused', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER audit_events_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_refuse_change();

CREATE TRIGGER audit_events_no_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_refuse_change();

REVOKE ALL ON audit_events FROM PUBLIC;

-- The runtime role gets exactly INSERT and SELECT (ADR-0006 item 9). The
-- role is created by deployment (WS12) before migrations run; databases
-- without it (unit tests that run migrations as a single superuser) skip
-- the grant, which leaves the runtime role with no access at all rather
-- than too much (ADR-0020).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT INSERT, SELECT ON audit_events TO zeroray_app;
    END IF;
END
$$;
