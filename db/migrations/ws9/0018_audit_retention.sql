-- WS9: audit retention pruning bounded by signed checkpoints (issue #113;
-- FR-AUD-03; specification section 5.10; api/spec/audit-cef-mapping.md
-- section 2; ADR-0040).
--
-- The runtime role still has no DELETE on audit_events. Pruning goes
-- through audit_prune(), a SECURITY DEFINER function that deletes only the
-- events up to and including a checkpoint's through event, only when the
-- remaining chain stays linked to that checkpoint, and never anything
-- stored less than 30 days ago (the settings minimum), whatever the caller
-- asks for.

-- stored_at is the database's own clock, taken per statement: a caller
-- cannot backdate an event to make it look old enough to prune, not even
-- by holding a transaction open (now() is the transaction start). seq must come from the identity
-- sequence: INSERT ... OVERRIDING SYSTEM VALUE could otherwise place a
-- forged checkpoint far ahead of the chain, covering events of any age.
-- The identity default is evaluated for each row before this trigger, so a
-- generated seq always equals currval in this session. The function runs
-- with the owner's rights because the runtime role has no privilege on the
-- sequence; currval itself is per session.
CREATE FUNCTION audit_events_stamp() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    generated bigint;
BEGIN
    BEGIN
        generated := pg_catalog.currval(pg_catalog.pg_get_serial_sequence('public.audit_events', 'seq'));
    EXCEPTION WHEN object_not_in_prerequisite_state THEN
        generated := NULL;
    END;
    IF generated IS DISTINCT FROM NEW.seq THEN
        RAISE EXCEPTION 'audit_events: seq is assigned by the database' USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.stored_at := pg_catalog.statement_timestamp();
    RETURN NEW;
END
$$;

REVOKE ALL ON FUNCTION audit_events_stamp() FROM PUBLIC;

CREATE TRIGGER audit_events_stamp
    BEFORE INSERT ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_stamp();

-- The append-only triggers let DELETE through only inside audit_prune(),
-- which sets the transaction-local flag. A role without DELETE privilege
-- (the runtime role) cannot delete with or without the flag; UPDATE and
-- TRUNCATE stay refused for every role.
CREATE OR REPLACE FUNCTION audit_events_refuse_change() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('zeroray.audit_prune', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION '% is append-only: % refused', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE OR REPLACE FUNCTION audit_checkpoints_refuse_change() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('zeroray.audit_prune', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION '% is append-only: % refused', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END
$$;

-- audit_prune deletes the events up to and including the through event of
-- checkpoint p_checkpoint and the index rows of the checkpoints among them.
-- It returns the number of events deleted (0 when already pruned).
--
-- It runs with the owner's rights, so every object is schema-qualified and
-- pg_temp is searched last: a caller cannot shadow a table with a
-- temporary one. The index row must describe a real system.checkpoint
-- event of the chain (the runtime role can insert index rows), whose
-- details match the row, and must cover only events before it.
CREATE FUNCTION audit_prune(p_checkpoint uuid) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    c          public.audit_checkpoints%ROWTYPE;
    cp_stored  timestamptz;
    cp_event   jsonb;
    through_h  text;
    through_id uuid;
    next_prev  text;
    n          bigint;
BEGIN
    SELECT * INTO c FROM public.audit_checkpoints WHERE event_id = p_checkpoint;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'audit_prune: unknown checkpoint %', p_checkpoint USING ERRCODE = 'no_data_found';
    END IF;
    IF c.event_seq IS NULL OR c.through_seq IS NULL OR c.through_hash IS NULL OR c.hash IS NULL
       OR c.through_event_id IS NULL OR c.event_count IS NULL OR c.through_seq >= c.event_seq THEN
        RAISE EXCEPTION 'audit_prune: checkpoint % index row is invalid', p_checkpoint USING ERRCODE = 'data_exception';
    END IF;
    SELECT stored_at, event::jsonb INTO cp_stored, cp_event FROM public.audit_events
        WHERE id = c.event_id AND seq = c.event_seq AND hash = c.hash
          AND class = 'system' AND action = 'checkpoint';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'audit_prune: checkpoint % is not in the chain', p_checkpoint USING ERRCODE = 'data_exception';
    END IF;
    IF cp_event->'details'->>'through_event_id' IS DISTINCT FROM c.through_event_id::text
       OR cp_event->'details'->>'through_hash' IS DISTINCT FROM c.through_hash
       OR cp_event->'details'->>'event_count' IS DISTINCT FROM c.event_count::text THEN
        RAISE EXCEPTION 'audit_prune: checkpoint % does not match its index row', p_checkpoint
            USING ERRCODE = 'data_exception';
    END IF;
    -- Neither the checkpoint nor any event it covers may be younger than
    -- the 30-day minimum. The second check does not trust seq order to
    -- imply storage order.
    IF cp_stored >= now() - interval '30 days' THEN
        RAISE EXCEPTION 'audit_prune: checkpoint % is within the 30-day minimum retention', p_checkpoint
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF EXISTS (SELECT 1 FROM public.audit_events
               WHERE seq <= c.through_seq AND stored_at >= now() - interval '30 days') THEN
        RAISE EXCEPTION 'audit_prune: checkpoint % covers events within the 30-day minimum retention', p_checkpoint
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT hash, id INTO through_h, through_id FROM public.audit_events WHERE seq = c.through_seq;
    IF FOUND AND (through_h <> c.through_hash OR through_id <> c.through_event_id) THEN
        RAISE EXCEPTION 'audit_prune: through event of checkpoint % does not match', p_checkpoint
            USING ERRCODE = 'data_exception';
    END IF;
    SELECT prev_hash INTO next_prev FROM public.audit_events WHERE seq > c.through_seq ORDER BY seq LIMIT 1;
    IF next_prev IS DISTINCT FROM c.through_hash THEN
        RAISE EXCEPTION 'audit_prune: the chain after checkpoint % does not link to it', p_checkpoint
            USING ERRCODE = 'data_exception';
    END IF;
    PERFORM pg_catalog.set_config('zeroray.audit_prune', 'on', true);
    DELETE FROM public.audit_events WHERE seq <= c.through_seq;
    GET DIAGNOSTICS n = ROW_COUNT;
    DELETE FROM public.audit_checkpoints WHERE event_seq <= c.through_seq;
    PERFORM pg_catalog.set_config('zeroray.audit_prune', 'off', true);
    RETURN n;
END
$$;

COMMENT ON FUNCTION audit_prune(uuid) IS
    'Checkpoint-bounded audit retention pruning (WS9, ADR-0040). The only way to delete audit events.';

REVOKE ALL ON FUNCTION audit_prune(uuid) FROM PUBLIC;

-- Conditional grant (ADR-0006 item 9, ADR-0020 item 6).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT EXECUTE ON FUNCTION audit_prune(uuid) TO zeroray_app;
    END IF;
END
$$;
