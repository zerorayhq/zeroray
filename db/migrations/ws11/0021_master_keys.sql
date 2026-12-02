-- WS11 master key rotation (issue #114, contract #131, specification
-- sections 5.14 and 8.2, FR-CRT-04, ADR-0046).

-- master_keys: the envelope master keys of the installation, by token label.
-- The row with deactivated_at IS NULL is the current key: every control
-- plane replica seals new values under it (replicas follow it within one
-- poll interval). Older keys stay in the token, and readable, until an
-- operator retires them. The rotation state lives on the current key's row:
-- re-wrapping starts after switch_after (every replica has switched by then)
-- and rewrap_finished_at is set when a complete pass left only the values
-- listed in rewrap_failed under older keys. Labels and row keys only; no key
-- material is stored here.
CREATE TABLE master_keys (
    label              text PRIMARY KEY CHECK (length(label) BETWEEN 1 AND 255),
    created_at         timestamptz NOT NULL DEFAULT now(),
    activated_at       timestamptz NOT NULL,
    deactivated_at     timestamptz,
    switch_after       timestamptz,
    rewrap_finished_at timestamptz,
    rewrap_remaining   integer CHECK (rewrap_remaining >= 0),
    rewrap_failed      text[]      NOT NULL DEFAULT '{}',
    retired_at         timestamptz,
    CHECK (retired_at IS NULL OR deactivated_at IS NOT NULL)
);
CREATE UNIQUE INDEX master_keys_one_current ON master_keys ((true)) WHERE deactivated_at IS NULL;
COMMENT ON TABLE master_keys IS 'WS11: envelope master key labels, the current key and the re-wrap state of a rotation.';

-- Runtime privileges (ADR-0006). Rotation re-wraps ACME account keys in
-- place, so the runtime role may update key_sealed (and nothing else) there.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, UPDATE ON master_keys TO zeroray_app;
        GRANT UPDATE (key_sealed) ON acme_accounts TO zeroray_app;
    END IF;
END
$$;
