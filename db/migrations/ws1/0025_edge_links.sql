-- WS1: the edge links every control plane replica holds to data plane
-- replicas (IF-1 DataPlane state, last_seen_at and edge_links; ADR-0049,
-- ADR-0063). Each replica rewrites its own rows every few seconds: up is
-- true while it holds the link, updated_at is the last time it reported
-- the link as held. A row whose updated_at is older than a few report
-- intervals belongs to a replica that stopped, and its link counts as
-- gone. Rows are pruned after 30 days.
CREATE TABLE edge_links (
    dataplane_replica    text        NOT NULL CHECK (char_length(dataplane_replica) BETWEEN 1 AND 253),
    controlplane_replica text        NOT NULL CHECK (char_length(controlplane_replica) BETWEEN 1 AND 253),
    up                   boolean     NOT NULL,
    connected_since      timestamptz NOT NULL,
    updated_at           timestamptz NOT NULL,
    PRIMARY KEY (dataplane_replica, controlplane_replica)
);
CREATE INDEX edge_links_controlplane_idx ON edge_links (controlplane_replica);

COMMENT ON TABLE edge_links IS 'WS1: edge links held by control plane replicas to data plane replicas (ADR-0063).';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON edge_links TO zeroray_app;
    END IF;
END
$$;
