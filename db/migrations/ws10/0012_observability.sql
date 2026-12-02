-- Component registry and dashboard issues (WS10, section 7.1: components,
-- issues; api/spec/observability.md, IF-1 dashboard and issues; ADR-0030).

-- Registered data plane replicas, rays and control plane replicas.
-- external_key is the replica ID or the ray ID as reported over the
-- Edge API; id is the Admin API ID (the ray ID itself for rays,
-- a new UUIDv7 for replicas).
CREATE TABLE components (
    id               uuid        PRIMARY KEY,
    kind             text        NOT NULL CHECK (kind IN ('controlplane', 'dataplane', 'ray')),
    external_key     text        NOT NULL,
    name             text        NOT NULL,
    version          text        NOT NULL DEFAULT '',
    -- Last reported status (common.v1.ComponentStatus name without prefix).
    status           text        NOT NULL DEFAULT 'unspecified',
    config_revision  bigint      NOT NULL DEFAULT 0,
    ray_group  uuid,
    first_seen_at    timestamptz NOT NULL DEFAULT now(),
    last_seen_at     timestamptz NOT NULL DEFAULT now(),
    -- Set by issue detection while the condition holds, cleared otherwise.
    offline_since    timestamptz,
    behind_since     timestamptz,
    UNIQUE (kind, external_key)
);

-- Tunnels held by each data plane replica, from the latest
-- TunnelRegistryService report (full reports replace the replica's rows).
CREATE TABLE component_tunnels (
    replica_key   text        NOT NULL,
    tunnel_id     text        NOT NULL,
    ray_key text        NOT NULL,
    state         text        NOT NULL CHECK (state IN ('connected', 'draining')),
    connected_at  timestamptz,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (replica_key, tunnel_id)
);
CREATE INDEX component_tunnels_ray_idx ON component_tunnels (ray_key);

-- Metric samples that every control plane replica publishes for the leader's
-- issue detection and the dashboard (webhook call counters, SIEM backlog,
-- session and recording gauges). label is the endpoint ID or ''.
CREATE TABLE observability_samples (
    replica    text             NOT NULL,
    metric     text             NOT NULL,
    label      text             NOT NULL DEFAULT '',
    value      double precision NOT NULL,
    updated_at timestamptz      NOT NULL DEFAULT now(),
    PRIMARY KEY (replica, metric, label)
);

-- Dashboard issues. An issue is open while resolved_at is NULL; at most one
-- open issue exists per dedup_key (category and subject).
CREATE TABLE issues (
    id            uuid        PRIMARY KEY,
    dedup_key     text        NOT NULL,
    category      text        NOT NULL,
    severity      text        NOT NULL CHECK (severity IN ('critical', 'warning', 'info')),
    title         text        NOT NULL,
    detail        text        NOT NULL DEFAULT '',
    subject_type  text,
    subject_id    uuid,
    subject_name  text,
    opened_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    resolved_at   timestamptz
);
CREATE UNIQUE INDEX issues_open_dedup_idx ON issues (dedup_key) WHERE resolved_at IS NULL;
CREATE INDEX issues_list_idx ON issues (resolved_at, opened_at DESC, id DESC);

-- Runtime privileges (ADR-0006). The role is created by the deployment;
-- development databases may lack it. Resolved issues are pruned after a
-- retention period, stale samples and tunnels are deleted.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON components, component_tunnels, observability_samples, issues TO zeroray_app;
    END IF;
END
$$;
