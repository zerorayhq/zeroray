-- WS1 control plane core tables (issue #30, specification sections 5.1 and
-- 7.1, ADR-0016, ADR-0017).
--
-- applications, ray_groups, rays: published applications and
-- the ray groups that serve them (FR-ADM-03, FR-CON-04). The
-- ray tables belong to WS1 by coordinator decision on issue #30.
-- settings: system settings as key and JSON value.
-- config_revisions: the monotonically increasing configuration revision
-- distributed over WatchConfig (section 5.1).
-- audit_outbox: audit events written in the same transaction as the admin
-- change, and events reported by data planes and rays, until they are
-- forwarded to the audit store (FR-AUD-02, ADR-0016). The event JSON is kept
-- byte for byte as written.
-- dataplane_tunnel_reports: the latest tunnel report of every data plane
-- replica, from which every control plane replica builds the same tunnel
-- map (section 5.4, ADR-0017).
--
-- Every row version starts at 1 and is incremented on each change; the
-- Admin API derives ETags from it (optimistic concurrency, section 6.1).

CREATE TABLE ray_groups (
    id          uuid        PRIMARY KEY,
    name        text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    description text        CHECK (char_length(description) <= 500),
    row_version bigint      NOT NULL DEFAULT 1,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ray_groups_name_key ON ray_groups (lower(name));

CREATE TABLE rays (
    id                      uuid        PRIMARY KEY,
    ray_group_id      uuid        NOT NULL REFERENCES ray_groups (id),
    name                    text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    description             text        CHECK (char_length(description) <= 500),
    hostname                text,
    software_version        text,
    -- Administrative state: active, disabled or revoked (FR-CON-05). The
    -- online, offline and draining states of the API come from the tunnel map.
    admin_state             text        NOT NULL DEFAULT 'active'
                                        CHECK (admin_state IN ('active', 'disabled', 'revoked')),
    certificate_serial      text,
    certificate_not_after   timestamptz,
    certificate_renew_after timestamptz,
    enrolled_at             timestamptz,
    last_seen_at            timestamptz,
    revoked_at              timestamptz,
    revocation_reason       text,
    row_version             bigint      NOT NULL DEFAULT 1,
    created_at              timestamptz NOT NULL DEFAULT now(),
    updated_at              timestamptz NOT NULL DEFAULT now(),
    CHECK ((admin_state = 'revoked') = (revoked_at IS NOT NULL))
);
CREATE INDEX rays_group_idx ON rays (ray_group_id);

CREATE TABLE applications (
    id                 uuid        PRIMARY KEY,
    name               text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    description        text        CHECK (char_length(description) <= 500),
    slug               text        NOT NULL CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    protocol           text        NOT NULL CHECK (protocol IN ('http', 'https', 'rdp', 'vnc', 'ssh', 'telnet')),
    target_host        text        NOT NULL CHECK (char_length(target_host) BETWEEN 1 AND 253),
    target_port        integer     NOT NULL CHECK (target_port BETWEEN 1 AND 65535),
    ray_group_id uuid        NOT NULL REFERENCES ray_groups (id),
    -- Policy assigned by a Policy Administrator (section 5.9). No foreign key:
    -- policies belong to WS3 (section 7.1). NULL means unreachable (FR-POL-01).
    policy_id          uuid,
    enabled            boolean     NOT NULL DEFAULT true,
    -- Non-secret protocol options as the Admin API representation.
    http_options       jsonb,
    remote_options     jsonb,
    -- RemoteCredentials (protobuf) sealed with internal/platform/envelope
    -- under the PKCS#11 master key (NFR-SEC-04, FR-ACC-06), bound to the row.
    credentials_sealed bytea,
    password_set       boolean     NOT NULL DEFAULT false,
    private_key_set    boolean     NOT NULL DEFAULT false,
    row_version        bigint      NOT NULL DEFAULT 1,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX applications_slug_key ON applications (slug);
CREATE INDEX applications_group_idx ON applications (ray_group_id);
CREATE INDEX applications_policy_idx ON applications (policy_id);

CREATE TABLE settings (
    key         text        PRIMARY KEY,
    value       jsonb       NOT NULL,
    row_version bigint      NOT NULL DEFAULT 1,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE config_revisions (
    revision   bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    reason     text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_outbox (
    seq        bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id   uuid        NOT NULL UNIQUE,
    event_json bytea       NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- Set when the audit store refused the event as not conforming to
    -- IF-8: the row is kept for repair and no longer forwarded.
    rejected_at     timestamptz,
    rejection       text
);
CREATE INDEX audit_outbox_rejected_idx ON audit_outbox (rejected_at) WHERE rejected_at IS NOT NULL;

CREATE TABLE dataplane_tunnel_reports (
    replica_id           text        PRIMARY KEY,
    peer_address         text        NOT NULL,
    -- Serialized zeroray.edge.v1.ReportTunnelsRequest (last full state).
    report               bytea       NOT NULL,
    controlplane_replica text        NOT NULL,
    updated_at           timestamptz NOT NULL DEFAULT now()
);

-- Generation counter of the tunnel map (TunnelMap.generation).
CREATE SEQUENCE tunnel_map_generation;

-- The runtime role reads and writes these tables (ADR-0006 item 9). The
-- role is created by the deployment; development databases may lack it.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON
            ray_groups, rays, applications, settings,
            config_revisions, audit_outbox, dataplane_tunnel_reports
            TO zeroray_app;
        GRANT USAGE, SELECT ON SEQUENCE
            config_revisions_revision_seq, audit_outbox_seq_seq, tunnel_map_generation
            TO zeroray_app;
    END IF;
END
$$;
