-- WS9: SIEM export destinations and delivery cursors (issue #113;
-- FR-AUD-04; specification sections 5.10 and 7.1;
-- api/spec/audit-cef-mapping.md section 3; ADR-0037).

CREATE TABLE siem_destinations (
    id                uuid        PRIMARY KEY,
    name              text        NOT NULL UNIQUE,
    host              text        NOT NULL,
    port              integer     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    transport         text        NOT NULL CHECK (transport IN ('tcp_tls', 'udp')),
    format            text        NOT NULL CHECK (format IN ('cef', 'kv')),
    classes           text[]      NOT NULL DEFAULT '{}',
    tls_server_name   text,
    tls_ca_bundle_pem text,
    enabled           boolean     NOT NULL DEFAULT true,
    version           bigint      NOT NULL DEFAULT 1,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE siem_destinations IS
    'Syslog destinations of the audit export (WS9, FR-AUD-04). version is the ETag.';

-- One cursor per destination: the chain position (audit_events.seq) up to
-- which events were delivered. Delivery is at least once and in chain
-- order (ADR-0037).
CREATE TABLE siem_cursors (
    destination_id uuid        PRIMARY KEY REFERENCES siem_destinations (id) ON DELETE CASCADE,
    last_seq       bigint      NOT NULL,
    last_event_id  uuid,
    last_sent_at   timestamptz,
    last_error     text,
    last_error_at  timestamptz,
    updated_at     timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE siem_cursors IS
    'Delivery cursor per SIEM destination (WS9, ADR-0037).';

REVOKE ALL ON siem_destinations, siem_cursors FROM PUBLIC;

-- Conditional grant (ADR-0006 item 9, ADR-0020 item 6).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON siem_destinations, siem_cursors TO zeroray_app;
    END IF;
END
$$;
