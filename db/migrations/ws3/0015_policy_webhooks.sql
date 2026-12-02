-- WS3 webhook rule (issue #109, FR-POL-05, IF-9 webhook.yaml): webhook
-- endpoints of the Admin API, the verdict cache per user and endpoint, the
-- decisions whose verdict an external system may push later, the delivery
-- IDs of pushes for replay protection, and the session user's identity on
-- grants so a pushed deny for a user finds that user's grants
-- (specification sections 6.9, 7.1, 7.5; ADR-0036). Only WS3 writes these
-- tables.

CREATE TABLE webhook_endpoints (
    id                      uuid PRIMARY KEY,
    name                    text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    url                     text NOT NULL CHECK (url LIKE 'https://%'),
    hmac_secret             bytea,
    ca_bundle_pem           text NOT NULL DEFAULT '',
    timeout_ms              integer NOT NULL CHECK (timeout_ms BETWEEN 100 AND 30000),
    default_ttl_seconds     integer NOT NULL CHECK (default_ttl_seconds BETWEEN 1 AND 86400),
    inbound_auth            text NOT NULL CHECK (inbound_auth IN ('hmac', 'mutual_tls')),
    inbound_client_identity text NOT NULL DEFAULT '',
    inbound_client_ca_pem   text NOT NULL DEFAULT '',
    last_success_at         timestamptz,
    last_error_at           timestamptz,
    last_error              text,
    revision                integer NOT NULL CHECK (revision >= 1),
    created_at              timestamptz NOT NULL,
    updated_at              timestamptz NOT NULL,
    updated_by              text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX webhook_endpoints_name_key ON webhook_endpoints (lower(name));
COMMENT ON TABLE webhook_endpoints IS 'IF-1 webhook-endpoints resource; hmac_secret is sealed with the envelope (NFR-SEC-04).';

CREATE TABLE webhook_verdicts (
    endpoint_id uuid NOT NULL REFERENCES webhook_endpoints (id) ON DELETE CASCADE,
    idp_id      uuid NOT NULL,
    subject     text NOT NULL,
    state       text NOT NULL CHECK (state IN ('allow', 'deny', 'pending', 'error')),
    reason      text NOT NULL DEFAULT '',
    expires_at  timestamptz NOT NULL,
    updated_at  timestamptz NOT NULL,
    PRIMARY KEY (endpoint_id, idp_id, subject)
);
CREATE INDEX webhook_verdicts_expires_at ON webhook_verdicts (expires_at);
COMMENT ON TABLE webhook_verdicts IS 'Verdict cache per endpoint and user (IdP, subject); pending marks a call in flight.';

CREATE TABLE webhook_decisions (
    decision_id uuid PRIMARY KEY,
    endpoint_id uuid NOT NULL REFERENCES webhook_endpoints (id) ON DELETE CASCADE,
    idp_id      uuid NOT NULL,
    subject     text NOT NULL,
    expires_at  timestamptz NOT NULL
);
CREATE INDEX webhook_decisions_expires_at ON webhook_decisions (expires_at);
COMMENT ON TABLE webhook_decisions IS 'Decisions that started a webhook call, so a push by decision_id finds its endpoint and user.';

CREATE TABLE webhook_deliveries (
    endpoint_id uuid NOT NULL,
    delivery_id uuid NOT NULL,
    received_at timestamptz NOT NULL,
    PRIMARY KEY (endpoint_id, delivery_id)
);
CREATE INDEX webhook_deliveries_received_at ON webhook_deliveries (received_at);
COMMENT ON TABLE webhook_deliveries IS 'Delivery IDs of signed pushes from the last 10 minutes; repeats are rejected (webhook.yaml).';

ALTER TABLE access_grants ADD COLUMN idp_id uuid, ADD COLUMN subject text;
CREATE INDEX access_grants_user_identity ON access_grants (idp_id, subject);
COMMENT ON COLUMN access_grants.subject IS 'Subject at idp_id of the session user, for pushed webhook denies by user (IF-9).';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON webhook_endpoints TO zeroray_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON webhook_verdicts TO zeroray_app;
        GRANT SELECT, INSERT, DELETE ON webhook_decisions TO zeroray_app;
        GRANT SELECT, INSERT, DELETE ON webhook_deliveries TO zeroray_app;
    END IF;
END
$$;
