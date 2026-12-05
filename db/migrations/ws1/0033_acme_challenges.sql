-- WS1: pending ACME TLS-ALPN-01 challenges and the configuration streams of
-- the data plane replicas (ADR-0053, ADR-0076).
--
-- acme_challenges: the challenges that every data plane replica answers on
--   port 443 (IF-2 ConfigSnapshot.acme_challenges). WS11's ACME client adds
--   a row through the challenge publisher before it tells the ACME server
--   that the challenge is ready, and removes it when the authorization is
--   final. Rows whose expires_at has passed are never distributed; the next
--   publish removes them. key_authorization is public by design (RFC 8555
--   section 8.1) and no private key is stored.
--
-- config_streams: the WatchConfig streams each control plane replica holds,
--   with the capabilities the data plane replica advertised in
--   WatchConfigRequest.capabilities. Each control plane replica rewrites its
--   own rows every few seconds and removes a row when the last stream of
--   that data plane replica ends. A row whose updated_at is older than a few
--   report intervals belongs to a replica that stopped and does not count as
--   connected. The challenge publisher reads it to apply the capability gate
--   and to know whose acknowledgement to wait for.
--
-- dataplane_tunnel_reports.config_revision: the configuration revision the
--   replica named in its latest tunnel report (ReportTunnelsRequest
--   .config_revision), the acknowledgement the publisher waits for. Existing
--   rows start at 0 and are rewritten by the next report.
CREATE TABLE acme_challenges (
    host              text        NOT NULL CHECK (char_length(host) BETWEEN 1 AND 253 AND host = lower(host) AND position('*' IN host) = 0),
    token             text        NOT NULL CHECK (char_length(token) BETWEEN 1 AND 256),
    -- IF-2 AcmeChallengeType number (2: TLS-ALPN-01).
    type              smallint    NOT NULL CHECK (type > 0),
    key_authorization text        NOT NULL CHECK (char_length(key_authorization) BETWEEN 1 AND 512),
    expires_at        timestamptz NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (host, token)
);

CREATE TABLE config_streams (
    dataplane_replica    text        NOT NULL CHECK (char_length(dataplane_replica) BETWEEN 1 AND 253),
    controlplane_replica text        NOT NULL CHECK (char_length(controlplane_replica) BETWEEN 1 AND 253),
    capabilities         text[]      NOT NULL DEFAULT '{}',
    updated_at           timestamptz NOT NULL,
    PRIMARY KEY (dataplane_replica, controlplane_replica)
);
CREATE INDEX config_streams_controlplane_idx ON config_streams (controlplane_replica);

-- The runtime role already has UPDATE on dataplane_tunnel_reports (0005).
ALTER TABLE dataplane_tunnel_reports ADD COLUMN config_revision bigint NOT NULL DEFAULT 0 CHECK (config_revision >= 0);

COMMENT ON TABLE acme_challenges IS 'WS1: pending ACME TLS-ALPN-01 challenges distributed to the data planes (ADR-0053).';
COMMENT ON TABLE config_streams IS 'WS1: WatchConfig streams held by control plane replicas, with data plane capabilities (ADR-0076).';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON acme_challenges, config_streams TO zeroray_app;
    END IF;
END
$$;
