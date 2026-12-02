-- WS1 application revocation outbox (issue #30, FR-POL-01, ADR-0024).
--
-- application_revocations: applications whose access grants must be
-- revoked through GrantRevoker.RevokeApplication because the application
-- was deleted or disabled, or its target or ray group changed. A row
-- is written in the same transaction as the change and deleted once the
-- revocation succeeded, so a revocation is never lost to a crash or to an
-- unavailable policy engine. There is no foreign key: the row outlives a
-- deleted application.

CREATE TABLE application_revocations (
    seq            bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    application_id uuid        NOT NULL,
    -- zeroray.edge.v1.RevocationReason value.
    reason         integer     NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, DELETE ON application_revocations TO zeroray_app;
        GRANT USAGE, SELECT ON SEQUENCE application_revocations_seq_seq TO zeroray_app;
    END IF;
END
$$;
