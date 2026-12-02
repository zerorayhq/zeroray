-- WS1: the control plane's readiness check "database" passes only when all
-- migrations are applied (api/spec/observability.md section 2.2, #139), so
-- the runtime role reads the version column of the bookkeeping table
-- (ADR-0006: the runtime role gets only the privileges it uses). Applying
-- migrations stays with the migration role.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT (version) ON schema_migrations TO zeroray_app;
    END IF;
END
$$;
