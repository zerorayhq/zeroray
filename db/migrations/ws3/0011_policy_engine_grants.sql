-- Runtime privileges of zeroray_app on the WS3 tables (issue #87,
-- ADR-0006): exactly what PGStore uses, nothing more. Policies are created,
-- updated and deleted through the Admin API; versions are append-only (rows
-- go only through ON DELETE CASCADE, which runs with the owner's rights);
-- grants and revocations are inserted, read and pruned. The role is created by
-- the deployment (WS12) before migrations run; the GRANTs are skipped when it
-- does not exist, as in development databases without separate roles.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON policies TO zeroray_app;
        GRANT SELECT, INSERT ON policy_versions TO zeroray_app;
        GRANT SELECT, INSERT, DELETE ON access_grants TO zeroray_app;
        GRANT SELECT, INSERT, DELETE ON revocations TO zeroray_app;
        GRANT USAGE ON SEQUENCE revocations_sequence_seq TO zeroray_app;
    END IF;
END
$$;
