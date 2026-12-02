-- Runtime privileges on the PKI tables of 0003 and 0008 (ADR-0006: the
-- runtime role zeroray_app does not own the schema and gets only what the
-- control plane needs). The role is created by the deployment (WS12); the
-- GRANTs are skipped where it does not exist, such as in development.
--
-- ca_state, ca_subjects and ca_issued_certificates are never deleted from:
-- retired keys, revoked subjects and superseded certificates are marked, so
-- the revocation list and the key history stay auditable. Enrollment tokens
-- are pruned after expiry and server certificates can be deleted by an
-- administrator, so those two tables also get DELETE.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, UPDATE ON ca_state, ca_subjects, ca_issued_certificates TO zeroray_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON enrollment_tokens, certificates TO zeroray_app;
    END IF;
END
$$;
