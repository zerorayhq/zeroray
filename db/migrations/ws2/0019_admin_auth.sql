-- WS2 admin authentication (issue #108; specification sections 5.2 and 8.3;
-- ADR-0044). Admin OIDC sessions use the sessions table of 0007 with kind
-- 'admin'. The local break-glass System Administrator account has no shadow
-- user and no identity provider, so its sessions and its lockout state live
-- in two tables of their own. Tokens are stored as SHA-256 hashes only
-- (section 8.2); the account's password hash and TOTP secret come from the
-- environment and are never stored here.

-- Singleton row (id = 1): consecutive failed logins, the lockout end and the
-- last accepted TOTP time step, so that one code works once (RFC 6238
-- section 5.2) across all control plane replicas.
CREATE TABLE break_glass_state (
    id               smallint PRIMARY KEY CHECK (id = 1),
    failed_attempts  integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    locked_until     timestamptz,
    last_totp_step   bigint NOT NULL DEFAULT 0
);
INSERT INTO break_glass_state (id) VALUES (1);

CREATE TABLE break_glass_sessions (
    id               uuid PRIMARY KEY,
    token_sha256     bytea NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
    client_ip        text NOT NULL DEFAULT '',
    user_agent       text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL,
    last_seen_at     timestamptz NOT NULL,
    idle_expires_at  timestamptz NOT NULL,
    expires_at       timestamptz NOT NULL,
    ended_at         timestamptz,
    ended_reason     text CHECK (ended_reason IN ('logout', 'idle_timeout', 'lifetime', 'disabled')),
    CHECK ((ended_at IS NULL) = (ended_reason IS NULL))
);
CREATE INDEX break_glass_sessions_active_expiry_idx ON break_glass_sessions (LEAST(idle_expires_at, expires_at))
    WHERE ended_at IS NULL;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON break_glass_sessions TO zeroray_app;
        GRANT SELECT, UPDATE ON break_glass_state TO zeroray_app;
    END IF;
END
$$;
