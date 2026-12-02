-- WS2 identity and sessions (issue #31; specification sections 5.2, 7.1, 8.2;
-- ADR-0018). Tables owned by WS2: identity_providers, users, groups,
-- user_groups, sessions, login_transactions, api_tokens, admin_role_mappings,
-- identity_outbox. No secret is stored in plain text: client secrets, refresh
-- tokens and PKCE verifiers are sealed with internal/platform/envelope
-- (NFR-SEC-04); session IDs, API tokens, login state and browser bindings are
-- stored as SHA-256 hashes (section 8.2).

CREATE TABLE identity_providers (
    id                          uuid PRIMARY KEY,
    display_name                text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 100),
    type                        text NOT NULL CHECK (type IN ('entra', 'keycloak')),
    issuer                      text NOT NULL,
    client_id                   text NOT NULL,
    client_secret_sealed        bytea NOT NULL,
    scopes                      text[] NOT NULL,
    claims                      jsonb NOT NULL,
    entra                       jsonb,
    email_domains               text[] NOT NULL DEFAULT '{}',
    admin_client_id             text,
    admin_client_secret_sealed  bytea,
    enabled                     boolean NOT NULL,
    created_at                  timestamptz NOT NULL,
    updated_at                  timestamptz NOT NULL,
    version                     bigint NOT NULL DEFAULT 1,
    CHECK ((type = 'entra') = (entra IS NOT NULL)),
    CHECK ((admin_client_id IS NULL) = (admin_client_secret_sealed IS NULL))
);

-- Shadow users and groups keyed by (idp_id, subject) and (idp_id,
-- external_id) (section 5.2): identical subjects at different identity
-- providers are different users.
CREATE TABLE users (
    id            uuid PRIMARY KEY,
    idp_id        uuid NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    subject       text NOT NULL,
    username      text NOT NULL DEFAULT '',
    display_name  text NOT NULL DEFAULT '',
    email         text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL,
    last_seen_at  timestamptz NOT NULL,
    UNIQUE (idp_id, subject)
);

CREATE TABLE groups (
    id            uuid PRIMARY KEY,
    idp_id        uuid NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    external_id   text NOT NULL,
    display_name  text NOT NULL,
    created_at    timestamptz NOT NULL,
    last_seen_at  timestamptz NOT NULL,
    UNIQUE (idp_id, external_id)
);

CREATE TABLE user_groups (
    user_id   uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    group_id  uuid NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);
CREATE INDEX user_groups_group_idx ON user_groups (group_id);

-- One row per portal or admin session. token_sha256 is the SHA-256 of the
-- opaque session token; the token itself is never stored.
CREATE TABLE sessions (
    id                    uuid PRIMARY KEY,
    token_sha256          bytea NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
    kind                  text NOT NULL CHECK (kind IN ('portal', 'admin')),
    user_id               uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    idp_id                uuid NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    amr                   text[] NOT NULL DEFAULT '{}',
    acr                   text NOT NULL DEFAULT '',
    client_ip             text NOT NULL DEFAULT '',
    user_agent            text NOT NULL DEFAULT '',
    context_sha256        bytea NOT NULL,
    created_at            timestamptz NOT NULL,
    last_seen_at          timestamptz NOT NULL,
    idle_expires_at       timestamptz NOT NULL,
    expires_at            timestamptz NOT NULL,
    refresh_token_sealed  bytea,
    next_refresh_at       timestamptz,
    last_refresh_at       timestamptz NOT NULL,
    ended_at              timestamptz,
    ended_reason          text CHECK (ended_reason IN
                            ('logout', 'idle_timeout', 'lifetime', 'terminated', 'refresh_failed', 'revoked')),
    CHECK ((ended_at IS NULL) = (ended_reason IS NULL))
);
CREATE INDEX sessions_user_idx ON sessions (user_id);
CREATE INDEX sessions_idp_idx ON sessions (idp_id);
CREATE INDEX sessions_created_idx ON sessions (created_at DESC, id DESC);
CREATE INDEX sessions_active_expiry_idx ON sessions (LEAST(idle_expires_at, expires_at)) WHERE ended_at IS NULL;
CREATE INDEX sessions_refresh_idx ON sessions (next_refresh_at) WHERE ended_at IS NULL AND next_refresh_at IS NOT NULL;

-- Pending OIDC logins (state, nonce, PKCE; section 8.3). A row is deleted
-- when the callback consumes it, so a state value works once.
CREATE TABLE login_transactions (
    state_sha256            bytea PRIMARY KEY CHECK (octet_length(state_sha256) = 32),
    browser_binding_sha256  bytea NOT NULL CHECK (octet_length(browser_binding_sha256) = 32),
    nonce_sha256            bytea NOT NULL CHECK (octet_length(nonce_sha256) = 32),
    code_verifier_sealed    bytea NOT NULL,
    kind                    text NOT NULL CHECK (kind IN ('portal', 'admin')),
    idp_id                  uuid NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    redirect_uri            text NOT NULL,
    return_url              text NOT NULL,
    created_at              timestamptz NOT NULL,
    expires_at              timestamptz NOT NULL
);
CREATE INDEX login_transactions_expiry_idx ON login_transactions (expires_at);

CREATE TABLE api_tokens (
    id            uuid PRIMARY KEY,
    name          text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    role          text NOT NULL CHECK (role IN ('System Administrator', 'Policy Administrator', 'Auditor')),
    token_sha256  bytea NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
    expires_at    timestamptz NOT NULL,
    created_at    timestamptz NOT NULL,
    created_by    text NOT NULL,
    last_used_at  timestamptz
);

CREATE TABLE admin_role_mappings (
    id                  uuid PRIMARY KEY,
    idp_id              uuid NOT NULL REFERENCES identity_providers (id) ON DELETE RESTRICT,
    group_id            text NOT NULL CHECK (char_length(group_id) >= 1),
    group_display_name  text NOT NULL DEFAULT '',
    role                text NOT NULL CHECK (role IN ('System Administrator', 'Policy Administrator', 'Auditor')),
    created_at          timestamptz NOT NULL,
    updated_at          timestamptz NOT NULL,
    version             bigint NOT NULL DEFAULT 1,
    UNIQUE (idp_id, group_id, role)
);

-- Transactional outbox: audit events (IF-8) and grant revocations are
-- written in the same transaction as the change that causes them and
-- delivered at least once to AuditSink and GrantRevoker (ADR-0018).
CREATE TABLE identity_outbox (
    id          uuid PRIMARY KEY,
    kind        text NOT NULL CHECK (kind IN ('audit', 'revoke_session', 'revoke_user')),
    payload     jsonb NOT NULL,
    created_at  timestamptz NOT NULL,
    attempts    integer NOT NULL DEFAULT 0,
    next_at     timestamptz NOT NULL
);
CREATE INDEX identity_outbox_next_idx ON identity_outbox (next_at);

-- The runtime role (ADR-0006 decision 9) gets exactly what the identity
-- service needs. The role exists in every deployment (WS12) and in make dev;
-- tests that apply migrations without it skip the grant.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON
            identity_providers, users, groups, user_groups, sessions, login_transactions,
            api_tokens, admin_role_mappings, identity_outbox
        TO zeroray_app;
    END IF;
END
$$;
