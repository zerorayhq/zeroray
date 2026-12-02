-- WS3 policy engine (issue #32): policies and their immutable versions,
-- issued access grants, session token hashes for revocation, the revocation
-- log and the grant signing keys (specification section 7.1, IF-2, IF-5,
-- ADR-0019). Only WS3 writes these tables.

CREATE TABLE policies (
    id              uuid PRIMARY KEY,
    name            text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    description     text NOT NULL DEFAULT '' CHECK (char_length(description) <= 1000),
    kind            text NOT NULL CHECK (kind IN ('policy', 'sub_policy')),
    enabled         boolean NOT NULL,
    current_version integer NOT NULL CHECK (current_version >= 1),
    revision        integer NOT NULL CHECK (revision >= 1),
    created_at      timestamptz NOT NULL,
    updated_at      timestamptz NOT NULL,
    updated_by      text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX policies_name_key ON policies (lower(name));
COMMENT ON TABLE policies IS 'Policies and sub-policies (IF-1 policies resource); the document is in policy_versions.';

CREATE TABLE policy_versions (
    policy_id  uuid NOT NULL REFERENCES policies (id) ON DELETE CASCADE,
    version    integer NOT NULL CHECK (version >= 1),
    document   jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    created_by text NOT NULL DEFAULT '',
    PRIMARY KEY (policy_id, version)
);
COMMENT ON TABLE policy_versions IS 'Immutable IF-9 policy documents, one row per version.';

CREATE TABLE access_grants (
    jti                uuid PRIMARY KEY,
    session_id         uuid NOT NULL,
    user_id            uuid NOT NULL,
    application_id     uuid NOT NULL,
    ray_group_id uuid NOT NULL,
    ctx                text NOT NULL,
    issued_at          timestamptz NOT NULL,
    expires_at         timestamptz NOT NULL
);
CREATE INDEX access_grants_expires_at ON access_grants (expires_at);
COMMENT ON TABLE access_grants IS 'Issued IF-5 grants, kept until expiry plus skew for renewal checks.';

CREATE TABLE policy_session_tokens (
    session_id   uuid PRIMARY KEY,
    token_sha256 bytea NOT NULL CHECK (octet_length(token_sha256) = 32),
    last_seen_at timestamptz NOT NULL
);
CREATE INDEX policy_session_tokens_last_seen ON policy_session_tokens (last_seen_at);
COMMENT ON TABLE policy_session_tokens IS 'SHA-256 of session tokens seen by the PDP, so session revocations can name the token hash (IF-2 Revocation).';

CREATE TABLE revocations (
    sequence             bigserial PRIMARY KEY,
    kind                 text NOT NULL CHECK (kind IN ('session', 'user', 'application', 'grant', 'ray')),
    target               text NOT NULL,
    session_token_sha256 bytea CHECK (session_token_sha256 IS NULL OR octet_length(session_token_sha256) = 32),
    reason               integer NOT NULL,
    revoked_at           timestamptz NOT NULL,
    keep_until           timestamptz,
    CHECK ((kind = 'session') = (session_token_sha256 IS NOT NULL)),
    CHECK ((kind = 'ray') OR keep_until IS NOT NULL)
);
CREATE INDEX revocations_keep_until ON revocations (keep_until);
COMMENT ON TABLE revocations IS 'Revocation log streamed by AccessService.WatchRevocations (IF-2).';

CREATE TABLE grant_keys (
    kid                text PRIMARY KEY,
    public_key         bytea NOT NULL CHECK (octet_length(public_key) = 32),
    sealed_private_key bytea NOT NULL,
    not_before         timestamptz NOT NULL,
    not_after          timestamptz NOT NULL CHECK (not_after > not_before)
);
COMMENT ON TABLE grant_keys IS 'Ed25519 grant signing keys; private keys sealed under the PKCS#11 master key (ADR-0019).';
