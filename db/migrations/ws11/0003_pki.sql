-- WS11 PKI and certificates (issue #37, specification sections 5.11, 5.14,
-- 7.1, ADR-0011). No column holds a CA, signer or master private key: those
-- keys live in the PKCS#11 token and are named here by label only
-- (FR-CRT-04). Server certificate private keys are sealed with the envelope
-- master key (NFR-SEC-04).

-- ca_state: the keys of the internal component CA and the signer, by token
-- label, with the certificate that certifies each one.
CREATE TABLE ca_state (
    id           uuid PRIMARY KEY,
    kind         text        NOT NULL CHECK (kind IN ('component_ca', 'signer')),
    key_label    text        NOT NULL UNIQUE,
    key_id       text        NOT NULL,
    certificate  bytea       NOT NULL,
    not_before   timestamptz NOT NULL,
    not_after    timestamptz NOT NULL,
    -- For the signer: when this key becomes the signing key (rotation time
    -- plus the propagation delay of api/spec/access-grant.md section 4).
    sign_from    timestamptz NOT NULL,
    destroyed_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ca_state_kind_idx ON ca_state (kind, sign_from DESC);
COMMENT ON TABLE ca_state IS 'WS11: component CA and signer keys (labels in the PKCS#11 token) and their certificates.';

-- ca_subjects: rays and data plane replicas that hold component
-- certificates. WS11 keeps its own record so enrollment, renewal and
-- revocation can be decided without another workstream's tables.
CREATE TABLE ca_subjects (
    id                 uuid PRIMARY KEY,
    role               text        NOT NULL CHECK (role IN ('ray', 'dataplane')),
    -- SPIFFE name: the ray ID or the replica name.
    name               text        NOT NULL,
    ray_group_id uuid,
    hostname           text,
    version            text,
    revoked_at         timestamptz,
    revoke_reason      text,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (role, name),
    CHECK ((role = 'ray') = (ray_group_id IS NOT NULL))
);
COMMENT ON TABLE ca_subjects IS 'WS11: rays and data plane replicas known to the internal CA.';

-- ca_issued_certificates: every component certificate the CA issued, with
-- the ray credential key recorded for it (IF-4, ADR-0003 decision 9).
CREATE TABLE ca_issued_certificates (
    serial                text PRIMARY KEY,
    subject_id            uuid        NOT NULL REFERENCES ca_subjects (id),
    certificate           bytea       NOT NULL,
    not_before            timestamptz NOT NULL,
    not_after             timestamptz NOT NULL,
    credential_public_key bytea,
    credential_key_id     text,
    -- Set when a newer certificate was issued to the same subject; only the
    -- newest certificate may renew (IF-4).
    superseded_at         timestamptz,
    -- Set when the subject was revoked; the serial stays in the revocation
    -- list until the certificate expires (FR-CON-05).
    revoked_at            timestamptz,
    created_at            timestamptz NOT NULL DEFAULT now(),
    CHECK ((credential_public_key IS NULL) = (credential_key_id IS NULL))
);
CREATE UNIQUE INDEX ca_issued_certificates_newest_idx ON ca_issued_certificates (subject_id) WHERE superseded_at IS NULL;
CREATE INDEX ca_issued_certificates_revoked_idx ON ca_issued_certificates (not_after) WHERE revoked_at IS NOT NULL;
COMMENT ON TABLE ca_issued_certificates IS 'WS11: issued component certificates and ray credential keys.';

-- enrollment_tokens: one-time ray enrollment and data plane join
-- tokens (section 4.5, ADR-0005 decision 7). Only the SHA-256 of the token
-- is stored (section 8.2).
CREATE TABLE enrollment_tokens (
    id                 uuid PRIMARY KEY,
    kind               text        NOT NULL CHECK (kind IN ('ray', 'dataplane')),
    ray_group_id uuid,
    description        text        NOT NULL DEFAULT '',
    token_sha256       bytea       NOT NULL UNIQUE CHECK (length(token_sha256) = 32),
    expires_at         timestamptz NOT NULL,
    used_at            timestamptz,
    used_by            uuid,
    created_at         timestamptz NOT NULL DEFAULT now(),
    created_by         text        NOT NULL,
    CHECK ((kind = 'ray') = (ray_group_id IS NOT NULL)),
    CHECK ((used_at IS NULL) = (used_by IS NULL))
);
CREATE INDEX enrollment_tokens_created_idx ON enrollment_tokens (id DESC);
COMMENT ON TABLE enrollment_tokens IS 'WS11: one-time enrollment and join tokens, stored as SHA-256 hashes.';

-- certificates: server certificates distributed to data planes (section
-- 5.11, FR-CRT-01).
CREATE TABLE certificates (
    id                 uuid PRIMARY KEY,
    name               text        NOT NULL,
    source             text        NOT NULL CHECK (source IN ('self_signed', 'kubernetes_secret', 'upload', 'acme')),
    hostnames          text[]      NOT NULL CHECK (cardinality(hostnames) > 0),
    acme               jsonb,
    secret_ref         text UNIQUE,
    -- PEM chain, leaf first.
    certificate_pem    text,
    -- PKCS#8 DER private key sealed with the envelope master key, associated
    -- data "certificates/<id>/private_key".
    private_key_sealed bytea,
    status             text        NOT NULL CHECK (status IN ('pending', 'valid', 'expiring', 'expired', 'failed')),
    not_before         timestamptz,
    not_after          timestamptz,
    last_renewed_at    timestamptz,
    last_error         text,
    version            bigint      NOT NULL DEFAULT 1,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CHECK ((source = 'kubernetes_secret') = (secret_ref IS NOT NULL))
);
COMMENT ON TABLE certificates IS 'WS11: server certificates; private keys sealed under the master key.';
