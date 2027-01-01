-- Signed ray trust on the control plane side (ADR-0094, issue #427): CA
-- fingerprints bound to enrollment tokens, the rotation links between
-- component CA roots, endorsement signer certificates, the signed
-- RootRotation messages listed for rays and the signed RayRevocation of
-- every revoked ray. No column holds a private key (FR-CRT-04): the
-- endorsement certificates certify signer keys that stay in the PKCS#11
-- token, and the messages carry public signatures only.

-- enrollment_tokens.ca_fingerprints: lower-case hex SHA-256 of each root
-- that may issue the token's certificate, recorded at creation (IF-1
-- EnrollmentToken.ca_fingerprints). NULL on tokens created before.
ALTER TABLE enrollment_tokens
    ADD COLUMN ca_fingerprints text[] CHECK (cardinality(ca_fingerprints) BETWEEN 1 AND 2);

-- ca_state.previous_id: for a component CA root created by a rotation, the
-- root that was current at that time (RootRotation.previous_root_sha256).
-- emergency: the root was created by an emergency rotation (ADR-0047
-- decision 7).
ALTER TABLE ca_state
    ADD COLUMN previous_id uuid REFERENCES ca_state (id),
    ADD COLUMN emergency   boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT ca_state_previous_component_ca CHECK (previous_id IS NULL OR kind = 'component_ca');

-- Roots created by a rotation before this migration: the previous root is
-- the one that signed when the new root was created (the latest sign_from
-- at that time among roots that were alive and did not end withdrawn).
UPDATE ca_state n SET previous_id = (
    SELECT p.id FROM ca_state p
    WHERE p.kind = 'component_ca' AND p.id <> n.id
      AND p.not_before < n.not_before
      AND p.sign_from <= n.not_before + interval '1 minute'
      AND p.not_after > n.not_before
      AND (p.destroyed_at IS NULL OR p.destroyed_at >= p.sign_from)
    ORDER BY p.sign_from DESC, p.not_before DESC LIMIT 1)
WHERE n.kind = 'component_ca';

-- ca_root_endorsements: endorsement signer certificates
-- (spiffe://zeroray/signer/root-endorsement) that a previous root issued for
-- a signer key between the switch and its retirement. They are kept apart
-- from ca_state and ca_issued_certificates, so they never hold a root back
-- from retirement (ADR-0047 decision 4).
CREATE TABLE ca_root_endorsements (
    signer_id   uuid        NOT NULL REFERENCES ca_state (id),
    root_id     uuid        NOT NULL REFERENCES ca_state (id),
    certificate bytea       NOT NULL,
    not_before  timestamptz NOT NULL,
    not_after   timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (signer_id, root_id)
);
COMMENT ON TABLE ca_root_endorsements IS 'WS11: endorsement signer certificates of ADR-0094, valid for RootRotation messages only.';

-- ca_root_rotation_messages: the signed RootRotation message of each
-- rotation, keyed by its new root, with what it was signed with, so that it
-- is signed again only when the phase, the signing key, the trusted set or
-- its age asks for it. listed says whether TrustBundle.ray_root_rotations
-- carries it.
CREATE TABLE ca_root_rotation_messages (
    root_id            uuid        PRIMARY KEY REFERENCES ca_state (id),
    phase              text        NOT NULL CHECK (phase IN ('published', 'switched', 'retired', 'withdrawn')),
    signer_key_id      text        NOT NULL,
    signer_certificate bytea       NOT NULL,
    trusted            text[]      NOT NULL DEFAULT '{}',
    issued_at          timestamptz NOT NULL,
    expires_at         timestamptz NOT NULL,
    message            bytea       NOT NULL,
    listed             boolean     NOT NULL DEFAULT true,
    updated_at         timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE ca_root_rotation_messages IS 'WS11: signed RootRotation messages for rays (ADR-0094).';

-- ray_revocation_messages: the signed RayRevocation of each revoked ray,
-- signed once when the ray is revoked or first replayed, and never changed
-- (a revocation never ends).
CREATE TABLE ray_revocation_messages (
    ray_id     text        PRIMARY KEY CHECK (length(ray_id) BETWEEN 1 AND 128),
    revoked_at timestamptz,
    issued_at  timestamptz NOT NULL,
    message    bytea       NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE ray_revocation_messages IS 'WS11: signed RayRevocation messages (ADR-0094).';

-- Runtime privileges (ADR-0006). Rows are never deleted.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT, UPDATE ON ca_root_endorsements, ca_root_rotation_messages, ray_revocation_messages TO zeroray_app;
    END IF;
END
$$;
