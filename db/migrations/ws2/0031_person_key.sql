-- WS2: stable person identifier and the Access Approver role for
-- time-limited access requests (FR-ADM-05, issue #54, ADR-0069 decision 5).
--
-- identity_providers.person_id_claim names the ID token claim whose value
-- identifies the same person in the portal client and the admin client of a
-- Keycloak provider. NULL means the default, sub. Entra ID providers always
-- use the pair tid and oid, so the column is NULL for them.
--
-- users.person_key is that identifier: for Entra ID "<tid>/<oid>", for
-- Keycloak the value of person_id_claim. It is rewritten at every login and
-- claim refresh and is NULL when the claim is missing; a NULL key never
-- matches and blocks requesting and deciding (fail closed at the feature,
-- never at login). The backfill copies sub for Keycloak providers without
-- person_id_claim, where sub is the configured identifier, and leaves NULL
-- for Entra ID, whose sub is pairwise per app registration; the next login
-- or refresh fills it.
--
-- The runtime role's table-level privileges on these tables (0007) cover
-- the new columns.
ALTER TABLE identity_providers
    ADD COLUMN person_id_claim text
        CONSTRAINT identity_providers_person_id_claim_length_check
        CHECK (person_id_claim IS NULL OR char_length(person_id_claim) BETWEEN 1 AND 100),
    ADD CONSTRAINT identity_providers_person_id_claim_type_check
        CHECK (type = 'keycloak' OR person_id_claim IS NULL);

ALTER TABLE users
    ADD COLUMN person_key text
        CONSTRAINT users_person_key_length_check
        CHECK (person_key IS NULL OR char_length(person_key) BETWEEN 1 AND 1024);

UPDATE users u SET person_key = u.subject
    FROM identity_providers p
    WHERE p.id = u.idp_id AND p.type = 'keycloak' AND p.person_id_claim IS NULL
        AND char_length(u.subject) BETWEEN 1 AND 1024;

CREATE INDEX users_idp_person_key_idx ON users (idp_id, person_key) WHERE person_key IS NOT NULL;

-- The fourth administration role (ADR-0069 decision 5), assignable by IdP
-- group mapping and by role-scoped API token like the other three.
ALTER TABLE admin_role_mappings
    DROP CONSTRAINT admin_role_mappings_role_check,
    ADD CONSTRAINT admin_role_mappings_role_check
        CHECK (role IN ('System Administrator', 'Policy Administrator', 'Auditor', 'Access Approver'));

ALTER TABLE api_tokens
    DROP CONSTRAINT api_tokens_role_check,
    ADD CONSTRAINT api_tokens_role_check
        CHECK (role IN ('System Administrator', 'Policy Administrator', 'Auditor', 'Access Approver'));
