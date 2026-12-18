-- WS3 ownership marker managed_by on policies (issue #312, contract change
-- #311, admin.yaml 1.1.0, ADR-0085 decision 8, FR-ADM-03).
--
-- managed_by_tool, managed_by_id: the ManagedBy object of the Admin API,
--   as on applications and ray groups (0036). Both NULL when no tool claims
--   the policy; an id without a tool cannot be stored. The marker lives on
--   policies, not on the immutable policy_versions: a change of the marker
--   alone bumps the revision (ETag) and creates no new policy version.
--
-- The index serves the exact-match list filters managed_by_tool and
-- managed_by_id (ADR-0085 decision 6) and holds only marked rows.
--
-- Existing rows stay unmarked. Table-level GRANTs to the runtime role (0011)
-- cover the new columns.
ALTER TABLE policies
    ADD COLUMN managed_by_tool text CHECK (managed_by_tool ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    ADD COLUMN managed_by_id text CHECK (char_length(managed_by_id) BETWEEN 1 AND 512),
    ADD CONSTRAINT policies_managed_by_id_needs_tool CHECK (managed_by_id IS NULL OR managed_by_tool IS NOT NULL);
CREATE INDEX policies_managed_by ON policies (managed_by_tool, managed_by_id) WHERE managed_by_tool IS NOT NULL;
COMMENT ON COLUMN policies.managed_by_tool IS 'Ownership marker managed_by.tool (ADR-0085); NULL when no tool manages the policy.';
COMMENT ON COLUMN policies.managed_by_id IS 'Ownership marker managed_by.id, opaque to ZeroRay (ADR-0085).';
