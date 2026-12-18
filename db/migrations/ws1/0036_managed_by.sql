-- WS1 ownership marker managed_by on applications and ray groups (issue
-- #312, contract change #311, admin.yaml 1.1.0, ADR-0085 decision 8,
-- FR-ADM-03).
--
-- managed_by_tool, managed_by_id: the ManagedBy object of the Admin API,
--   which marks a resource as owned by an external management tool (the
--   Kubernetes operator, the OpenTofu provider or another tool). Both NULL
--   when no tool claims the resource; an id without a tool cannot be
--   stored. The marker is data only: the control plane stores, returns,
--   filters and audits it and never restricts writes because of it.
--
-- The indexes serve the exact-match list filters managed_by_tool and
-- managed_by_id, which a tool uses before every create to find what it
-- created (ADR-0085 decision 6); they hold only marked rows.
--
-- Existing rows stay unmarked. Table-level GRANTs to the runtime role (0005)
-- cover the new columns.
ALTER TABLE applications
    ADD COLUMN managed_by_tool text CHECK (managed_by_tool ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    ADD COLUMN managed_by_id text CHECK (char_length(managed_by_id) BETWEEN 1 AND 512),
    ADD CONSTRAINT applications_managed_by_id_needs_tool CHECK (managed_by_id IS NULL OR managed_by_tool IS NOT NULL);
CREATE INDEX applications_managed_by ON applications (managed_by_tool, managed_by_id) WHERE managed_by_tool IS NOT NULL;
COMMENT ON COLUMN applications.managed_by_tool IS 'Ownership marker managed_by.tool (ADR-0085); NULL when no tool manages the application.';
COMMENT ON COLUMN applications.managed_by_id IS 'Ownership marker managed_by.id, opaque to ZeroRay (ADR-0085).';

ALTER TABLE ray_groups
    ADD COLUMN managed_by_tool text CHECK (managed_by_tool ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    ADD COLUMN managed_by_id text CHECK (char_length(managed_by_id) BETWEEN 1 AND 512),
    ADD CONSTRAINT ray_groups_managed_by_id_needs_tool CHECK (managed_by_id IS NULL OR managed_by_tool IS NOT NULL);
CREATE INDEX ray_groups_managed_by ON ray_groups (managed_by_tool, managed_by_id) WHERE managed_by_tool IS NOT NULL;
COMMENT ON COLUMN ray_groups.managed_by_tool IS 'Ownership marker managed_by.tool (ADR-0085); NULL when no tool manages the ray group.';
COMMENT ON COLUMN ray_groups.managed_by_id IS 'Ownership marker managed_by.id, opaque to ZeroRay (ADR-0085).';
