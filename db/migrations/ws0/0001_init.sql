-- Baseline migration (WS0, issue #8).
--
-- The runner in internal/platform/migrate creates schema_migrations itself
-- before reading it, so that it can record this very migration. This file
-- only documents the table and marks the start of the global sequence.
COMMENT ON TABLE schema_migrations IS
    'Applied migrations, one row per db/migrations/SEQUENCE.md entry; written only by internal/platform/migrate.';
