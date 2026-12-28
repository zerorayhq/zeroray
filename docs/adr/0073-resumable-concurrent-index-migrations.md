# ADR-0073: Resumable concurrent index migrations and a migrate init container

- **Status:** accepted
- **Date:** 2026-12-04
- **Workstream:** WS0 (migrations runner); with WS12 (chart) and WS13 (operator documentation)
- **Issue:** #130 (part of the v0.1.0 tracking issue #155)
- **Requirements:** NFR-OPS-01

## Context

The control plane applies the forward-only migrations at startup (NFR-OPS-01, ADR-0006 decision 9). The
first migration that runs outside a transaction, ws9/0030, builds an index on `audit_events` with
`CREATE INDEX CONCURRENTLY`. On a table with 400 days of events at up to 1,000 events per second that build
can take longer than the chart's startup probe allows (about 300 s), and the migrations ran before the health
server existed. The kubelet then killed the pod part way through the build.

An interrupted concurrent build leaves one of two states: an INVALID index of that name (the build was
cancelled or its session ended), or a valid index without a `schema_migrations` row (the build finished but
the session ended before the bookkeeping row). Running the file again then fails with "relation already
exists", every restart fails the same way, and the control plane crash-loops. The specification is silent on
recovering from a partly applied migration and on the time budget of migrations.

## Decision

1. **The runner resumes concurrent index migrations.** A no-transaction migration whose statements are all
   named `CREATE [UNIQUE] INDEX CONCURRENTLY [IF NOT EXISTS] <name> ON <table>` runs statement by statement.
   Before each statement the runner looks for a relation named `<name>` in the schema of `<table>`:
   - none: the statement runs;
   - an INVALID index on `<table>`: the runner logs a warning, drops it with `DROP INDEX CONCURRENTLY` and
     runs the statement;
   - a valid index on `<table>`: the runner logs a warning and skips the statement; the migration is
     recorded once all statements are done;
   - anything else (a table, sequence or view of that name, or an index on another table): the runner stops
     with `ErrIndexConflict`, names the relation and points to the upgrade notes. That relation was not left
     by an interrupted build, so the runner does not remove it.

   A valid index is accepted without comparing its definition: the name and the table identify it, names are
   unique within a schema, and migrations are the only writers of the schema.
2. **`Load` refuses concurrent index migrations that cannot be resumed:** an unnamed
   `CREATE INDEX CONCURRENTLY`, a file that mixes it with other statements, or a file with dollar quoting or
   an unterminated quote or comment, or an index name longer than PostgreSQL's 63 bytes (PostgreSQL would
   truncate it and the lookup would miss). SEQUENCE.md already asks for a single statement in such files.
   Other no-transaction migrations run as before; their error says that statements before the failing one
   may already be applied.

   The runner's statement scanner is deliberately small. It removes `--` and `/* */` comments and splits at
   semicolons outside `'...'` and `"..."` with doubled-quote escapes. It does not understand nested block
   comments, backslash escapes in `E'...'` strings, or dollar quoting. It refuses any `$` outside a quoted
   string (which also rules out `$1`-style parameters) and treats unterminated quotes or comments as
   unresumable. Index migrations do not need these forms; a file that uses them is refused at load time rather
   than resumed wrongly.
3. **Migrations get their own time budget in the chart: an init container.** `controlplane migrate` loads the
   control plane configuration, checks only `database.migrations_dir` and a connection URL
   (`database.migrations_url`, or `database.url` when that is unset, which is for development only), applies the
   pending migrations and exits. It always applies them: `database.migrate` controls only the server's automatic
   run, and an operator who sets it to `false` uses this command to apply the migrations out of band before an
   upgrade (`docs/operations/upgrade.md`). The chart runs the command as the last init container `migrate` of
   the control plane pod whenever a database is configured, unless the merged configuration sets
   `database.migrate: false`. Kubernetes applies no startup probe to init
   containers, so a long migration keeps the pod in `Init` until it finishes; a failed attempt restarts with
   back-off and resumes by decision 1. The server still runs the migrations at startup (`database.migrate`)
   and finds nothing to do, so installations without the chart behave as before. A runner waiting for the
   migration lock logs `waiting for migration lock` right away and every 30 seconds, with the PIDs of the
   lock holders. The holder can be the orphaned session of a killed pod whose build still runs on the server.

   **Least privilege.** The init container mounts the configuration, `/tmp`, the CloudNativePG CA when that
   database is used, and its own projected volume `migrate-secrets` with exactly one item: the migration
   role's URL. It does not get the runtime URL, the PKCS#11 PIN or token, the break-glass token, or the
   object storage keys. From `controlplane.extraEnv` it gets every variable except two kinds: those ending in
   `_FILE`, which name files in volumes that only the server container mounts, and those taken from a Secret
   (`valueFrom.secretKeyRef`).

   Alternatives considered: a longer startup probe still has a fixed limit, and the right limit depends on
   the table size; a Helm `pre-install`/`pre-upgrade` hook Job cannot reach the bundled PostgreSQL or the
   CloudNativePG cluster on the first install (the hook runs before the chart creates them and their
   Secrets), and it breaks installs that apply the rendered manifests without Helm hooks.

## Consequences

- An interrupted concurrent index build needs no manual step: the next attempt drops an INVALID index and
  builds it again, or records a finished one. `docs/operations/upgrade.md` ("Interrupted migrations")
  describes the behaviour and the one case that needs the operator.
- New no-transaction migrations that build indexes must name each index and contain nothing else. A
  migration that needs another no-transaction statement (for example `ALTER TYPE ... ADD VALUE`) goes into its
  own file and is not resumable; keep such files to one idempotent statement.
- The migrate init container sees only the configuration and the migration role's URL (decision 3).
- `helm upgrade --wait` or `--atomic` must use a `--timeout` longer than the longest migration. Otherwise
  `--atomic` rolls back and deletes the pod in the middle of the build, which then starts over on the next
  attempt.
- While a long migration runs, the control plane does not serve. With the `Recreate` strategy the old pod is
  gone by then, so the release notes name migrations that build indexes on large tables.
- Revisit when the control plane runs more than one replica: a rolling upgrade then keeps the old replicas
  serving while the new pod is in `Init`, but they must tolerate the new schema (ADR-0006 already requires
  forward-compatible migrations for that).

## Note of 2026-12-22: more than one replica (issue #307)

Since ADR-0082 the control plane can run more than one replica (network HSM mode, `RollingUpdate` with
`maxUnavailable: 0`). During an upgrade the replicas of the previous version keep serving while the new pod
runs its `migrate` init container and until it is ready. So every migration must leave a schema that the
previous release still reads and writes correctly:

- add tables, columns with a default or nullable, and indexes; do not rename or drop anything, change a
  column's type, or add a constraint that rows the previous version writes would violate, in the same release
  that stops using it;
- remove or rename in two steps: the first release stops using the old name, a later release (after the one
  that stopped using it) drops it;
- a long concurrent index build no longer stops service with more than one replica, but `helm upgrade`
  still needs a `--timeout` longer than the build.

The nightly upgrade job is to get a variant with two control plane replicas behind the stand-in HSM in which
new logins must not fail during the upgrade, migration included (ADR-0082, Consequences; issue #307). It needs
a previous release that has the network HSM mode, so it starts with the first release after v0.1.0; until then
the nightly job `controlplane-ha` covers rolling restarts of two replicas under login load.

Note (2026-12-28): the nightly job `upgrade-ha` (`deploy/ci/k3d-upgrade.sh` with `UPGRADE_HA=1`, PR #402) is
that variant, from 1.0.0-rc.3. It applies the migrations added since the previous release; from 1.0.0-rc.3
there are none yet, so the first schema change after it is the first one this job tests under load.
