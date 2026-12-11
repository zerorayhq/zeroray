# ADR-0055: Backup and restore of database and keys

- **Status:** proposed
- **Date:** 2026-11-26
- **Workstream:** WS12
- **Issue:** #115 (remaining V1 scope of WS12)

## Context

The WS12 scope includes "backup and restore of database and keys", and the M3 acceptance criteria require that
the "backup and restore drill is scripted and passes in CI". The specification does not say what a backup
contains, how keys are handled or how the drill proves a restore. The state of an installation is:

- the PostgreSQL database (configuration, enrollment and join tokens, certificates, audit chain, wrapped data
  keys);
- the PKCS#11 token (section 5.14): the master key that wraps the data keys, the internal CA and the signer
  keys. In the chart it is SoftHSM2 on the volume `zeroray-controlplane-token`, its objects encrypted under
  the token PIN;
- the chart's generated Secret `zeroray-generated`: database role passwords, the token PIN and SO PIN, the
  break-glass token, and the bundled Keycloak and realm passwords;
- the data plane join token Secret, which the operator creates;
- recordings in the object store.

The database without the token cannot unwrap anything, and the token without its PIN cannot be opened.

## Decision

1. **Two parts, stored apart.** `deploy/backup/backup.sh <data-dir> <secrets-dir>` writes the following:
   - `<data-dir>`: a `pg_dump` custom-format dump of the `zeroray` database, a tar archive of the token
     directory, and `manifest.txt` with SHA-256 sums.
   - `<secrets-dir>`: the generated Secret and the join token Secret, as JSON without the cluster-assigned
     metadata.

   The operator guide requires the two to be stored apart (different storage or keys). The script refuses
   when one directory is inside the other or both are on the same filesystem, unless `--same-place` is passed
   (the CI drill, which restores at once and keeps nothing). A leak of one part alone
   exposes neither the keys nor the data keys. This keeps the intent of section 5.14 ("no key outside the token")
   as far as SoftHSM2 allows. With a hardware token, the keys are backed up with the vendor's procedure instead of
   the token archive.
2. **Logical database dump.** `pg_dump -Fc` is taken as the superuser inside the database pod: the CloudNativePG
   primary or the bundled PostgreSQL. A dump is a consistent snapshot and restores into any PostgreSQL 16 with
   the chart's roles. An external database is backed up with its own tools. CloudNativePG base backups and WAL
   archiving to object storage are a later option for point-in-time recovery; they need an object store
   reachable from the database, which the drill does not.
3. **Hot token archive.** The token directory is archived from the running control plane. It changes only when
   keys are created or rotated, so the backup is taken after such operations and never while a rotation (master
   key or CA) is in progress. A cold backup (control plane
   scaled to 0) is also possible.
4. **Restore into a new installation only, with the control plane stopped.** `restore.sh secrets` creates the
   namespaces with Helm's ownership marks and applies the Secrets. `helm install --set controlplane.replicas=0`
   then reuses the old passwords and PIN. `restore.sh data` loads the dump into the still empty database and
   writes the token volume through a short-lived pod that runs as the control plane's user under the restricted
   Pod Security level. `helm upgrade` with one replica then starts the control plane. `restore.sh data` refuses
   if the control plane is not at 0 replicas or the database already has tables: a control plane that had
   started would have created a new master key and schema.
5. **Recordings are not in the backup.** They live in the object store, which has its own replication or
   versioning, and they are signed and anchored in the audit chain (ADR-0034), so a restored database still
   verifies them. The bundled MinIO is a test dependency.
6. **Drill in CI.** `deploy/ci/k3d-install.sh` (`BACKUP_DRILL=1` by default) runs the drill after the other
   checks:
   1. Back up, then delete the release and its namespaces, which also deletes the database and token volumes.
   2. Restore with the steps above.
   3. Require the same internal CA fingerprint, the identity provider created before the backup, and a valid
      audit chain (and a valid checkpoint signature when a pruning checkpoint exists).
   4. With the edge link, also require both data plane replicas to be ready again. They join with the restored
      token against the restored CA, which proves that the CA key in the restored token matches the database.

   The ray checks and the end-to-end flows that follow run on the restored installation.

## Consequences

- A restore needs the same release name and namespaces. Self-signed TLS Secrets are generated again, so clients
  that pinned the old development certificates need the new ones.
- The drill adds a few minutes to the k3d job (uninstall, namespace deletion and a second install). `BACKUP_DRILL=0`
  skips it.
- Backups contain secrets. The scripts write them with mode 0600 and directories with mode 0700. Encrypting
  them at rest is the operator's job and belongs in the operator guide (WS13).

## Amendment of 2026-12-11: recordings, Keycloak data and the single-node installer (issue #261)

An external agent review found that a restore of the shipped backup loses the session recordings (decision 5) and
that a database without the matching token and Secrets leaves data unreadable. For 1.0 the backup covers
everything a restore needs for both install types.

1. **Recordings in the bundled MinIO are in the backup** (replaces decision 5 for the bundled store).
   `backup.sh` stops the MinIO StatefulSet, archives its volume `data-zeroray-minio-0` (plain tar, the chunks are
   encrypted) from a volume pod that runs as MinIO's user, and starts it again; `restore.sh data` replaces the new
   installation's MinIO volume the same way. MinIO is stopped for the copy because a hot copy of its data
   directory is not consistent; sessions whose policy requires recording are refused meanwhile (deny-safe), so
   the guide says to back up in a quiet hour. Recordings in the operator's own object store are still backed up
   with that store's tools, on the database's schedule.
2. **The bundled Keycloak's data volume is in the backup** when it has one (`keycloak.bundled.persistence`, set by
   the single-node installer): users and their second factors would otherwise be lost. Cold copy as above; the
   realm import directory (a ConfigMap) is left out.
3. **Volume pods use the control plane image**, which has `tar`, with the workload's user, so MinIO's and
   Keycloak's images need no shell tools. The scripts and the chart are kept in step by `deploy`
   `TestBackupCoversChartVolumes_FR_REC_03` (claim names, pod labels, users).
4. **Drill with a recording.** The end-to-end workflow runs the drill after the feature tour
   (`deploy/ci/k3d-backup-drill.sh`, which reinstalls with the release's own values from `helm get values`)
   instead of during the install. Before the backup it replays a complete recording that the tour made; after the
   restore it requires the same bytes from a new replay, a passed integrity check against the audit chain, and
   every ray that was online to be online again, besides the checks of decision 6. The install-time drill stays
   the default of `k3d-install.sh` for other callers. After the drill the workflow runs live flow A on the restored
   installation (a user through the data plane and a ray); the tour and the other flows run before it.
   The volume pods take the workload's image pull Secrets. An API error while the backup looks for MinIO or
   Keycloak stops it instead of producing a backup without them.
5. **Single-node restore.** The installer takes `RESTORE_DATA_DIR` and `RESTORE_SECRETS_DIR`: on a host without an
   installation it applies the saved Secrets, installs the release with the control plane and the private ACME CA
   at 0 replicas, runs `restore.sh data`, and goes on with its usual steps, which reuse the restored identity
   provider and ray group and enroll a new ray. The bundle ships `backup/`. The nightly single-node job runs a
   drill (back up, remove with data, install from the backup) and then the tour on the restored installation.

