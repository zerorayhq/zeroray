# Backup and restore

Sources: ADR-0006 decision 6 (envelope encryption), ADR-0025 (master key at first start), ADR-0014 (PKI
storage), ADR-0055 (backup and restore scripts, amendment of 2026-12-11 for recordings, Keycloak and the
single-node installer), specification sections 5.10, 5.12 and 5.14, [`deploy/helm/zeroray/README.md`](../../deploy/helm/zeroray/README.md).

## What to back up

These items belong together. A database backup without the token that matches it cannot be read, and a
restore of only some of them can leave sealed values unreadable or recordings without their chunks.

| Item | Where | Why |
| --- | --- | --- |
| PostgreSQL database | bundled StatefulSet `zeroray-postgresql` or your external PostgreSQL | All state: configuration, policies, sessions, the audit chain, sealed secrets (client secrets, stored application credentials, certificate keys), PKI records |
| PKCS#11 token | PVC `zeroray-controlplane-token` in `zeroray-controlplane`, mounted at `/var/lib/zeroray/softhsm/tokens` | The master key that wraps every data key in the database, the internal CA key and the grant signing key. These keys never leave the token (section 5.14). |
| Secret `zeroray-generated` | `zeroray-controlplane` | The token PIN and SO PIN, the database role passwords, the break-glass token if generated, and the bundled Keycloak passwords |
| Session recordings | the bundled MinIO's volume `data-zeroray-minio-0` in `zeroray-controlplane`, or your own S3-compatible bucket (`controlplane.recordings.objectStorage`) | The encrypted recording chunks. Their index, data keys and chunk hashes are in the database and the audit chain, so a bucket without the matching database cannot be replayed, and a database without the bucket lists recordings that fail to replay. |
| Private ACME CA | volume `zeroray-acme-ca` in `zeroray-controlplane`, when `acmeCA` is installed | Its own SoftHSM2 token, CA certificates and database (ADR-0056) |
| Bundled Keycloak data | volume `zeroray-keycloak-data` in `zeroray-idp`, with `keycloak.bundled.persistence` (the single-node installer sets it) | Users, their second factors (security keys, one-time password secrets) and realm changes |

Also keep your Helm values file and every Secret you created yourself: TLS certificates, the external database
Secret, the registry pull Secret and the data plane join token Secret (`zeroray-dataplane-join` in the k3d
install). Export them as shown below.

Rays keep their key and certificate in their own `ray-state` volume. You do not need to back it
up: a ray that loses it is enrolled again with a new token ([rays.md](rays.md)).

## Scripted backup and restore

`deploy/backup/backup.sh` and `deploy/backup/restore.sh` (ADR-0055) do the steps below for an installation of
the chart: a `pg_dump` of the bundled or CloudNativePG database, the token volume, the private ACME CA's volume
when `acmeCA` is installed, the bundled MinIO's volume with the session recordings, the bundled Keycloak's data
volume when it has one, the generated Secret and the data plane join token Secret. They write two
directories that must be stored apart, and refuse when both are on the same filesystem. The usage is in the
header of each script. The single-node bundle ships them in `backup/` (see
[Single-node installation](#single-node-installation)).

```sh
deploy/backup/backup.sh /mnt/backup-a/zeroray-data /mnt/backup-b/zeroray-secrets
```

The scripts need bash, `kubectl` with access to the namespaces, `python3`, `sha256sum` and `tar` on the machine
that runs them, and the control plane image of the installation must contain `zeroray-tools` (1.0.0-rc.2 and
later, ADR-0086): `backup.sh` archives the token with it inside the running control plane container and runs
the volume pods from the same image. Back up an older installation (for example 0.1.0 before an upgrade) with
the scripts of its own release tag. The token is copied from the running control plane; do not run a backup
while keys are created or rotated.

To restore with the scripts, into a cluster without the installation (the same steps as the CI drill):

```sh
deploy/backup/restore.sh secrets /mnt/backup-b/zeroray-secrets        # namespaces and saved Secrets
helm upgrade --install zeroray oci://ghcr.io/zerorayhq/zeroray/charts/zeroray --version <same version> \
  --namespace zeroray --create-namespace -f my-values.yaml \
  --set controlplane.replicas=0 --set acmeCA.replicas=0 --timeout 10m   # acmeCA only when installed
kubectl -n zeroray-controlplane rollout status statefulset/zeroray-postgresql   # bundled database
deploy/backup/restore.sh data /mnt/backup-a/zeroray-data              # database, token and volumes
helm upgrade zeroray oci://ghcr.io/zerorayhq/zeroray/charts/zeroray --version <same version> \
  --namespace zeroray -f my-values.yaml --timeout 10m                 # starts the control plane
```

`restore.sh data` checks the files against `manifest.txt`, refuses while the control plane (or the private ACME
CA) has replicas, and refuses a database that already has tables. Use the values the installation ran with
(`helm get values zeroray -n zeroray` before you remove it), including the data plane join settings. With a
release name or namespace other than `zeroray`, set `RELEASE` and `RELEASE_NS` for `restore.sh`.

`KUBE_CONTEXT` selects the cluster. In the split topology (ADR-0051) the data plane namespace is in the DMZ
cluster: set `DP_KUBE_CONTEXT` to that cluster's context for both scripts, and `KUBE_CONTEXT` to the management
cluster's. The chart's self-signed certificates are saved per component (`self-signed_<cp|dp|idp>_<name>.json`),
and `restore.sh` writes each into that component's namespace of the installation it restores (`CP_NS`, `DP_NS`,
`IDP_NS`), so a restore into other namespace names works. Backups taken before 2026-12-22
(`self-signed-<namespace>-<name>.json`) restore into the namespace recorded in the file.
`restore.sh` writes the volumes with short-lived pods from the control plane image, which must contain
`zeroray-tools` (1.0.0-rc.2 and later): set `IMAGE` only to such a release, otherwise every volume restore fails.

The private ACME CA, MinIO and Keycloak are stopped while their volumes are copied, so the copy is consistent:
the CA and Keycloak for a few seconds (ACME clients retry, logins wait), MinIO for as long as the recordings take
to copy. While MinIO is stopped, sessions whose policy requires recording are refused and other recordings miss
the chunks of that time, so run the backup in a quiet hour. Recordings in your own object storage are not copied:
back up that bucket with its own tools (versioning, replication, or a copy such as `mc mirror` or
`aws s3 sync`) on the same schedule as the database, and restore it before the control plane starts.

The end-to-end job on k3d runs the scripts as a drill on every run of the end-to-end workflow: after the feature
tour it replays a recording, backs up, deletes the installation, restores it into a new one and requires the same
recording to replay with the same bytes and a passed integrity check (see Status). The manual steps below explain
what the scripts do, and are what you use for an external database or your own volume snapshots.

## Taking a backup

The database and the token change at different times. The token changes only when keys are created or
rotated (first start, CA or grant key rotation, master key rotation), so a token backup stays valid until the
next key event. Take one after the first start and after every key rotation, and a database backup on your
regular schedule.

**Token.** By hand, copy the volume while the control plane is stopped, so SoftHSM2 has no write in progress
(the control plane image has no shell or `tar`, ADR-0086; use a volume snapshot, or a helper pod of your own
image that mounts the PVC):

```sh
kubectl -n zeroray-controlplane scale deployment/zeroray-controlplane --replicas=0
# copy the PVC contents with your volume snapshot tool, or mount it in a helper pod and tar it
kubectl -n zeroray-controlplane scale deployment/zeroray-controlplane --replicas=1
```

While the control plane is stopped, established sessions keep working for up to 5 minutes and new logins fail
(section 6.5). Use a volume snapshot if your storage class supports it, which keeps that time short.

**Secrets.** Export them without the server-set fields (`resourceVersion`, `uid`, `managedFields`,
`creationTimestamp`), which a create on a fresh cluster rejects. Keep the labels and annotations: Helm's
release annotations let a new install adopt the Secret.

```sh
strip='del(.metadata.resourceVersion, .metadata.uid, .metadata.managedFields, .metadata.creationTimestamp, .metadata.ownerReferences)'
kubectl -n zeroray-controlplane get secret zeroray-generated -o json | jq "$strip" > zeroray-generated.json
# and every Secret you created yourself, for example:
kubectl -n zeroray-dataplane get secret zeroray-dataplane-join -o json | jq "$strip" > dataplane-join.json
```

Do the same for your TLS Secrets, the registry pull Secret and the external database Secret, and for the
chart's self-signed certificates (Secrets annotated `zeroray.io/self-signed`, such as `zeroray-dataplane-tls`):
a new installation would generate new ones, and rays that pinned the old data plane certificate could not
reconnect. `deploy/backup/backup.sh` saves and restores them. Store these files
encrypted: they hold the token PIN, the database passwords and the join token.

**Database.** Use `pg_dump` (custom format) with a role that can read every schema, or your PostgreSQL
operator's backup. With the bundled database:

```sh
kubectl -n zeroray-controlplane exec statefulset/zeroray-postgresql -- \
  pg_dump -U postgres -Fc zeroray > zeroray.dump
```

Adjust the user and database names to your installation. The application's runtime role cannot change the
`audit_events` table (section 5.10), so restore with the migration role or a superuser.

## Restoring

The scripted form of this procedure runs as a drill in CI (see Status). Rehearse it on a disposable k3d
install (`KEEP_CLUSTER=1 deploy/ci/k3d-install.sh`) before you rely on it, in particular the manual variant.

The chart reads `zeroray-generated` at install time (Helm `lookup`) and generates new values only when the
Secret is missing. So the saved Secret must exist **before** `helm install`, and the control plane must not
start before the token and the database are back.

1. Create the namespaces with the metadata that lets the chart's install adopt them (the chart renders the
   namespaces itself with `namespaces.create=true`, and Helm refuses an existing namespace it does not own),
   then apply the saved Secrets:

   ```sh
   for ns in zeroray-controlplane zeroray-dataplane zeroray-idp; do   # zeroray-idp with the bundled Keycloak
     kubectl create namespace "$ns"
     kubectl label namespace "$ns" app.kubernetes.io/managed-by=Helm
     kubectl annotate namespace "$ns" meta.helm.sh/release-name=zeroray meta.helm.sh/release-namespace=zeroray
   done
   kubectl apply -f zeroray-generated.json -f dataplane-join.json   # plus your TLS, pull and database Secrets
   ```

   Use your release name and release namespace if they differ. The install then sets the Pod Security labels
   on the namespaces. Alternatively install with `namespaces.create=false` and create the namespaces yourself
   with the Pod Security labels of `templates/namespaces.yaml`.

2. Install the chart with the same values, but without a control plane replica, so nothing starts against the
   empty token: `helm upgrade --install ... -f my-values.yaml --set controlplane.replicas=0` (add
   `--set acmeCA.replicas=0` when the private ACME CA is installed, so it does not create a new CA before its
   volume is restored). Never set `secrets.allowRegenerate` for a restore.
3. Restore the token volume contents into the PVC `zeroray-controlplane-token`, for example from a volume
   snapshot, or with a helper pod that mounts the PVC and unpacks your archive.
4. Restore the database. With the bundled database, once `statefulset/zeroray-postgresql` is ready:

   ```sh
   kubectl -n zeroray-controlplane exec -i statefulset/zeroray-postgresql -- \
     pg_restore -U postgres --clean --if-exists -d zeroray < zeroray.dump
   ```

   With an external PostgreSQL, run `pg_restore` against it with the migration role or a superuser.

   Restore into an empty database: with `controlplane.replicas=0` no migration has run yet, and a full
   restore recreates the tables, then loads the rows, then creates the triggers, so the append-only triggers of
   `audit_events` and `audit_checkpoints` (no update, delete or truncate) do not get in the way. If you
   restore only the data into a schema that already exists (`pg_restore --data-only`; the tables must be empty
   and the schema must be at the same migration version as the dump), add
   `--disable-triggers` and run it as a superuser: otherwise foreign keys between tables restored in the wrong
   order fail the load, and the triggers stay in force for anything that tries to clear a table first.
   Restore the recordings too: the scripted restore replaces the bundled MinIO's volume; restore your own
   bucket with its own tools. With the bundled Keycloak on a volume, also restore `zeroray-keycloak-data`
   while Keycloak is scaled to 0.
5. Start the control plane: `helm upgrade ... -f my-values.yaml` without the `replicas` overrides. It finds the
   master key marker in the database and requires the key in the token (ADR-0025). If the key is missing, it
   refuses to start and names the key label. That means the token does not match the database: do not delete
   the marker, which would make every sealed value unreadable. Restore the matching token instead.
6. Check: `GET $ADMIN/audit-events:verify` reports an intact chain, the data planes and rays reconnect, a
   test login reaches an application, and a recording made before the backup replays in the admin UI (its
   integrity check passes).

Data plane replicas hold certificates from the internal CA. If the token was restored from before a CA
rotation, their certificates still verify. If you restored a different installation's token, every replica
and ray must join or enroll again.

## Single-node installation

The single-node installer (`deploy/single-node/install.sh`) installs the same chart on K3s, with the bundled
PostgreSQL, MinIO, private ACME CA and Keycloak on volumes, so the same scripts back it up. Run them on the host
as root, with K3s's kubeconfig; in a bundle they are in `backup/`, in a checkout in `deploy/backup/`:

```sh
sudo KUBECONFIG=/etc/rancher/k3s/k3s.yaml ./backup/backup.sh /mnt/backup-a/zeroray-data /mnt/backup-b/zeroray-secrets
```

Keep a copy of the settings you install with (`DOMAIN`, `TLS_*` files, `SECOND_FACTOR`, `APPS`, `ADMIN_ALLOW`,
`EXTRA_VALUES`, ...). The install state in `/var/lib/zeroray-install` is not needed for a restore.

To restore, on a new host (or on the same host after `UNINSTALL=1 UNINSTALL_DATA=1`), point the DNS names at it
and run the installer of the same version with the same settings and the two backup parts:

```sh
sudo DOMAIN=zeroray.example.com ... \
  RESTORE_DATA_DIR=/mnt/backup-a/zeroray-data RESTORE_SECRETS_DIR=/mnt/backup-b/zeroray-secrets ./install.sh
```

The installer applies the saved Secrets, installs the release with the control plane and the private ACME CA
stopped, loads the database, both tokens, the recordings and the Keycloak data with `restore.sh`, and then goes on
as usual: it reuses the restored identity provider and ray group, issues a new data plane join token and enrolls a
new ray in the same group (the old ray stays listed as offline; delete it in the admin UI), and gets new
certificates for the front. The old data plane join token from the backup stays valid until it expires: revoke
it in the admin UI (enrollment tokens) once the new data plane has joined. The installer refuses a host that
already has an installation. If a restore fails, remove the partial installation with
`UNINSTALL=1 UNINSTALL_DATA=1` and run the restore again; a rerun after a restore that finished goes on as a
normal run. Users keep their passwords and
security keys, because the Keycloak data is restored.

## Status

- The WS12 acceptance criterion "backup and restore drill is scripted and passes in CI" is met:
  `deploy/ci/k3d-backup-drill.sh` (`check_backup_restore` in `deploy/ci/k3d-install.sh` with
  `DRILL_RECORDING=1`) runs `deploy/backup/backup.sh` and `restore.sh` at the end of the end-to-end workflow,
  after the feature tour. It requires the same internal CA and ACME CA root, the identity provider, a valid audit
  chain, both data plane replicas, every ray that was online to be online again, and a recording made before the
  backup to replay with the same bytes and a passed integrity check (issue #261). `deploy/ci/k3d-install.sh` on
  its own (other workflows, local runs) runs the drill during the install, before the live tests
  (`BACKUP_DRILL=1`).
  The workflow then runs live flow A (login, open an application through a ray, denial, logout) on the restored
  installation.
- The single-node restore (`RESTORE_DATA_DIR`, `RESTORE_SECRETS_DIR`) runs in the nightly workflow
  (`deploy/ci/nightly/single-node.sh restore-drill`): back up, remove the installation with its data, install
  again from the backup with the installer of the checkout, require the same internal CA and the same Keycloak
  user ID (so the Keycloak volume part runs there), then the single-node tour on the restored installation. Its
  steps also have a unit test (`deploy` `TestSingleNodeRestore_FR_REC_03`).
- With CloudNativePG (`database.cloudnativepg`), the scripts dump the primary. The operator's base backups and
  WAL archiving are a later option for point-in-time recovery (ADR-0055).
- Session recordings in the bundled MinIO are in the backup (ADR-0055, amendment of 2026-12-11). Recordings in
  your own object store are not: back up the bucket with the same schedule as the database, because the
  recording index and the chunk hashes in the audit chain are in the database and the chunks in the bucket.
