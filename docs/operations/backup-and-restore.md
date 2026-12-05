# Backup and restore

Sources: ADR-0006 decision 6 (envelope encryption), ADR-0025 (master key at first start), ADR-0014 (PKI
storage), ADR-0055 (backup and restore scripts), specification sections 5.10, 5.12 and 5.14, [`deploy/helm/zeroray/README.md`](../../deploy/helm/zeroray/README.md).

## What to back up

Three things belong together. A database backup without the token that matches it cannot be read.

| Item | Where | Why |
| --- | --- | --- |
| PostgreSQL database | bundled StatefulSet `zeroray-postgresql` or your external PostgreSQL | All state: configuration, policies, sessions, the audit chain, sealed secrets (client secrets, stored application credentials, certificate keys), PKI records |
| PKCS#11 token | PVC `zeroray-controlplane-token` in `zeroray-controlplane`, mounted at `/var/lib/zeroray/softhsm/tokens` | The master key that wraps every data key in the database, the internal CA key and the grant signing key. These keys never leave the token (section 5.14). |
| Secret `zeroray-generated` | `zeroray-controlplane` | The token PIN and SO PIN, the database role passwords, the break-glass token if generated, and the bundled Keycloak passwords |

Also keep your Helm values file and every Secret you created yourself: TLS certificates, the external database
Secret, the registry pull Secret and the data plane join token Secret (`zeroray-dataplane-join` in the k3d
install). Export them as shown below.

Rays keep their key and certificate in their own `ray-state` volume. You do not need to back it
up: a ray that loses it is enrolled again with a new token ([rays.md](rays.md)).

## Scripted backup and restore

`deploy/backup/backup.sh` and `deploy/backup/restore.sh` (ADR-0055) do the steps below for an installation of
the chart: a `pg_dump` of the bundled or CloudNativePG database, the token volume, the private ACME CA's volume
when `acmeCA` is installed, the generated Secret and the data plane join token Secret. They write two
directories that must be stored apart, and refuse when both are on the same filesystem. The usage is in the
header of each script. The end-to-end job on k3d runs them as a drill on every run of the end-to-end workflow (back up, delete the
installation, restore, then the live tests). The manual steps below explain what the scripts do, and are what
you use for an external database or your own volume snapshots.

## Taking a backup

The database and the token change at different times. The token changes only when keys are created or
rotated (first start, CA or grant key rotation, master key rotation), so a token backup stays valid until the
next key event. Take one after the first start and after every key rotation, and a database backup on your
regular schedule.

**Token.** Copy the volume while the control plane is stopped, so SoftHSM2 has no write in progress:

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

Do the same for your TLS Secrets, the registry pull Secret and the external database Secret. Store these files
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

1. Create both namespaces with the metadata that lets the chart's install adopt them (the chart renders the
   namespaces itself with `namespaces.create=true`, and Helm refuses an existing namespace it does not own),
   then apply the saved Secrets:

   ```sh
   for ns in zeroray-controlplane zeroray-dataplane; do
     kubectl create namespace "$ns"
     kubectl label namespace "$ns" app.kubernetes.io/managed-by=Helm
     kubectl annotate namespace "$ns" meta.helm.sh/release-name=zeroray meta.helm.sh/release-namespace=zeroray
   done
   kubectl apply -f zeroray-generated.json -f dataplane-join.json   # plus your TLS, pull and database Secrets
   ```

   Use your release name and release namespace if they differ. The install then sets the Pod Security labels
   on the namespaces. Alternatively install with `namespaces.create=false` and create both namespaces yourself
   with the Pod Security labels of `templates/namespaces.yaml`.

2. Install the chart with the same values, but without a control plane replica, so nothing starts against the
   empty token: `helm upgrade --install ... -f my-values.yaml --set controlplane.replicas=0`. Never set
   `secrets.allowRegenerate` for a restore.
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
5. Start the control plane: `helm upgrade ... -f my-values.yaml` without the `replicas` override. It finds the
   master key marker in the database and requires the key in the token (ADR-0025). If the key is missing, it
   refuses to start and names the key label. That means the token does not match the database: do not delete
   the marker, which would make every sealed value unreadable. Restore the matching token instead.
6. Check: `GET $ADMIN/audit-events:verify` reports an intact chain, the data planes reconnect, and a test login
   reaches an application.

Data plane replicas hold certificates from the internal CA. If the token was restored from before a CA
rotation, their certificates still verify. If you restored a different installation's token, every replica
and ray must join or enroll again.

## Status

- The WS12 acceptance criterion "backup and restore drill is scripted and passes in CI" is met:
  `deploy/ci/k3d-install.sh` (`check_backup_restore`) runs `deploy/backup/backup.sh` and `restore.sh` in the
  end-to-end workflow before the live tests.
- With CloudNativePG (`database.cloudnativepg`), the scripts dump the primary. The operator's base backups and
  WAL archiving are a later option for point-in-time recovery (ADR-0055).
- Session recordings live in the S3-compatible object store (`controlplane.recordings.objectStorage`) and are
  not in the backup (ADR-0055 decision 5). Back up the bucket with the same schedule as the database: the
  recording index and the chunk hashes in the audit chain are in the database, the chunks in the bucket.
