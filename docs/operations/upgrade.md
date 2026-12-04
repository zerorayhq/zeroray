# Upgrade and rollback

Sources: [`deploy/helm/zeroray/README.md`](../../deploy/helm/zeroray/README.md), ADR-0006 (forward-only
migrations), ADR-0021, specification sections 5.4 and 6.5 (degraded mode).

## Before an upgrade

1. Read the release notes in [`../releases/`](../releases/) for the target version, in particular new values,
   removed values and known gaps.
2. Back up the database, the PKCS#11 token volume and the Secret `zeroray-generated`
   ([backup-and-restore.md](backup-and-restore.md)). Migrations are forward only, so the database backup is
   the only way back across a schema change.
3. Check that the installation is healthy: `GET $ADMIN/dashboard` shows no open issue that the upgrade could
   hide, and every component is ready.

## Upgrade

```sh
helm upgrade zeroray oci://ghcr.io/zerorayhq/zeroray/charts/zeroray \
  --version <new chart version> --namespace zeroray -f my-values.yaml --timeout 10m
```

What happens:

- **Control plane.** With the PKCS#11 token on a ReadWriteOnce volume, the Deployment uses `Recreate`: the
  old pod stops before the new one starts. The new control plane runs the pending database migrations at
  startup with the migration role (`database.migrate`), then serves. While it is away, the data planes keep
  serving established sessions from their cached grants and the degraded grace (section 6.5, up to 5
  minutes), and new logins fail closed. Plan the upgrade so that the control plane is back within that time.
  A fault injection drill for this behaviour is in review (WS13 !230).
- **Data plane.** The Deployment rolls with `maxUnavailable: 0`, so a new replica is ready before an old
  one stops. A rescheduled replica joins again with the data plane join token under its new pod name, so the
  token in `dataplane.edge.joinTokenSecret` must still be valid ([data-plane-join-tokens.md](data-plane-join-tokens.md)).
  Connections on a replica that stops are dropped and the browser reconnects to another replica.
- **Rays** are not part of the chart. Upgrade them separately ([rays.md](rays.md)). The data plane
  supports the current and the previous tunnel protocol version (section 6.3), so upgrade the cluster first
  and the rays after it.

After the upgrade:

```sh
kubectl -n zeroray-controlplane rollout status deployment/zeroray-controlplane
kubectl -n zeroray-dataplane rollout status deployment/zeroray-dataplane
```

Then log in through the portal, open an application, and check the audit chain
(`GET $ADMIN/audit-events:verify`).

Two known one-off steps after an upgrade, from the chart README:

- A self-signed Admin API certificate created before the `localhost` name was added is re-issued, but the
  running control plane keeps the old one until it restarts:
  `kubectl -n zeroray-controlplane rollout restart deployment/zeroray-controlplane`.
- The control plane reads the break-glass token file only at startup. After rotating it, restart the control
  plane.

From 0.1.0-rc.2 or earlier, once: rays in Kubernetes now get the fixed host name `zeroray-ray`
(single-node installer, `deploy/kubernetes/ray.yaml`). A ray keeps the display name it got at enrollment,
which for a ray enrolled earlier is the name of its first pod. Rename such a ray under
**Connectivity > Rays** (#171).

## Rollback

`helm rollback zeroray <revision>` restores the previous manifests. It does not undo database migrations.

- If the upgrade ran no migration (the release notes say so), a Helm rollback is enough.
- If it ran migrations, an older control plane may refuse the newer schema or misread it. Restore the
  database backup taken before the upgrade, together with the matching token volume and
  `zeroray-generated`, then roll back ([backup-and-restore.md](backup-and-restore.md)). Audit events written
  after the backup are lost in that case. Export them first if a SIEM destination does not already hold
  them.

## Status

- The WS12 acceptance criterion "rolling upgrade from the previous release tag passes with zero failed new
  requests in the load test" has no CI job yet. The load harness exists (`test/e2e/cmd/loadtest`, WS13 !214)
  but no job runs it during an upgrade.
- Two control plane replicas (section 5.1) need the split topology and a shared PKCS#11 token service, which
  are not on `main`. Until then every control plane upgrade is a short control plane outage.
