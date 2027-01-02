# Upgrade and rollback

Sources: [`deploy/helm/zeroray/README.md`](../../deploy/helm/zeroray/README.md), ADR-0006 (forward-only
migrations), ADR-0021, specification sections 5.4 and 6.5 (degraded mode).

## Before an upgrade

1. Read the release notes in [`../releases/`](../releases/) for the target version, in particular new values,
   removed values and known gaps.
2. Back up the database, the PKCS#11 token volume and the Secret `zeroray-generated`
   ([backup-and-restore.md](backup-and-restore.md)). Migrations are forward only, so the database backup is
   the only way back across a schema change. Use the backup scripts of the release that is **installed now**
   (from a checkout of its tag), not those of the target release: the scripts from 1.0.0-rc.2 on run
   `zeroray-tools` in the control plane image (ADR-0086), which images of 0.1.0 do not have, so they cannot
   archive the token of a 0.1.0 installation.
3. Check that the installation is healthy: `GET $ADMIN/dashboard` (`$ADMIN` is the Admin API base URL,
   `https://<admin host>/api/admin/v1`) shows no open issue that the upgrade could hide, and every component
   is ready.

### Upgrading from 0.1.0

- **The Admin API closes unless you list who may reach it** (issue #277). Up to 0.1.0 an empty
  `controlplane.networkPolicy.adminIngressFrom` admitted every namespace of the cluster except the data
  plane's. Now an empty list admits nobody (`adminIngressDefault: deny`), and only `kubectl port-forward`
  reaches the Admin API and the admin UI. Before the upgrade, add your administrators' networks
  (`ipBlock`), the namespace of the ingress controller or reverse proxy that publishes `admin.<domain>`, and
  any system that pushes webhook verdicts to `adminIngressFrom`; or set `adminIngressDefault: cluster` to
  keep the old rule while you do. The single-node install lists its front automatically; Helm replaces lists
  instead of merging them, so an `EXTRA_VALUES` file that sets `adminIngressFrom` there must keep the
  `zeroray-front` namespace selector.
- **No shell in the control plane pod** (ADR-0086). The control plane image is distroless: `kubectl exec ...
  -- sh` (or `bash`, `cat`, `tar`, `softhsm2-util`) in the control plane container fails. Call the binaries
  directly, for example `kubectl -n zeroray-controlplane exec deploy/zeroray-controlplane -c controlplane --
  /usr/local/bin/controlplane pki trust-bundle -fingerprint`, and use `kubectl debug` with an ephemeral
  container of your own image for anything else. A network HSM module that needed further Debian packages of
  the former image must now bring its libraries in its volume ([install.md](install.md#highly-available-control-plane-network-hsm-mode)).
  `restore.sh` with `IMAGE` set needs a control plane image of 1.0.0-rc.2 or later.
- **Per-user decision limit.** The data plane now also limits control plane decisions per user: 10 a second
  with a burst of 60, shared by all of the user's sessions and the remote channel, per data plane replica.
  Refused requests get 429. An automated client or a user with many tabs that called applications very often
  on 0.1.0 can now be limited.
- **Audit checkpoint interval.** The new optional value `controlplane.audit.checkpointInterval`
  (`audit.checkpoint_interval`, `1m` to `24h`, empty for the default of one hour) sets how often a signed
  checkpoint is written. Nothing changes if you leave it empty.
- **Migrations 0034 to 0037** run at the first start; none builds a large index. Migration 0035 clears the
  cached webhook verdicts and pending decisions, so each webhook endpoint is called again after the upgrade.
- **Backup first with the 0.1.0 scripts** (see step 2 above); on the single-node installation take a VM snapshot
  or the manual backup of the 0.1.0 guide, because the 0.1.0 installer cannot restore
  ([single-node guide](../../deploy/single-node/README.md#rollback)).
- **Rolling upgrade from 0.1.0 can lose up to 1% of connections.** 0.1.0 data plane replicas stop without
  the tunnel drain (ADR-0084), so requests through a ray can fail while the old replicas stop. Upgrades from
  later releases drain the tunnels and lose none.
- **A proxy in front of the data plane** that is not built on Go `net/http` must reject or normalise requests
  that carry both `Transfer-Encoding` and `Content-Length` (ADR-0088,
  [client address](client-address.md)).

### Upgrading from 1.0.0-rc.3

- **Migration 0038 (signed ray trust, [ADR-0094](../adr/0094-signed-ray-trust-pinning-revocation-root-rotation.md))**
  runs at the first start. It adds CA fingerprints to enrollment tokens, links each component CA root to the
  root it replaced, and adds tables for the endorsement signer certificates and the signed `RootRotation` and
  `RayRevocation` messages (`db/migrations/ws11/0038_ray_trust.sql`). It builds no large index. Because the
  schema changes, `helm rollback` alone does not take you back to 1.0.0-rc.3: a rollback needs the backup taken
  before the upgrade (see [Rollback](#rollback)).
- **Upgrade every data plane before the rays.** The data plane relays the signed root rotations (`TrustUpdate`)
  and the signed ray revocations to rays of this release, and relays the rotations in the enrollment response.
  Upgrade the control plane and every data plane first: with the single-cluster chart that is one
  `helm upgrade`; in the split topology upgrade the `zeroray-controlplane` release and then the
  `zeroray-dataplane` release of every DMZ cluster. Then upgrade the rays ([rays.md](rays.md#upgrade)). A ray of
  this release behind a data plane of 1.0.0-rc.3 gets no root rotations and no signed revocations, and a pinned
  ray that enrolls through such a data plane after an emergency CA rotation refuses the response for good and
  uses up its token. Rays of 1.0.0-rc.3 keep working behind the new data plane; they announce no
  `trust.root-rotation` capability and still need a new enrollment inside the publish window of a CA rotation
  ([certificates.md](certificates.md)).
- **CA pinning applies only to new enrollments with new tokens.** Only tokens created after the upgrade list
  `ca_fingerprints`; tokens created before it have none. A ray pins the component CA only when it enrolls with
  `ZERORAY_ENROLLMENT_CA_FINGERPRINTS` set to its token's fingerprints; the setting is read only at
  enrollment. Rays enrolled before the upgrade keep the trust anchors they got then, and after their image
  upgrade they follow signed root rotations from those anchors without a new enrollment. To pin an existing
  ray, enroll it again with a new token and its fingerprints ([rays.md](rays.md)). The single-node installer and
  the Kubernetes operator pass the fingerprints to the rays they enroll; `deploy/kubernetes/ray.yaml` reads them
  from the key `ca-fingerprints` of the Secret `ray-enrollment`, which you fill with the token.
- **Log key `jti` renamed to `grant_jti`** in the data plane and ray logs (#392), for example in `grant
  refused`, `ssh host key mismatch; stream refused`, `stream rejected` and `stream accepted in the degraded grace period`. Update
  saved searches, parsers and alerts of a log platform or SIEM that reads the component logs and filters or
  joins on `jti` (the log records are listed in the
  [administrator guide](../manuals/admin-guide.md)). The audit events exported to SIEM are unchanged.
- **The alert `ZeroRayPolicyDecisionSlow` fires at 50 ms instead of 10 ms** (NFR-PERF-04,
  [ADR-0093](../adr/0093-policy-evaluation-and-decision-latency-limits.md)): it fires when the 95th percentile of
  the whole decision stays above 50 ms for 10 minutes. The chart's `PrometheusRule`
  (`monitoring.prometheusRule.enabled`) follows the upgrade. A copy of `deploy/grafana/zeroray-alerts.yaml`
  loaded as a rule file, or wrapped in your own `PrometheusRule`, still has `> 0.01`: replace it with the file of
  the new release ([monitoring.md](monitoring.md)).
- **With `values-ha.yaml` set every ray to at least 3 tunnels.** The high-availability values, new in this
  release, run three data plane replicas. Set `ZERORAY_RAY_TUNNELS=3` (Compose, `.env`) or `ray.tunnels: 3` for
  every ray, so that each replica balances over every ray of a group ([rays.md](rays.md)).

## Upgrade

```sh
helm upgrade zeroray oci://ghcr.io/zerorayhq/zeroray/charts/zeroray \
  --version <new chart version> --namespace zeroray -f my-values.yaml --timeout 10m
```

`--timeout` only matters for flags that make Helm wait (`--wait`, `--atomic`, `--rollback-on-failure`). If
you use one of them, set `--timeout` longer than the longest migration of the release (the release notes name
long index builds), or leave those flags out and watch the rollout yourself. With `--atomic` an upgrade that
times out is rolled back: the new pod is deleted in the middle of its index build. The build resumes on the
next upgrade (see [Interrupted migrations](#interrupted-migrations)), but the time it took is lost.

What happens:

- **Control plane in the network HSM mode** (`controlplane.pkcs11.initSoftHSM=false`, two or more replicas,
  ADR-0082). The Deployment rolls with `maxUnavailable: 0`: a new pod runs its `migrate` init container and
  becomes ready before an old one stops. While the new pod migrates, the old replicas keep serving on the new
  schema, so a migration must stay readable by the previous version's replicas (ADR-0006 tolerates a newer
  schema version; ADR-0073 is to be revisited for more than one replica). The
  nightly job `controlplane-ha` (`deploy/ci/k3d-ha.sh`) checks that a rolling restart of two replicas fails no
  new login, and the nightly job `upgrade-ha` checks the same for the upgrade from the previous release,
  with the migrations added since then (see [Tested upgrade path](#tested-upgrade-path)).
- **Control plane with the SoftHSM2 token** (the default). The token is on a ReadWriteOnce volume, so the
  Deployment uses `Recreate`: the old pod stops before the new one starts. The new pod's `migrate` init container applies the pending
  database migrations with the migration role, then the control plane starts and serves. The init container
  has no time limit, so a long migration keeps the pod in `Init` instead of being killed by the startup probe
  (see [Interrupted migrations](#interrupted-migrations)). While it is away, the data planes keep
  serving established sessions from their cached grants and the degraded grace (section 6.5, up to 5
  minutes), and new logins fail closed. Plan the upgrade so that the control plane is back within that time.
  The fault injection drill `TestDrill_ControlPlaneUnreachable` (`test/e2e/drill_test.go`) checks this
  behaviour when run with `ZERORAY_E2E_DRILLS=1` and the fault hooks; the end-to-end job on k3d has the
  hooks but does not set that variable, so it skips the drill today.
- **Data plane.** The Deployment rolls with `maxUnavailable: 0`, so a new replica is ready before an old
  one stops. A rescheduled replica joins again with the data plane join token under its new pod name, so the
  token in `dataplane.edge.joinTokenSecret` must still be valid ([data-plane-join-tokens.md](data-plane-join-tokens.md)).
  A replica that gets SIGTERM reports not ready at once and keeps serving for 5 seconds
  (`server.shutdown_delay`) while Kubernetes takes it out of the Service endpoints. Then it stops: it
  closes idle connections, which the browser reopens on another replica, finishes the requests in flight
  and sends `Drain` on each ray tunnel. The ray opens a replacement tunnel to another replica before this one goes, and
  the tunnel is closed once the replica's last stream on it has ended (at most 10 seconds). When no replica
  can take a request because the ray is just moving its tunnel, the replica holds the request for up to 5
  seconds until the tunnel arrives instead of answering 502 ([ADR-0084](../adr/0084-data-plane-drain-and-tunnel-wait.md)). Long-lived connections on
  the stopping replica (remote sessions, WebSockets) end with it and the browser reconnects.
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

## Tested upgrade path

The nightly workflow (job `upgrade`, [`deploy/ci/k3d-upgrade.sh`](../../deploy/ci/k3d-upgrade.sh)) rehearses the
upgrade from the previous release on k3d the way this page describes it, and so does the release gate:

1. Install the previous release (`PREV_VERSION`, now 0.1.0) with its own install script and its published images.
2. Build the candidate's images and make them available to the cluster.
3. While sessions that logged in before send requests to an application through a ray (8 kept-alive
   connections, 4 requests a second), run `helm upgrade` with the values the release runs with
   (`helm get values`) and the candidate's values file on top, and wait for the control plane and data plane
   rollouts.
4. Require that the requests succeed (with the exception below), that the sessions still work, that a new login
   reaches the application, and that the audit chain is intact (`TestUpgradeUnderLoad_NFR_OPS_01`, `test/e2e`).
   Replicas of 0.1.0 stop without the drain of [ADR-0084](../adr/0084-data-plane-drain-and-tunnel-wait.md),
   so up to 1% of the requests may lose their connection or get 502 while the old replicas stop: a stopping
   0.1.0 replica drops its connections and ray tunnels at once, and the remaining 0.1.0 replica does not wait
   for the ray to move its tunnel. Runs saw 2 of 2,560 and 14 of 2,616 (11 of them 502, within about a
   second). Every other wrong answer fails the job.
5. Restart the upgraded data plane (`kubectl rollout restart`) under the same load, and require that no
   request fails at all: both the stopping and the new replicas drain.

The rays of the previous release stay as they are during the job, so it also checks that the new data plane
serves rays one version behind. New logins during the control plane's restart are not part of the zero-failure
requirement of this job: its control plane has one replica with the SoftHSM2 token, so new logins fail closed
until it is back (see Control plane above, issue #278).

The nightly job `upgrade-ha` (`deploy/ci/k3d-upgrade.sh` with `UPGRADE_HA=1`, issue #307) covers the network HSM
mode. It installs the previous release (now 1.0.0-rc.3, the first release with that mode) with two control
plane replicas and a shared SoftHSM2 token as the stand-in HSM, as the job `controlplane-ha` does, then runs the
same `helm upgrade` while full logins through the identity provider, login starts and requests of a portal
session keep going (`deploy/ci/hacheck`). None of them may fail, also while each new replica runs its
`migrate` init container and the old replicas serve on the new schema. Afterwards both replicas must run the
new image and report the same internal CA, and every migration of the new version must be applied. The
migrations it runs are the ones added since the previous release: from 1.0.0-rc.3 that is migration 0038 (signed
ray trust); when there are none, the job covers the rollout but no schema change; its log names the count.

## Interrupted migrations

Some migrations build an index with `CREATE INDEX CONCURRENTLY`, so audited requests keep working while the
index builds. On a large `audit_events` table such a build can take many minutes. Watch it with:

```sh
kubectl -n zeroray-controlplane logs deploy/zeroray-controlplane -c migrate -f
```

and, in PostgreSQL, `SELECT phase, blocks_done, blocks_total FROM pg_stat_progress_create_index;`.

If the build is interrupted (the pod is deleted or evicted, the node restarts, the database fails over, or
someone cancels the statement), PostgreSQL either leaves an INVALID index of that name behind or finishes
the index without the migration being recorded in `schema_migrations`. **No manual step is needed.** On the
next attempt the control plane checks for an index of the same name on the same table:

| What it finds | What it does |
| --- | --- |
| No index of that name | Builds the index |
| An INVALID index | Logs `dropping INVALID index left by an interrupted migration`, drops it with `DROP INDEX CONCURRENTLY` and builds it again |
| A valid index | Logs `index of an interrupted migration already exists and is valid`, keeps it and records the migration |
| A table, sequence or other relation of that name, or an index of that name on another table | Stops with `existing relation blocks a concurrent index migration` and names the relation |

**Orphaned build.** When the pod is killed, PostgreSQL may not notice the lost connection until the
statement ends, so the old session can keep building the index and keep holding the migration lock. The new
`migrate` init container then logs `waiting for migration lock` right away and every 30 seconds, with the
holder's backend PID (`holder_pids`). This is expected: once the old build ends, the lock is released and
the new attempt records the finished index or rebuilds an INVALID one. To check on the old session, run
`SELECT pid, state, query_start, query FROM pg_stat_activity WHERE pid = <holder pid>;`. Only end it with
`SELECT pg_terminate_backend(<pid>);` if you would rather start the build again than wait.

The last case in the table is not left over by an interrupted build, so the control plane does not remove
it. Find out where the relation comes from (a manual change, a restore into the wrong database), then rename
or drop it with the migration role. The `migrate` init container retries on its own with Kubernetes' restart
back-off (up to 5 minutes between attempts); delete the control plane pod to retry at once:

```sh
psql "$MIGRATIONS_URL" -c 'ALTER INDEX public.<name> RENAME TO <name>_old;'   # or DROP INDEX CONCURRENTLY
kubectl -n zeroray-controlplane delete pod -l app.kubernetes.io/component=controlplane
```

A migration that runs outside a transaction and does not only build indexes cannot be resumed this way. If
one fails, its error says that statements before the failing one may already be applied: compare the
database with the migration file and the release notes before you retry, and restore the backup if in doubt.
The image carries the files in `/usr/share/zeroray/migrations` but has no shell to read them; take the same
files from `db/migrations/` in a checkout of the release tag.

The `migrate` init container runs whenever the chart configures a database. It sees only the migration
role's URL. Of `controlplane.extraEnv` it gets every variable except two kinds: those ending in `_FILE`, which
point into volumes that only the server container mounts, and those taken from a Secret (`valueFrom.secretKeyRef`).

**Applying migrations yourself (`database.migrate: false`).** With `controlplane.config.database.migrate: false`
the chart leaves out the init container and the server does not migrate. You then apply the migrations of the
new release before you upgrade, with the new image's `controlplane migrate`. The command always applies them,
whatever `database.migrate` says. It needs the configuration's `database.migrations_dir` (the image has them in
`/usr/share/zeroray/migrations`) and the migration role's URL:

```sh
# From a host that reaches PostgreSQL; the file holds only the migration role's URL.
# --user: the image runs as UID 65532 otherwise, which cannot read a file of mode 0600 owned by you.
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/migrations-url:/run/secrets/migrations-url:ro" \
  -e ZERORAY_DATABASE_MIGRATIONS_DIR=/usr/share/zeroray/migrations \
  -e ZERORAY_DATABASE_MIGRATIONS_URL_FILE=/run/secrets/migrations-url \
  ghcr.io/zerorayhq/zeroray/controlplane:<new version> migrate
```

The URL holds the migration role's password, so pass it as a file (`ZERORAY_DATABASE_MIGRATIONS_URL_FILE`), not
on the command line. Inside the cluster, run the same container as a one-off Job. The namespaces enforce the
restricted Pod Security Standard, so copy the security context of the control plane pod. The network policies
admit only the chart's pods to PostgreSQL, so give the Job the control plane's labels or allow it explicitly.
The command prints JSON logs and exits non-zero on failure. Interrupted index builds resume the same way as
described above.

While the migrations run, the new control plane does not serve yet. With the `Recreate` strategy (SoftHSM2
token volume) the old pod is already gone, so new logins fail closed for as long as the migrations take,
beyond the degraded grace of the data planes. Plan upgrades that add an index to `audit_events` for a quiet
period; the release notes name such migrations. In the network HSM mode the old replicas keep serving until
the new pod is ready.

## Rollback

`helm rollback zeroray <revision>` restores the previous manifests. It does not undo database migrations.

- If the upgrade ran no migration (the release notes say so), a Helm rollback is enough.
- If it ran migrations, an older control plane may refuse the newer schema or misread it. Go back to the
  backup taken before the upgrade, together with the matching token volume and `zeroray-generated`
  ([backup-and-restore.md](backup-and-restore.md)): `restore.sh data` refuses a database that already has
  tables, so remove the release and its namespaces (`helm uninstall`, then delete `zeroray-controlplane`,
  `zeroray-dataplane` and, with the bundled Keycloak, `zeroray-idp`; this deletes the kept token volume and
  Secrets too, so check the backup first), and restore into a new installation of the **older** chart version
  with the restore script of that older release. Audit events written after the backup are lost in that
  case. Export them first if a SIEM destination does not already hold them.

## Status

- The WS12 acceptance criterion "rolling upgrade from the previous release tag passes with zero failed new
  requests in the load test" is checked by the nightly job `upgrade` (see Tested upgrade path), which also runs
  in the release gate, for an upgrade from a release that already has the drain of ADR-0084. From 0.1.0, which
  has no drain, the job allows up to 1% lost connections or 502 answers while the 0.1.0 replicas stop, and none
  in the rolling restart of the upgraded data plane. Its load is the requests of established sessions; the
  separate load harness (`test/e2e/cmd/loadtest`) is not used there.
- Two control plane replicas (section 5.1) need the network HSM mode ([install.md](install.md#highly-available-control-plane-network-hsm-mode),
  ADR-0082). With the default SoftHSM2 token every control plane upgrade is a short control plane outage.
