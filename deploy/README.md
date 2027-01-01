# Deployment and packaging (WS12)

| Path | Content |
| --- | --- |
| [`helm/zeroray/`](helm/zeroray/README.md) | Helm chart, single-cluster profile (section 5.13); `values-k3d.yaml` is the documented values file for k3d, CI and development |
| [`single-node/`](single-node/README.md) | Installation bundle for one Ubuntu server with a public DNS name: `build-bundle.sh <tag>` packs installer, chart, all images and Helm into `zeroray-<tag>-linux-<arch>.tar.gz`; `install.sh` installs it (K3s, Let's Encrypt front, ray, applications) and removes it again (`UNINSTALL=1`); guide `single-node/README.md`, ADR-0058 |
| [`kubernetes/`](kubernetes/README.md) | Step-by-step guide for installing into an existing Kubernetes cluster by hand, with its values file (`values-existing-cluster.yaml`), the Keycloak realm script (security key as second factor, TOTP as alternative), and manifests for the Keycloak ingress, cert-manager certificates and an in-cluster ray; shipped in the bundle as `kubernetes/` |
| [`ray/`](ray/compose.yaml) | Compose file for the ray (FR-CON-01), the ray image with guacd (`Dockerfile`, ADR-0035) and the overlay with the sample remote-access targets (`compose.targets.yaml`) |
| [`targets/`](targets/Dockerfile) | Sample SSH, telnet, VNC and RDP targets for the WS6 end-to-end tests and the demo profile (test fixtures only) |
| [`ci/k3d-install.sh`](ci/k3d-install.sh) | Creates a k3d cluster, installs the chart from locally built images and checks the result |
| [`helm/zeroray-operator/`](helm/zeroray-operator/README.md) | Chart of the Kubernetes operator (ADR-0085, FR-ADM-08): CRDs (copied from `api/crd` by `make generate`), namespace-scoped RBAC, two replicas with leader election, user ClusterRoles without `status`; the subchart `operator` of the zeroray chart (`helm/zeroray/charts/zeroray-operator` is a link to it); `helm/set-operator-chart-version.sh` gives it the release version |
| [`ci/k3d-operator.sh`](ci/k3d-operator.sh) | The operator on the k3d cluster of `k3d-install.sh`: install with `operator.enabled`, custom resources checked in the Admin API with `managed_by`, drift correction, name and policy guards, deletion and Retain |
| [`ci/envtest-assets.sh`](ci/envtest-assets.sh) | Pinned envtest binaries (Kubernetes 1.37.0, SHA-512 checked) for `KUBEBUILDER_ASSETS`: the operator's envtest and the chart's API server test |
| [`helm/zeroray-controlplane/`](helm/zeroray-controlplane/values.yaml), [`helm/zeroray-dataplane/`](helm/zeroray-dataplane/values.yaml) | Wrapper charts of the split topology (management and DMZ clusters, ADR-0051) |
| [`ci/k3d-split.sh`](ci/k3d-split.sh) | Split topology on two k3d clusters with MetalLB in the DMZ cluster: install from both wrapper charts, edge link across clusters, network test that the DMZ cannot reach the management cluster (NFR-OPS-03, NFR-SEC-05) |
| [`ci/k3d-ha.sh`](ci/k3d-ha.sh) | Two control plane replicas in the network HSM mode (a shared SoftHSM2 token as the stand-in HSM, `ci/nightly/controlplane-ha.yaml`) and a rolling restart of the control plane under login load without a failed new login (`ci/hacheck`, NFR-HA-02, ADR-0082); nightly workflow |
| [`ci/e2e-ray.sh`](ci/e2e-ray.sh) | Starts and stops a ray with the sample web and remote-access targets next to the k3d cluster (used by WS13 and WS6) |
| [`acme-ca/`](acme-ca/Dockerfile) | Image of the private ACME CA: step-ca, the step CLI and step-kms-plugin built from their upstream release tags (`build/go.mod`), with SoftHSM2 and its init script (ADR-0056) |
| [`backup/`](backup/backup.sh) | Backup and restore of database and keys: `backup.sh <data-dir> <secrets-dir>`, `restore.sh secrets\|data <dir>` (ADR-0055); the drill runs in `ci/k3d-install.sh` and, with a recording, in `ci/k3d-backup-drill.sh` |
| `deploy_test.go` | Chart and Compose tests (`go test ./deploy/`, needs `helm` for the chart tests) |
| `zabbix/` | Zabbix template (WS10) |

Design decisions are in [ADR-0021](../docs/adr/0021-single-cluster-chart-for-m1.md) and, for the ray image
with guacd, [ADR-0035](../docs/adr/0035-guacd-in-the-ray-container.md).

## Install on k3d

```sh
deploy/ci/k3d-install.sh                 # build, create cluster, install, verify, delete cluster
KEEP_CLUSTER=1 deploy/ci/k3d-install.sh  # keep the cluster for experiments
```

The cluster has one server and one agent (`K3D_AGENTS`, default 1; the older `AGENTS` still works). The data
plane's anti-affinity only prefers spreading its two replicas over the nodes; no check depends on it.
`k3d cluster create` may take up to `K3D_CREATE_TIMEOUT` (a duration with a unit, default `360s`) until every
node has registered, which a loaded CI runner needs.

The sample remote-access targets (`deploy/targets`) take most of a run to build, so when `CI_REGISTRY_IMAGE` is set the script pulls
them from that registry as `$CI_REGISTRY_IMAGE/targets/target-<name>:<content tag>`. The tag is
a hash of every file in `deploy/targets` and of the build recipe (`TARGETS_BUILD_RECIPE` in the script), so any
change there makes a new tag. A missing tag is built once and pushed for the following runs, but only from
protected refs (`CI_REGISTRY_USER`/`CI_REGISTRY_PASSWORD` of the job): an unreviewed branch pulls an existing tag
or builds locally without pushing, so it cannot plant an image that main would pull. After a change to
`deploy/targets` lands, main's first k3d run builds and pushes the new tag. Elsewhere set
`TARGETS_REGISTRY=<repository>` to pull and push, leave it unset to build locally, or set `TARGETS_PUSH=0|1` to
override. A failed pull or push falls back to the local build.

The apt packages inside the targets stay frozen at the versions of the first build of a tag until
`deploy/targets` or the recipe changes. To pick up newer packages (security fixes in the test fixtures), bump
the revision at the end of `TARGETS_BUILD_RECIPE` in `deploy/ci/k3d-install.sh`.

The web applications are built with `make web-build` (every embedded app, including the admin UI under
`/ui/`) once that target exists; until then the script builds only the portal.

Needs Docker, [k3d](https://k3d.io), Helm 3, kubectl, Go, Python 3, curl and Node.js 20.19 or later with npm. Before
the image build it builds the portal (`web/portal`, `npm run build`), because the data plane embeds it
(ADR-0011) and otherwise answers 503 on the portal host and on the denied and error pages of application hosts;
`SKIP_PORTAL_BUILD=1` keeps an existing build. The script checks that the control
plane, two data plane replicas, PostgreSQL, the SoftHSM2 token and Keycloak are ready, that every ZeroRay
container runs as non-root with a read-only root filesystem and probes with `healthcheck`, that a pod in the
data plane namespace cannot reach PostgreSQL, the control plane or Keycloak, and that a ray started
from the Compose file runs next to the sample web target and tries to enroll, with guacd listening on its
loopback and the four sample remote-access targets healthy, that a data plane pod
serves TLS with the certificate the ray trusts, and that a browser on the host reaches Keycloak through
k3d's load balancer on 8080 (issue #102, see below).

The data plane becomes ready only once the control plane dials it. With `ENABLE_EDGE=1` (default) the
script does the second install step of the chart (issue #64):

1. It reads the internal CA fingerprint with `controlplane pki trust-bundle -fingerprint` in the control
   plane container.
2. It creates a reusable data plane join token through the Admin API, authenticated with the generated
   break-glass token (`controlplane.breakGlassToken`), and stores it in the Secret
   `zeroray-dataplane-join`.
3. It upgrades with `dataplane.edge.enabled=true`, which also sets the control plane's `edge_link.targets`
   to the headless edge service.
4. It requires both replicas to be ready, then restarts the data plane and requires both to be ready
   again under their new pod names.

`ENABLE_EDGE=0` skips this; the script then only checks that both replicas started without restarts
(`REQUIRE_DATAPLANE_READY` follows `ENABLE_EDGE`).

The bundled Keycloak realm becomes the control plane's identity provider (flow A). Its issuer is the
browser-facing `http://keycloak.zeroray.localhost:8080/realms/zeroray-dev`, so the control plane must
reach the same URL from inside the cluster, where `*.localhost` does not resolve:

1. After creating the cluster the script adds a CoreDNS rewrite through K3s's `coredns-custom` ConfigMap
   that answers `keycloak.zeroray.localhost` with the Keycloak Service's address.
2. The k3d profile sets `identity.allow_insecure_issuers` (plain HTTP issuer, development only).
3. The script fetches the discovery document from inside the control plane pod, then registers the provider
   through the Admin API (`POST /identity-providers`, client secret from `zeroray-controlplane-oidc`) with the
   realm's separate admin client `zeroray-admin` as `admin_client` (`keycloak.bundled.adminClient`, section 5.2);
   a provider it reuses gets the admin client ID and secret by `PATCH` on every run. Admin login redirects to
   `https://localhost:$ADMIN_PORT/api/admin/v1/auth/callback`, the Admin API port-forward below
   (`controlplane.identity.adminURL`), which is the admin URL of the e2e harness and of the feature tour's k3d
   profile.

`E2E_ENV_FILE=<path>` writes the environment for the WS13 end-to-end suite after a successful install
(mode 0600): `ZERORAY_E2E_ADMIN_URL` and `_ADMIN_TOKEN`, `_POLICY_ADMIN_TOKEN` (an API token with the
Policy Administrator role, valid one day: policy writes need that role, section 5.9; for a longer-lived cluster create a new one with `POST /api-tokens` using the break-glass token, or rerun the script), `_IDP_ID`, `_PORTAL_URL`, `_ENROLL_URL`, `_CA_FILE` (a bundle of
the data plane and Admin API certificates), `_RESOLVE` (Keycloak on the port-forward below, every
other `*.zeroray.localhost` name on 127.0.0.1:443), the realm users and their
passwords, the approver of the access request scenario (`_APPROVER_USER=bob`, `_APPROVER_PASSWORD`,
`_APPROVER_GROUP=engineering`: the scenario maps that realm group to Access Approver for its run and logs bob in to
the admin UI through the admin client, ADR-0069), `_RAY_CMD` and `_STOP_CMD` (the helper below), `_TARGET_HOST=target-web` and
`_TARGET_PORT=8080`, and for the remote-access targets `_REMOTE_TARGETS`
(`ssh=target-ssh:22,telnet=target-telnet:23,vnc=target-vnc:5900,rdp=target-rdp:3389`), `_REMOTE_USER=demo` and
`_REMOTE_PASSWORD` (random per installation; VNC uses only its first 8 characters). It needs `KEEP_CLUSTER=1`. Values are unquoted, so the file works as a dotenv or
`--env-file` file and sourced with `set -a; . "$E2E_ENV_FILE"; set +a`. The Admin API URL is a
`kubectl port-forward` on `localhost:$ADMIN_PORT` (default 18444) that keeps running after the script and
reconnects after a control plane restart (kubectl binds one pod, and the Deployment uses `Recreate`). Stop it
with `kill "$(cat admin-port-forward.pid)"` next to the file. The test process reaches Keycloak the same way:
a second port-forward on `localhost:$KEYCLOAK_LOCAL_PORT` (default 18080, `keycloak-port-forward.pid`) to which
`_RESOLVE` maps `keycloak.zeroray.localhost`, so the OIDC redirects keep the issuer URL. The script checks
that the issuer's discovery document answers through it.

Browsers on the host use k3d's load balancer on 8080 instead. K3s ServiceLB and kube-proxy replace the
browser's address with an svclb pod address or a node address, which the Keycloak NetworkPolicy's namespace
selectors never match (issue #102). `keycloak.bundled.loadBalancerSources` adds exactly those sources for port
8080 only: the svclb pods of the Keycloak Service (`k3sServiceLB: true` in `values-k3d.yaml`) and, filled in by
the script after the cluster is created, each node's InternalIP and the `.0` and `.1` addresses of its pod CIDR
as `/32` blocks. The script fails if the discovery document does not answer through the load balancer. Stop it with `kill "$(cat keycloak-port-forward.pid)"`. A rerun with the same
`E2E_ENV_FILE` directory stops the previous port-forwards, and each loop gives up by itself after about five minutes without a cluster.

The file also carries the fault injection hooks of the WS13 drills (`test/e2e/README.md`, "Fault injection
drills"), each a script without arguments. They act only on the cluster in `ZERORAY_E2E_KUBE_CONTEXT` (never the
current context) and refuse a context that is not `k3d-*` unless `ZERORAY_E2E_HOOKS_ALLOW_ANY_CONTEXT=1`:

| Variable | Script | Does |
| --- | --- | --- |
| `ZERORAY_E2E_CONTROLPLANE_STOP_CMD` | [`ci/e2e-controlplane-stop.sh`](ci/e2e-controlplane-stop.sh) | Scales the control plane to 0 and returns once its pod is gone |
| `ZERORAY_E2E_CONTROLPLANE_START_CMD` | [`ci/e2e-controlplane-start.sh`](ci/e2e-controlplane-start.sh) | Scales it back to 1, waits for the rollout and restarts the Admin API port-forward (PID file in `ZERORAY_E2E_HOOK_DIR`) |
| `ZERORAY_E2E_DATAPLANE_KILL_CMD` | [`ci/e2e-dataplane-kill.sh`](ci/e2e-dataplane-kill.sh) | Force-deletes one ready data plane replica (`ZERORAY_E2E_DATAPLANE_REPLICAS=2`) |
| `ZERORAY_E2E_DATABASE_KILL_CMD` (only with `K3D_DATABASE=cloudnativepg`) | [`ci/e2e-database-kill.sh`](ci/e2e-database-kill.sh) | Force-deletes the PostgreSQL primary (NFR-HA-03) |

The kill hooks print the deleted pod and return at once. The script's own failover drill
(`check_database_failover`) runs before the file is written.

## Ray with Compose

```sh
cd deploy/ray
# .env (not shipped; create it, mode 0600): ZERORAY_DATAPLANE_URL=https://tunnel.<base-domain>,
# ZERORAY_ENROLLMENT_TOKEN=<token>, ZERORAY_ENROLLMENT_CA_FINGERPRINTS=<the token's ca_fingerprints>
# and, for the release you run, ZERORAY_RAY_TAG=<version>
docker compose up -d
```

Step by step, with the enrollment token and the checks: [docs/operations/rays.md](../docs/operations/rays.md).

The ray only dials out (TCP 443 to the data plane) and publishes no port. It runs as UID 65532 with a
read-only root filesystem and keeps its key and certificate in the `ray-state` volume
(`/var/lib/zeroray/ray`). The enrollment token is single use and valid for 24 hours; after the first
start it can be removed from `.env`. The Compose file maps the inputs to the binary's variables
`ZERORAY_ENROLLMENT_DATAPLANE_URL`, `ZERORAY_ENROLLMENT_TOKEN` and `ZERORAY_ENROLLMENT_CA_FINGERPRINTS`
(`enrollment.dataplane_url`, `enrollment.token`, `enrollment.ca_fingerprints`). The last is optional and
recommended: with the token's CA fingerprints (public) the ray trusts only those component CA roots at
enrollment, so a data plane cannot hand it another CA (ADR-0094); without them it trusts the CA bundle it
receives on first use.

The image runs guacd next to the ray for RDP, VNC, SSH and telnet (ADR-0035): guacd listens on
`127.0.0.1:4822` inside the container only, needs no configuration, and the health check covers both
processes. If either process ends, the container exits and Compose restarts it. Build it locally with

```sh
docker build -f cmd/ray/Dockerfile -t zeroray/ray-static:dev .
docker build -f deploy/ray/Dockerfile --build-arg RAY_BASE=zeroray/ray-static:dev \
  -t zeroray/ray:dev deploy/ray
```

Overlays:

| File | Use |
| --- | --- |
| `compose.server-ca.yaml` | Trust a private data plane CA (`ZERORAY_SERVER_CA_FILE=<path>`), for example the self-signed certificate of the k3d profile |
| `compose.k3d.yaml` | Development and CI next to a k3d cluster: resolves `tunnel.zeroray.localhost` to the Docker host and adds the sample web target `target-web` (`traefik/whoami`, port 8080, echoes request headers) |
| `compose.targets.yaml` | Sample remote-access targets `target-ssh:22`, `target-telnet:23`, `target-vnc:5900` and `target-rdp:3389` (user `demo`, password from `ZERORAY_TARGET_PASSWORD`, at least 12 characters), built from `deploy/targets` when missing |

The sample target is part of the ray's Compose project, not of the chart: in section 4.1 targets sit
in the internal network next to the ray and are reachable only through it, and nothing in the cluster
may reach them directly. `deploy/ci/e2e-ray.sh [start|stop]` runs the four files together (`e2e-ray-stop.sh` is the
argument-free stop command); it reads
`ZERORAY_E2E_ENROLLMENT_TOKEN`, `ZERORAY_E2E_RAY_NAME`, `ZERORAY_SERVER_CA_FILE` and
`ZERORAY_E2E_REMOTE_PASSWORD` (`REMOTE_TARGETS=0` leaves the remote-access targets out).

## Supply chain

Third-party images are pinned by tag and digest (`images.<name>.digest` in the chart, `@sha256:` in the
`deploy/` Dockerfiles). SBOMs, signatures and the licence notice of the release images come from
`deploy/supply-chain/` (ADR-0048, see its README), and so does their vulnerability scan, which refuses a release
with a critical vulnerability that has a fix (ADR-0078). The release signs the scanned image digests and the chart
keylessly with Sigstore cosign (ADR-0079); operators verify them as described in
[docs/operations/install.md](../docs/operations/install.md#verify-the-release-signatures).

## Status in M1

- The data plane (WS4) and the ray (WS5) are wired to their real configuration. The data plane's edge
  listener and join (`dataplane.edge.*`, reusable data plane join tokens per issue #64) are off in the k3d
  profile until the control plane's edge link dialer and data plane tokens are on main (WS1, WS11); until
  then the replicas do not become ready.
- Enrollment of the ray needs the control plane side of enrollment (WS1); until then the ray
  retries with backoff.
- The split topology on two clusters, image signing and SBOMs follow. CloudNativePG (`database.cloudnativepg`), the
  bundled MinIO recording store and the private ACME CA (`acmeCA`) are in the chart.
- The private ACME CA image (`deploy/acme-ca/Dockerfile`) is built, published, signed and covered by an SBOM
  and the third-party notice in the main and release pipelines as `acme-ca` (issue #162); the k3d job builds
  it locally.

## Backup and restore

[ADR-0055](../docs/adr/0055-backup-and-restore-of-database-and-keys.md). `deploy/backup/backup.sh <data-dir> <secrets-dir>`
writes `<data-dir>` (the `pg_dump` of the `zeroray` database, the SoftHSM2 token archive and, when installed, the private ACME CA's volume, the bundled MinIO's volume with the session recordings and the bundled Keycloak's data volume, with SHA-256 sums) and
`<secrets-dir>` (the generated Secret with the database passwords and the token PIN, and the data plane join
token Secret). Store the two apart: the token archive is encrypted under the PIN in the secrets part. The script refuses two
directories on the same filesystem unless `--same-place` is given; then move one part away before it is copied
anywhere. Do not run a backup while keys are created or rotated (master key or CA rotation); take it afterwards,
or scale the control plane to 0 for a cold copy. In the network HSM mode (`controlplane.pkcs11.initSoftHSM=false`,
ADR-0082) there is no token volume: the script skips the token archive, and the HSM partition is backed up with the
vendor's tools. The private ACME CA is stopped for a few seconds during the backup
for a consistent copy of its database; ACME clients retry. MinIO and Keycloak are stopped the same way while their volumes are copied (sessions whose policy requires recording are refused meanwhile). To restore into a new cluster, or after deleting the installation:

```sh
deploy/backup/restore.sh secrets <secrets-dir>
helm install zeroray deploy/helm/zeroray --namespace zeroray <values> --set controlplane.replicas=0 --set acmeCA.replicas=0
deploy/backup/restore.sh data <data-dir>
helm upgrade zeroray deploy/helm/zeroray --namespace zeroray <values>
```

`KUBE_CONTEXT` selects the cluster. Recordings in your own object store (not the bundled MinIO) are backed up with its own tools. An
external database is backed up with its own tools (the scripts handle the bundled PostgreSQL and CloudNativePG).
`deploy/ci/k3d-install.sh` runs this as a drill (`BACKUP_DRILL=1` by default): back up, delete the release and
its namespaces, restore. It then requires the same internal CA, the same private ACME root, the identity provider from before, a valid audit
chain and both data plane replicas joined again. The end-to-end workflow runs it after the feature tour instead
(`deploy/ci/k3d-backup-drill.sh`), which also requires a recording from before the backup to replay with the same
bytes and every ray to come back online (issue #261). The single-node installer restores with `RESTORE_DATA_DIR`
and `RESTORE_SECRETS_DIR` ([single-node/README.md](single-node/README.md#backup-and-restore)).
