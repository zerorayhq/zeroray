# Install

Sources: specification sections 4.1 and 5.13, [`deploy/helm/zeroray/README.md`](../../deploy/helm/zeroray/README.md),
[`deploy/README.md`](../../deploy/README.md), ADR-0021.

## What you install

| Component | Where | Notes |
| --- | --- | --- |
| Control plane | management network, namespace `zeroray-controlplane` | Admin API and admin UI, identity, policy, PKI, audit. Talks to PostgreSQL and the PKCS#11 token, and dials the data planes. |
| Data plane | DMZ, namespace `zeroray-dataplane`, two or more replicas | Public TCP 443 for browsers and ray tunnels. Opens no connection to the management network. |
| Ray | internal networks, next to the applications | Container started with Compose ([rays.md](rays.md)). Dials out to the data plane on TCP 443 only. |
| PostgreSQL 16 | management network | Bundled (test dependency) or external, see below |
| Identity provider | anywhere the browsers and the control plane reach | Keycloak or Microsoft Entra ID ([identity-providers.md](identity-providers.md)) |
| Kubernetes operator (optional) | management cluster, namespace `zeroray-operator` | Image `ghcr.io/zerorayhq/zeroray/operator`, subchart `zeroray-operator` (`operator.enabled`, off by default), also published on its own as `oci://ghcr.io/zerorayhq/zeroray/charts/zeroray-operator`. Turns custom resources and Ingresses into ZeroRay objects through the Admin API ([kubernetes-operator.md](../manuals/kubernetes-operator.md)). |

The chart `deploy/helm/zeroray` installs the control plane and the data plane into one cluster, in
separate namespaces, with NetworkPolicies that allow only the flows of section 4.1. Every namespace enforces
the `restricted` Pod Security Standard.

## Prerequisites

- A Kubernetes cluster (K3s on Ubuntu 22.04 or 24.04 is the reference) with a load balancer for the data
  plane Service (`dataplane.service.type=LoadBalancer`; the default is `ClusterIP`): K3s ServiceLB or an
  external one. The data plane needs the real client address for the policy context and the session binding.
  With an external TCP load balancer that adds a PROXY protocol header (v1 or v2), list exactly that load
  balancer's addresses in `dataplane.proxyProtocol.trustedCIDRs` (rendered as `server.proxy_protocol.trusted_cidrs`
  of the data plane configuration). Only listed peers have a header parsed. Never list a NAT hop, K3s ServiceLB (it adds no
  header) or a range shared with clients, because those could choose their own client address. Prefixes that
  cover every address are refused.
  With a reverse proxy that terminates TLS and reports the client in `X-Forwarded-For` instead, see
  [client-address.md](client-address.md) (`dataplane.forwarded.trustedCIDRs`, rendered as
  `server.forwarded.trusted_cidrs`, ADR-0059).
- DNS for `portal.<base-domain>`, `tunnel.<base-domain>` and `*.<base-domain>` pointing at the data plane
  load balancer. Applications are published as `<slug>.<base-domain>`.
- Access to the image registry. Release images are public at `ghcr.io/zerorayhq/zeroray/*`; for a mirror
  or private registry, create a pull Secret and set `images.pullSecrets`.
- A server certificate for the data plane hosts ([certificates.md](certificates.md)) and one for the Admin
  API listener.
- PostgreSQL, one of: `database.bundled.enabled=true` (single instance, for tests and demos);
  `database.cloudnativepg.enabled=true` (a highly available CloudNativePG cluster in the control plane namespace,
  which needs the CloudNativePG operator 1.30 already running in the cluster); or an external PostgreSQL 16 with
  two roles, a runtime role and a migration role, given as a Secret with `url` and `migrations-url`
  (`database.external.existingSecret`).
- For a highly available control plane (two or more replicas): a network HSM that every control plane node
  reaches, with a partition (token) for ZeroRay and its PKCS#11 client module. See
  [Highly available control plane](#highly-available-control-plane-network-hsm-mode).

## Verify the release signatures

Every release image (index and each platform image), the SPDX SBOM of each platform image and the Helm chart
are signed keylessly with Sigstore cosign by the release workflow (ADR-0079); the signatures are recorded in
the public Rekor transparency log. The "Artifacts" section of each GitHub release lists the image index
digests and the chart digests, and the exact signing identity of that release. Verify by digest, with cosign
v3 (the release uses v3.1.6, pinned in `deploy/supply-chain/tools.sh`):

```sh
cosign verify ghcr.io/zerorayhq/zeroray/controlplane@sha256:<index digest> \
  --certificate-identity-regexp '^https://github\.com/zerorayhq/zeroray/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

- Repeat for `dataplane`, `ray`, `operator`, `acme-ca` and the charts (`ghcr.io/zerorayhq/zeroray/charts/zeroray@sha256:<chart
  digest>`, and `ghcr.io/zerorayhq/zeroray/charts/zeroray-operator@sha256:<chart digest>` when you install the
  Kubernetes operator chart on its own).
- The stricter check for one release replaces the expression with that release's identity, for example
  `--certificate-identity 'https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/tags/v1.0.0'`;
  the release notes print it.
- v0.1.0-rc.3, v0.1.0-rc.4 and v0.1.0 were started from the Actions tab and are signed as the run on `main`.
  Verify them with
  `--certificate-identity 'https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/heads/main'`
  (or `deploy/supply-chain/verify.sh --release v0.1.0 ...`). Every later release runs only from its tag and
  carries the tag identity (ADR-0079, amendment of 2026-12-23); the main identity is accepted for no other
  release.
- The SBOMs are in the release asset `supply-chain.tar.gz`, each with a Sigstore bundle. Verify one with
  `cosign verify-blob --bundle <file>.sigstore.json <file>` and the same two flags. `images.txt` (also signed)
  maps each SBOM file and its sha256 to its image's index and platform digest; check the file's hash against it
  (`sha256sum <file>`), since a bundle alone does not say which image an SBOM describes.
- `deploy/supply-chain/verify.sh --sboms <unpacked supply-chain dir> <image>@<index digest>...` runs all of
  these checks for every platform (requirements below).
- Install what you verified: pull by the verified digest, or mirror the verified digests into your own
  registry. A tag can be moved after verification; a digest cannot. Image tags, chart versions and the
  `<version>` in asset names are the version without a leading `v` (`1.0.0`, `zeroray-1.0.0.tgz`,
  `zeroray-1.0.0-linux-amd64.tar.gz`); only the Git tag and the release carry the `v`.
- Only the digests in the release notes belong to the release. A release run that failed after signing can
  leave signed images that no release lists; a valid signature alone does not make an image a release.
- On `ghcr.io` the signatures are stored next to the images as tags named after the signed digest
  (`sha256-<digest>`, the OCI referrers fallback); they are not images to install.
- Without network access to Sigstore, pass a copy of Sigstore's trusted root with `--trusted-root`.

Releases before the first signed one (v0.1.0-rc.1 and rc.2) carry no signature.

### Check downloaded release assets

The release asset `SHA256SUMS` lists the sha256 of every other asset of the release: the static binaries, the
single-node bundles and their `.sha256` files, the chart packages `zeroray-<version>.tgz` and
`zeroray-operator-<version>.tgz`, `supply-chain.tar.gz`,
`image-scan.tar.gz` and `image-scan-report.md`. It is signed keylessly like the SBOMs, with the Sigstore bundle
`SHA256SUMS.sigstore.json`. Download both next to the assets you need, check the signature, then the files:

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json SHA256SUMS \
  --certificate-identity 'https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/tags/v<version>' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum -c --ignore-missing SHA256SUMS      # one "OK" line per downloaded asset
```

v0.1.0-rc.4 and v0.1.0 were started from the Actions tab and are signed as
`...release.yml@refs/heads/main` instead (their release notes print it); use that identity for exactly these
releases. No later release is signed that way.
Without network access to Sigstore, add `--trusted-root trusted_root.json` with a current copy of Sigstore's
trusted root: the Sigstore bundle carries the Rekor entry and its inclusion proof, so cosign then contacts no
Sigstore service.

`sha256sum -c` alone shows that a download is intact; only the signature check shows that the list comes from
the release workflow. `deploy/supply-chain/verify.sh --sums <dir>/SHA256SUMS` does both: it checks the bundle
against the release policy above and every listed asset that is present in the same directory, and skips (and
counts) the ones you did not download. Add `--release v<version>` to accept only that release's identity; for
v0.1.0-rc.4 and v0.1.0 it is needed, because only then is the run on `main` accepted. Releases up to
v0.1.0-rc.3 have an unsigned `SHA256SUMS` that covers the four static binaries only.

### The single-node installer

The single-node quick install `deploy/single-node/get.sh` performs this check itself before it unpacks or runs
anything (issue #257): it verifies `SHA256SUMS.sigstore.json` with cosign v3.1.6 (from `PATH`, or the released
binary downloaded into a temporary directory and checked against a pinned sha256) under the identity of the
release workflow at the requested tag (or `refs/heads/main` for the releases signed from `main`, up to v0.1.0), then the bundle archive against the verified
`SHA256SUMS`, and fails closed otherwise. The bundle's `install.sh` repeats the check when `SHA256SUMS`, its
Sigstore bundle and the archive are in the directory above the unpacked bundle. `COSIGN_TRUSTED_ROOT` gives
both a local trusted root; `ZERORAY_SKIP_SIGNATURE=1` turns the check off with a warning, for installs that
verified the release by hand as above. Pass the release explicitly (`VERSION=v<version>`), or, from v1.0.0 on,
fetch the release's own `get.sh` asset, which `SHA256SUMS` lists and which installs that release; details in the
[single-node guide](../../deploy/single-node/README.md#quick-install-getsh). The installers of v0.1.0 and
earlier check only checksums.

### Check the images of a single-node bundle

The offline bundle `zeroray-<version>-linux-<arch>.tar.gz` carries the images as archives. Its
`images/images.txt` records, per archive, the image reference, the platform manifest digest and the config
digest; the installer checks the config digest after the import, so it prints config digests, not the index
digests of the release notes. To tie the bundle's ZeroRay images to the verified index digests, unpack the
bundle and `supply-chain.tar.gz`, and run from a checkout of the release tag:

```sh
tar xzf supply-chain.tar.gz                   # ./supply-chain
tar xzf zeroray-<version>-linux-amd64.tar.gz  # ./zeroray-<version>-linux-amd64
deploy/supply-chain/verify.sh --sboms supply-chain --bundle zeroray-<version>-linux-amd64 \
  ghcr.io/zerorayhq/zeroray/controlplane@sha256:<index digest> \
  ghcr.io/zerorayhq/zeroray/dataplane@sha256:<index digest> \
  ghcr.io/zerorayhq/zeroray/ray@sha256:<index digest> \
  ghcr.io/zerorayhq/zeroray/acme-ca@sha256:<index digest>
```

Besides the signatures of the four indexes, every platform image and every SBOM, it checks the bundle's files
against its `SHA256SUMS`, that each ZeroRay archive's manifest digest is the platform image listed under the
verified index in the signed `images.txt`, that this manifest in the registry names the recorded config digest,
and that the archive carries that config. The third-party images in the bundle (PostgreSQL, Keycloak, MinIO,
Traefik) are not signed by ZeroRay; the bundle build checked them against the digests pinned in the chart and
the installer, and `verify.sh` lists them without verifying them. Without the checkout, compare by hand: each
manifest digest in the bundle's `images/images.txt` (third column) must appear in the signed
`supply-chain/images.txt` (after `verify.sh --sboms` or `cosign verify-blob` has checked its bundle) on a line
that starts with the image's repository and the index digest from the release notes. This prints the matching
line for each image; compare its first field with the release notes:

```sh
awk '$1 ~ /^(controlplane|dataplane|ray|acme-ca)$/ { print $3 }' zeroray-<version>-linux-amd64/images/images.txt |
  while read -r d; do grep " $d " supply-chain/images.txt || echo "$d NOT LISTED"; done
```

This hand check covers the manifest digests only; the archives' config digests are then checked by the
installer against `images/images.txt`; that file is in the bundle archive, whose sha256 the signed release
`SHA256SUMS` lists.

### Requirements of verify.sh

`deploy/supply-chain/verify.sh` runs from a checkout of the release tag (`git clone --branch v<version>
https://github.com/zerorayhq/zeroray.git`) and needs bash, git, python3, `sha256sum` and `tar`, and network
access to Sigstore's public instance (cosign fetches its trusted root from `tuf-repo-cdn.sigstore.dev`; a
proxy that blocks that host makes every check fail) and to `ghcr.io` for the image signatures and manifests (not for `--sums` alone).
It runs the cosign and crane versions pinned in `deploy/supply-chain/tools.sh` (cosign v3.1.6, crane v0.22.1):

- If a `cosign` or `crane` on `PATH` reports exactly the pinned version, the script uses it, and Go is not
  needed. Download the released binaries and check them before you put them on `PATH`, for example on linux
  amd64:

  ```sh
  curl -fsSLO https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64
  curl -fsSLO https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign_checksums.txt
  sha256sum -c --ignore-missing cosign_checksums.txt
  sudo install -m 0755 cosign-linux-amd64 /usr/local/bin/cosign
  curl -fsSLO https://github.com/google/go-containerregistry/releases/download/v0.22.1/go-containerregistry_Linux_x86_64.tar.gz
  curl -fsSLO https://github.com/google/go-containerregistry/releases/download/v0.22.1/checksums.txt
  sha256sum -c --ignore-missing checksums.txt
  tar xzf go-containerregistry_Linux_x86_64.tar.gz crane && sudo install -m 0755 crane /usr/local/bin/crane
  ```

  A checksum file downloaded from the same release page shows only that the download is intact, not that it
  is genuine: whoever could replace a binary there could replace its checksum too. These binaries become the
  tools that decide whether ZeroRay's signatures are valid, so for authenticity verify them as their projects
  document: cosign's release artifacts are themselves signed with Sigstore (see the installation and
  verification instructions in Sigstore's cosign documentation, docs.sigstore.dev), and go-containerregistry
  publishes SLSA provenance with its releases. If you cannot do that, use the `go install` path below, where
  the Go checksum database (`sum.golang.org`) authenticates the source modules.

- Otherwise it builds them once with `go install` into `bin/supply-chain`, which needs Go and network access to
  `proxy.golang.org` and `sum.golang.org`. The first run takes about five minutes. An older Go, such as
  Ubuntu 24.04's `golang-go` 1.22, works only because it downloads the newer Go toolchain that cosign requires.
  A `cosign` or `crane` of another version on `PATH` is ignored.

`--sums` needs only cosign; crane is needed only when image references are given.

## Step 1: install the chart

Start from a values file of your own. [`values-k3d.yaml`](../../deploy/helm/zeroray/values-k3d.yaml) is
the documented example for development and CI. It enables test dependencies (bundled PostgreSQL and
Keycloak, self-signed certificates, a break-glass token) that a production installation replaces.

```sh
helm upgrade --install zeroray oci://ghcr.io/zerorayhq/zeroray/charts/zeroray \
  --version <chart version> \
  --namespace zeroray --create-namespace \
  -f my-values.yaml --timeout 10m
```

Values that every installation sets:

| Value | Meaning |
| --- | --- |
| `baseDomain` | Base domain for `portal.`, `tunnel.` and the application hosts |
| `images.pullSecrets` | Pull Secret for the private registry |
| `controlplane.tls.existingSecret` | Certificate of the Admin API listener. Without one, the Admin API is off. |
| `dataplane.tls.existingSecret` | Server certificate for `portal`, `tunnel` and `*.<baseDomain>` |
| `controlplane.pkcs11.keyProvider` | `true` to keep the master key in the PKCS#11 token. The edge link, the break-glass token and the policy engine need it. |
| `controlplane.networkPolicy.adminIngressFrom` | Who may reach the Admin API, as NetworkPolicy peers: the administrators' networks as `ipBlock` CIDRs, an ingress controller or reverse proxy as a `namespaceSelector`, and external systems that push webhook verdicts (the push endpoint shares the port). Empty: no peer at all (`adminIngressDefault: deny`), only `kubectl port-forward` reaches it |
| `database.*` | Bundled or external PostgreSQL, see above |

Recommended for production: `controlplane.networkPolicy.externalEgressTo`, the destinations the control
plane may reach on `externalEgressPorts` (443 by default) as NetworkPolicy peers, usually `ipBlock` CIDRs of
the identity provider, webhook and SIEM targets, the ACME server and the object store. Left empty, any
destination on those ports is allowed. NetworkPolicies match addresses, not host names, so a destination
whose addresses change (a cloud identity provider, for example) needs its provider's published ranges or an
egress proxy. When the issuer or another destination is served through an ingress controller or reverse
proxy inside the cluster (as in the single-node install and the existing-cluster guide), its name resolves to
that pod: list it with a `namespaceSelector` (and `podSelector`), because `ipBlock` entries do not match
ClusterIPs and are not a portable way to match pod addresses. They take effect only with a CNI that enforces NetworkPolicies, including egress rules (K3s'
embedded controller, Calico and Cilium do; check yours): without one, every policy of the chart is ignored.

Optional: `controlplane.audit.checkpointInterval` sets how often the control plane writes a signed audit
checkpoint (`audit.checkpoint_interval`, FR-AUD-03): whole minutes or hours from `1m` to `24h`; empty keeps the
default of one hour. A shorter interval anchors the audit chain in the SIEM sooner
([siem-integration.md](siem-integration.md)).

Do not install with `--wait`: the data plane replicas become ready only after step 2.

The first start of the control plane initializes the SoftHSM2 token on its volume and creates the internal
CA, the master key and the grant signing key inside it. The volume (`zeroray-controlplane-token`) and the
Secret `zeroray-generated` are kept on uninstall. Back them up now ([backup-and-restore.md](backup-and-restore.md)):
without the token, the encrypted data in the database cannot be read.

**Token PIN.** The control plane logs in to the token with the PIN from its PIN Secret (`zeroray-generated`
for the bundled SoftHSM2 token). A wrong PIN makes the control plane exit, and Kubernetes restarts it in
CrashLoopBackOff: every restart costs one login attempt. On a hardware HSM with a PIN retry counter this can
lock the PIN. Fix the PIN Secret before the pod restarts again, or scale the control plane to zero while you
fix it. If the token rejects the PIN while the control plane is running, the provider stops logging in until
the control plane is restarted.

## Highly available control plane (network HSM mode)

By default the control plane keeps its keys in a SoftHSM2 token on a ReadWriteOnce volume. Only one pod can
use that volume, so the chart runs one control plane replica with the `Recreate` strategy and refuses more:
every restart or upgrade of the control plane is a short outage, during which established sessions keep
working on their cached grants and the degraded grace (section 6.5) and new logins fail closed.

Two or more replicas that all serve requests (section 5.1, NFR-HA-02) need a key store that every replica
reaches: a network HSM, used through its vendor's PKCS#11 client module ([ADR-0082](../adr/0082-control-plane-high-availability-and-the-key-store.md)).
All replicas then use the same master key, internal CA key and grant signing keys in the HSM, and the HSM
provides the keys' availability. SoftHSM2 cannot be shared by replicas on different nodes.

Prerequisites:

- A partition (token) on the HSM for ZeroRay, created and initialized with the vendor's tools, and its user
  PIN. The control plane creates its keys in it at the first start; the first replica creates them and the
  others use them (ADR-0025). Keep the partition for the installation's lifetime and back it up with the
  vendor's procedure: `deploy/backup/backup.sh` has no token archive in this mode.
- The vendor's PKCS#11 module and its client files (configuration, client certificate) in a volume the pods
  can mount: for example a projected volume of a ConfigMap and a Secret, an image volume, or a `hostPath`
  prepared on every node. The control plane image is distroless with glibc (`gcr.io/distroless/cc-debian13`,
  [ADR-0086](../adr/0086-distroless-control-plane-image.md)): the module must be built for glibc, bring every
  library it needs beyond glibc, libstdc++ and OpenSSL 3 in the mounted volume (for example with an `RPATH` of
  `$ORIGIN`), and must not rely on a vendor setup script, because the image has no shell. It must
  support CKM_AES_KEY_GEN and CKM_AES_GCM, CKM_EC_KEY_PAIR_GEN with P-256 and CKM_ECDSA, CKM_EC_EDWARDS_KEY_PAIR_GEN and CKM_EDDSA
  (Ed25519). A PKCS#11 proxy such as p11-kit's RPC does not carry the Ed25519 mechanisms and does not work.
- A Secret in the control plane namespace with the PIN under the key `pin`.
- Network access from the control plane nodes to the HSM.
- A new installation. An installation that runs on the SoftHSM2 token cannot switch to this mode by changing
  values: its master key and CA keys are not extractable, so a pod in network HSM mode finds no master key and
  refuses to start (the rollout stops, the old pod keeps serving). Moving keys from SoftHSM2 into an HSM is a
  vendor key migration outside the chart.

Values:

```yaml
controlplane:
  replicas: 2
  pkcs11:
    enabled: true
    keyProvider: true
    initSoftHSM: false              # network HSM mode
    existingSecret: zeroray-hsm-pin # key "pin"
    tokenLabel: zeroray             # the partition's label
    modulePath: /opt/pkcs11/lib/libvendor-pkcs11.so
    moduleMountPath: /opt/pkcs11
    moduleVolume:
      projected:
        sources:
          - configMap:
              name: hsm-client          # module configuration
          - secret:
              name: hsm-client-cert     # client certificate and key
    moduleEnv:
      - name: VENDOR_PKCS11_CONF        # whatever the vendor's module reads
        value: /opt/pkcs11/client.conf
    networkEgress:                      # opens the HSM in the control plane NetworkPolicy
      ports: [1792]
      to:
        - ipBlock:
            cidr: 10.20.30.0/28
```

The module itself (a shared library) is usually too large for a ConfigMap; bring it in an image volume or a
`hostPath`, or in a projected volume next to the configuration where it fits. In this mode the chart:

- mounts no token volume and runs no token-init container; `moduleVolume` is mounted read-only at
  `moduleMountPath` (set `moduleReadOnly: false` only for a client that writes into its directory);
- requires `controlplane.pkcs11.keyProvider`, `moduleVolume` and `existingSecret` (a generated PIN cannot match
  an existing partition). `deploy/backup/restore.sh` does not restore that Secret: recreate it, and restore
  the partition with the vendor's procedure, before a restore;
- uses `RollingUpdate` with `maxSurge: 1` and `maxUnavailable: 0`: a new pod is ready before an old one stops;
- with more than one replica, prefers to place the replicas on different nodes (unless `controlplane.affinity`
  is set) and adds a PodDisruptionBudget (`controlplane.podDisruptionBudget.minAvailable`, default 1).

The nightly CI job `controlplane-ha` (`deploy/ci/k3d-ha.sh`) installs two replicas this way, with a shared
SoftHSM2 token standing in for the HSM, and requires that a rolling restart of the control plane under login
load fails no new login.

## Three-node K3s cluster

A highly available installation runs on three K3s nodes (NFR-HA-01, NFR-HA-03, NFR-OPS-01, issue #262), on
Ubuntu 22.04 or 24.04 LTS:

1. **K3s.** Install the same K3s release on three servers with embedded etcd and Traefik disabled: on the
   first node `--cluster-init`, on the other two `--server https://<first node>:6443`, all with the same
   `K3S_TOKEN` and `--disable=traefik` (section 11.1). Three servers keep the Kubernetes API when one node is
   lost.
2. **CloudNativePG.** Install the operator release the chart supports (see `database.cloudnativepg` above).
3. **Chart.** Install with your values file and [`values-ha.yaml`](../../deploy/helm/zeroray/values-ha.yaml)
   on top:

   ```sh
   helm upgrade --install zeroray oci://ghcr.io/zerorayhq/zeroray/charts/zeroray \
     --version <chart version> --namespace zeroray --create-namespace \
     -f my-values.yaml -f values-ha.yaml --timeout 10m
   ```

   It runs three data plane replicas, one per node (a topology spread constraint: while one of the three
   nodes is down or cordoned, the third replica waits as Pending and two serve), behind K3s ServiceLB with `externalTrafficPolicy: Local`
   (the client address is kept), a PodDisruptionBudget of two, and a three-instance PostgreSQL cluster with
   synchronous replication and automatic failover.
4. **Load balancer or DNS.** Send `portal.`, `tunnel.` and `*.<base-domain>` on TCP 443 to all three nodes,
   with a health check on the data plane Service's health check port
   (`kubectl -n zeroray-dataplane get service zeroray-dataplane -o jsonpath='{.spec.healthCheckNodePort}'`):
   `GET /healthz` there answers 200 only on a node with a ready data plane replica. A check on TCP 443 is
   not enough: with `Local`, ServiceLB still accepts on a node without a ready replica and forwards to a
   replica on another node through a node address, so the session's client address changes and its
   requests are re-authorized, and fail, on every switch. A TCP load balancer that adds no PROXY header,
   or DNS with health checks, both work. Let the load balancer also close the connections of a node it
   marks down (HAProxy: `on-marked-down shutdown-sessions`): connections opened in the seconds before
   the check noticed the lost replica keep the node address as client address until they close. In a
   rolling upgrade the load balancer usually marks no node down: each node keeps a ready replica. When a
   node loses its only replica gracefully (cordoned or drained for maintenance), the load balancer marks it
   down while the replica still drains and closes that node's connections about two seconds later (with a
   one-second check) instead of letting them finish. Clients reconnect through another node. In the
   three-node cloud run (#408) no request failed either way, but the test sends short requests only: a
   long download or a remote desktop session on that node reconnects, where draining would have kept it
   until the replica stops.
   `deploy/ci/cloud/runner.sh` shows the HAProxy settings.
5. **Rays.** Give every ray at least three tunnels (`ZERORAY_RAY_TUNNELS=3`), so that every replica balances
   over every ray of a group ([rays.md](rays.md#how-rays-work)).

Then continue with step 2 below. What `values-ha.yaml` cannot decide for you:

- **Control plane.** On the SoftHSM2 token it keeps one replica, and its token volume decides where it can run:
  with K3s local-path the volume, and so the control plane, stays on one node, and a lost node keeps it down
  until the node is back (established sessions continue on their cached grants and the degraded grace, new
  logins fail closed, NFR-HA-02). Use a storage class whose volumes can attach on another node, or the network
  HSM mode above for two or more replicas.
- **Recordings.** Point `controlplane.recordings.objectStorage` at an S3-compatible store that survives the loss
  of a node (NFR-HA-03); the bundled MinIO runs one instance.
- **Identity provider.** Use your own, highly available one; the bundled Keycloak is a test dependency.

`deploy/ci/cloud/gcp-three-node.sh` rehearses this on temporary Google Cloud VMs: three fresh nodes on the
chosen Ubuntu release, a fourth VM as the TCP load balancer (HAProxy) and client, the installation with
`values-ha.yaml` and every check of the k3d install, the live end-to-end flows and drills (a data plane replica
lost under load, the PostgreSQL primary lost, the control plane unreachable) and optionally the load test at
the sizing of NFR-PERF-01. The nightly job `existing-cluster` runs the same steps on three k3d servers.

## Step 2: join the data plane

The data plane replicas join the control plane with a reusable data plane join token, on connections that
the control plane dials (section 5.13). This needs two values that exist only after step 1:

1. Read the internal CA fingerprint with the control plane binary (the image is distroless and has no shell,
   ADR-0086, so call the binary directly):
   `kubectl -n zeroray-controlplane exec deploy/zeroray-controlplane -c controlplane -- /usr/local/bin/controlplane pki trust-bundle -fingerprint`.
2. Create a data plane join token with the Admin API (System Administrator) and store it in a Secret in the
   data plane namespace. The procedure and the token's lifetime are in
   [data-plane-join-tokens.md](data-plane-join-tokens.md).
3. Upgrade with `dataplane.edge.enabled=true`, `dataplane.edge.joinTokenSecret` and
   `dataplane.edge.joinCAFingerprint`. This also points the control plane's edge link at the headless edge
   Service.
4. Wait until every replica is ready:
   `kubectl -n zeroray-dataplane rollout status deployment/zeroray-dataplane`.

`deploy/ci/k3d-install.sh` (function `enable_edge`) does these four steps for the k3d profile and is a
working reference.

## Step 3: first configuration

The examples write `$ADMIN` for the Admin API base URL, `https://<admin host>/api/admin/v1`. With
`adminIngressFrom` still empty (the default, `adminIngressDefault: deny`) no network peer reaches the Admin API;
use a port-forward until you have listed your administrators' networks or front end:

```sh
kubectl -n zeroray-controlplane port-forward svc/zeroray-controlplane 8443:443
ADMIN=https://localhost:8443/api/admin/v1
```

The chart's self-signed Admin API certificate names `localhost`. With your own certificate, keep its host name
and send the connection to the port-forward instead, for example
`curl --connect-to <admin host>:443:localhost:8443 https://<admin host>/api/admin/v1/...`.

1. **First administrator.** For the first setup, use the break-glass token
   (`controlplane.breakGlassToken.generate=true`, read from `zeroray-generated`) to call the Admin API.
   Create an API token for each role you need (`POST /api-tokens`), then turn the break-glass token off
   (`controlplane.breakGlassToken.generate=false` and `helm upgrade`). The chart README explains why it
   must not stay on.
2. **Identity provider.** Register Keycloak or Entra ID ([identity-providers.md](identity-providers.md)).
3. **Rays.** Create a ray group and enroll a ray ([rays.md](rays.md)).
4. **Applications.** A System Administrator publishes an application (`POST /applications`) with its target
   and ray group. A Policy Administrator then writes a policy and assigns it
   (`PUT /applications/{id}/policy`). An application without a policy is invisible and unreachable
   (FR-POL-01).
5. **Check.** Log in at `https://portal.<base-domain>/` as a user the policy allows, open the application,
   and find the `access` / `allow` entry in the audit log (`GET /audit-events`).

## Status

- The split topology (NFR-OPS-03, ADR-0051) is on `main`: the wrapper charts `zeroray-controlplane` (management
  cluster) and `zeroray-dataplane` (DMZ cluster) take every value of this chart under `zeroray:`. See the chart
  README, "Split topology", and `deploy/ci/k3d-split.sh`, which installs both on two k3d clusters.
- Highly available PostgreSQL with CloudNativePG (`database.cloudnativepg`, NFR-HA-03), the private ACME CA
  (`acmeCA`, step-ca with SoftHSM2, ADR-0056, see [certificates.md](certificates.md)) and the recording store
  (`controlplane.recordings.objectStorage` for an external S3-compatible store, `objectStorage.bundled` as a
  test dependency) are on `main`.
- Two or more control plane replicas need the network HSM mode
  ([above](#highly-available-control-plane-network-hsm-mode), ADR-0082). With the default SoftHSM2 token the
  chart runs one replica, because its token volume is ReadWriteOnce.
- Admin login through the identity provider with role mappings, and the break-glass account with password and
  TOTP, are on `main` (admin guide sections 3, 6 and 18).
- The demo installation on single-node K3s with one command is [`deploy/single-node`](../../deploy/single-node/README.md)
  (ADR-0058).
