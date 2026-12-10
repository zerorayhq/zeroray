# ADR-0056: Private ACME CA: step-ca with SoftHSM2

- **Status:** accepted (owner decision on 2026-11-26); decision 1 amended 2026-12-10 (issue #275)
- **Date:** 2026-11-26
- **Workstream:** WS12 (chart and image), WS11 (ACME client)
- **Issue:** #115; specification change in MR !273

## Context

FR-CRT-03 requires a private ACME CA in the deployment. It issues the certificates of the published internal
applications (the target web servers), and rays trust its root when they verify HTTPS targets
(FR-ACC-07). FR-CRT-04 requires every CA private key to be used only through PKCS#11, with SoftHSM2 as the
first token. The specification named Let's Encrypt Boulder for this CA.

Boulder turned out to be a poor fit for a product chart. Upstream it needs MariaDB, ProxySQL, Redis, Consul,
Vitess and Certificate Transparency logs, and its README advises against running it outside Let's Encrypt. On
2026-11-26 the owner chose step-ca with SoftHSM2 instead. The owner then confirmed what the choice is for:
target applications that need TLS (web servers) get and renew certificates automatically. The specification is
aligned in MR !273.

## Decision

1. **step-ca, unmodified upstream, HSM build.** The image `deploy/acme-ca/Dockerfile` starts from
   `docker.io/smallstep/step-ca:0.30.2-hsm`, pinned by digest. That build is linked with CGO and contains
   the PKCS#11 KMS and `step-kms-plugin`; the default step-ca image is built without CGO and cannot load a
   PKCS#11 module. The image adds only Debian's `softhsm2` package and the init script `deploy/acme-ca/init.sh`.
   The main and release pipelines build it as `acme-ca`, push it to the private registry with the other
   images, and give it an SBOM, a place in the third-party notice and a cosign signature (ADR-0048, issue
   #162). Syft does not read Go module licences, so step-ca, the step CLI and step-kms-plugin are listed in
   `deploy/supply-chain/extra-components.json`. `deploy/ci/k3d-install.sh` builds it locally for the k3d job.
2. **Keys only in its own token.** The CA uses a SoftHSM2 token `zeroray-acme-ca` on its own volume,
   separate from the control plane's token, so the two workloads never share a ReadWriteOnce volume. On first
   start the init container initializes the token, creates EC P-256 root and intermediate keys inside it
   (`step kms create`), and issues the self-signed root (10 years) and the intermediate (5 years) with those
   keys (`step certificate create --kms`). step-ca signs through `kms.type: pkcs11`. No CA private key is
   written to a file. The token PIN and SO PIN are chart-generated values in `zeroray-generated`, or an
   existing Secret. A separate token is a refinement of section 5.14, which places the CA keys in "the PKCS#11
   token"; both tokens sit behind the same PKCS#11 rules. Another module, such as a hardware HSM, replaces
   SoftHSM2 by configuration only. Set `acmeCA.pkcs11.modulePath`, mount the module with
   `acmeCA.pkcs11.moduleVolume` (and `moduleEnv` for its settings), and set `acmeCA.pkcs11.initSoftHSM=false`.
   The token is then set up with the vendor's tools, and the init container only creates the keys in it. Key
   creation runs only after a definite "not found"; any other lookup error stops the init container.
3. **ACME for any standard client.** One ACME provisioner named `acme` with `http-01`, `dns-01` and
   `tls-alpn-01`, no External Account Binding, certificates of 30 days by default (90 at most). The directory
   is `https://zeroray-acme-ca.<controlplane namespace>.svc/acme/acme/directory`, Service port 443. Target
   servers use certbot, lego or any RFC 8555 client with their own renewal timers. The control plane's ACME
   client (WS11, ADR-0045) uses the same directory without code changes. Access is limited by NetworkPolicy:
   by default every namespace except the data plane namespace may connect, and operators add `ipBlock` entries
   for target networks. The CA may open validation connections to ports 80 and 443. Because rays trust
   this root for all upstream HTTPS, `acmeCA.allowedDNSNames` (step-ca's x509 name policy) should list the
   internal domains in production; with a list set, no other name and no IP identifier is issued. The
   validation connections let an ACME client make the CA send HTTP requests to any address on those ports. That
   is a limited request-forgery path, which the ingress restriction and the egress ports bound.
4. **Root distribution.** The init container writes the root to the ConfigMap `zeroray-acme-ca-root`
   (key `ca.crt`). It uses a projected service account token that only the init container mounts, under a
   Role limited to `get` and `patch` on that one ConfigMap. When `acmeCA.enabled` is set and
   `controlplane.upstreamTrust.privateCA` is empty, the control plane mounts that ConfigMap as
   `upstream_trust.private_ca_file`. It then hands the root to every ray, so rays verify the targets'
   certificates. The ConfigMap and the volume are kept on uninstall.
5. **Database and backup.** step-ca keeps ACME accounts, orders and issued certificate records in BadgerDB on
   the CA's volume, next to the token and the CA certificates. PostgreSQL would add a second database role and
   schema for little gain, since the CA is a single instance. `deploy/backup/backup.sh` stops the CA for a few
   seconds and archives the volume cold, because step-ca has no online backup of BadgerDB. The archive goes to
   the data part (ADR-0055); the token PIN stays in the secrets part. `restore.sh data` writes it back while the
   CA is installed with `acmeCA.replicas=0`. The backup fails rather than copy a running database. The CI drill
   requires the same root after the restore. The root ConfigMap carries its data across upgrades through Helm
   `lookup`. Tools that render without the cluster apply it empty, and the CA's next start writes the root again.
6. **One instance.** The CA runs as one replica with the `Recreate` strategy. A short outage only delays
   issuance and renewal, which ACME clients retry, and certificates stay valid for weeks.
7. **Evidence in CI.** `deploy/ci/k3d-install.sh` (`check_acme_ca`) checks three things. The published root
   must be the control plane's upstream trust file. A sample HTTPS target in its own namespace must get a
   certificate over ACME (lego, pinned by digest, http-01) while trusting only that root. The certificate must
   chain to the root for the target's name.

## Consequences

- Boulder is not deployed. The certificate rows of section 5.14 name step-ca (MR !273).
- `docker.io/smallstep/step-ca` (Apache-2.0) and SoftHSM2 (BSD-2-Clause) join the third-party list of
  ADR-0048. The CA image gets a CI build, SBOM, licence notice and signature like the other images (#162).
- Rotation of the step-ca root or intermediate is a manual operator procedure for now: create a new key in the
  token, issue the certificate and restart. Automating it is follow-up work if needed.
- The split topology (ADR-0051) installs the CA with the management chart. Targets in other networks reach it
  through `acmeCA.service`.

## Amendment of 2026-12-10: step-ca built from source (issue #275)

**Context.** The upstream image `smallstep/step-ca:0.30.2-hsm` (2026-03-23) is still the newest HSM build. Its
binaries are built with Go 1.26.1 and link outdated modules; the image scan of v0.1.0 found 51 HIGH and 2
CRITICAL vulnerabilities with a fix in them (ADR-0078 amendment of 2026-12-10). Since that amendment fixable HIGH
findings block the release, and waiting for upstream is not a plan. The upstream source tags are newer: step CLI
v0.31.0 and step-kms-plugin v0.17.0; step-ca v0.30.2 is still the newest step-ca release.

**Decision.** Decision 1 changes from "unmodified upstream image" to "unmodified upstream source":

- `deploy/acme-ca/build/go.mod` is a build-only module (never imported by ZeroRay code, not part of the main
  module) whose `tool` directives name `github.com/smallstep/certificates/cmd/step-ca` v0.30.2,
  `github.com/smallstep/cli/cmd/step` v0.31.0 and `github.com/smallstep/step-kms-plugin` v0.17.0. It requires the
  fixed versions of the vulnerable dependencies; `go.sum` pins every module and the Go checksum database
  verifies them. It has no `replace` directive, so no upstream file is changed (checked by `test_notices.py`).
  It keeps the `godebug` settings the upstream release binaries were built with (`go version -m`).
- `deploy/acme-ca/Dockerfile` builds the three programs with the project's Go image (the same digest as the
  control plane) and cross-compiles for linux/amd64 and linux/arm64 like the control plane: step-ca and
  step-kms-plugin with CGO for PKCS#11, the step CLI without CGO, as upstream does. The build tag `noyubikey`
  leaves out the YubiKey PIV KMS, which needs the PC/SC library and is not used by the chart; every other KMS
  stays as upstream builds it (go.step.sm/crypto's other `no*kms` tags do not compile in this version).
- The runtime is `debian:trixie-slim` (pinned by digest) with `apt-get upgrade` and only `ca-certificates`,
  `curl` (the init script's ConfigMap update) and `softhsm2`, user `step` with UID and GID 1000 and home
  `/home/step`, as in the upstream image. The upstream image's OpenSC, YubiHSM and PC/SC packages are gone; a
  hardware HSM's module is mounted by the operator anyway (decision 2). The binaries carry no file capability,
  so the copy step that removed `cap_net_bind_service` is gone.
- The step CLI moves from 0.30.2 to 0.31.0, the release that requires step-ca 0.30.2 itself. The init script uses
  only `step kms`, `step certificate create --kms` and `step certificate fingerprint`, which did not change.
  `extra-components.json` and `LICENSES.md` name the three source tags; `test_notices.py` checks them against
  `build/go.mod` and the Dockerfile's version arguments.
- Dependabot does not watch `deploy/acme-ca/build` yet; updating it is part of the WS12 base image routine, and
  the nightly scan reports any module that falls behind.

**Consequences.**

- The image has no CRITICAL and no fixable HIGH finding (Trivy v0.76.2, database of 2026-12-10), and the two pgx
  exceptions are removed. Upgrading step-ca to a later release is a `go get -tool` of the new tag, a `go mod
  tidy` and a bump of the version argument.
- Each build compiles the three programs (a few minutes per platform without a build cache), including the
  k3d install in CI.
- The image is smaller and carries fewer Debian packages than the upstream one.

