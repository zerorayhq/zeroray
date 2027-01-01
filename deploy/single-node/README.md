# ZeroRay installation (single node)

Sources: specification section 5.13 (demo environment), [ADR-0058](../../docs/adr/0058-single-node-installation.md),
[ADR-0059](../../docs/adr/0059-client-address-from-trusted-forwarding-proxies.md), [`install.sh`](install.sh),
[`build-bundle.sh`](build-bundle.sh), [`values-single-node.yaml`](../helm/zeroray/values-single-node.yaml).

ZeroRay is delivered as one **installation bundle** per version, for example
`zeroray-1.0.0-linux-amd64.tar.gz` for release `v1.0.0` (the file name carries the version without the
leading `v`). It contains everything a server needs: the installer, the Helm
chart, all container images, Helm itself and this guide. You unpack it on **one Ubuntu server with a public DNS
name** and run one command. The server needs no access to the image registry.

Every [GitHub release](https://github.com/zerorayhq/zeroray/releases) has bundles for amd64 and arm64. A
bundle contains copyleft software (the ray image with GPL components, MinIO under AGPL-3.0); the third-party
notices in the bundle and the release list the source of each component.

The result is a complete ZeroRay on that server: K3s, the control plane, the data plane, PostgreSQL,
Keycloak with a ready test realm, MinIO for session recordings, the private ACME CA and one ray. Browsers
get trusted Let's Encrypt certificates.

To install into a Kubernetes cluster that already exists, use the same bundle with
[the existing-cluster guide](../kubernetes/README.md) instead.

It is meant for demos, evaluations and internal tests, **not for production**: the database, the identity
provider and the object store are the bundled test dependencies, and there is no high availability. For
production follow [install.md](../../docs/operations/install.md).

## In short

```sh
tar xzf zeroray-<version>-linux-amd64.tar.gz
cd zeroray-<version>-linux-amd64
sudo DOMAIN=demo.example.com ADMIN_ALLOW=<your office network> ./install.sh
```

Then open `https://portal.demo.example.com/`. The rest of this guide explains each step.

## What you get

| URL | What |
| --- | --- |
| `https://portal.<domain>/` | User portal: login, application launcher, remote sessions |
| `https://<slug>.<domain>/` | Each published web application |
| `https://admin.<domain>/` | Admin UI (administrators only) |
| `https://keycloak.<domain>/` | Keycloak login pages (its admin console is not published) |
| `tunnel.<domain>:443` | Ray tunnels (mutual TLS, passed through unchanged) |

```mermaid
flowchart LR
  B[Browser] -->|443| F[Front: Traefik + Let's Encrypt]
  C2[Ray in another network] -->|443 tunnel, mTLS| F
  subgraph Host[Ubuntu host, K3s]
    F --> DP[Data plane]
    F --> CP[Control plane + admin UI]
    F --> KC[Keycloak]
    CP --- PG[(PostgreSQL)]
    CP --- S3[(MinIO)]
    CP -->|edge link| DP
    C1[Ray] -->|tunnel| DP
  end
  C1 --> T1[Applications the host reaches]
  C2 --> T2[Applications in that network]
```

The front is a small Traefik in namespace `zeroray-front`. It owns ports 80 and 443, obtains a Let's Encrypt
certificate for every host name over HTTP-01, terminates TLS and forwards to the data plane, the admin UI and
Keycloak, verifying their certificates. `tunnel.<domain>` is passed through without termination, so rays
keep mutual TLS with the data plane. The front binds the ports directly on the node (host ports, not a K3s
load balancer), so it sees the real address of every client.

## Requirements

**Server**

- Ubuntu 22.04 or 24.04, amd64 or arm64, freshly installed. K3s is installed by the script (default release
  `v1.31.5+k3s1`, the one CI runs; `K3S_VERSION` to change it). An existing K3s is reused, but its bundled
  Traefik is turned off. It must enforce NetworkPolicies with its built-in controller (the default): the script
  refuses a K3s started with `disable-network-policy` or with `flannel-backend: none`. The script pins the K3s
  node name (see [Host name changes](#host-name-changes)).
- At least 4 vCPU, 8 GB RAM and 40 GB disk.
- Root access (`sudo`), and `curl` and `python3` (present on a standard Ubuntu server).
- Nothing else listening on ports 80 and 443, including other `LoadBalancer` Services on those ports.

**Network**

- A public IPv4 address that reaches the server on TCP 80 and 443, directly or through port forwarding.
  Port 80 is needed for Let's Encrypt.
- Outbound HTTPS from the server to `acme-v02.api.letsencrypt.org` (certificates). If K3s still has to be
  installed, also to `raw.githubusercontent.com` and `github.com` (K3s itself) and to Docker Hub
  (`registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com`), from which K3s pulls its
  own system images (CoreDNS, the pause image, the local storage provisioner). The bundle brings every
  ZeroRay image, every image the chart uses, and Helm.
- With `get.sh` (Step 1), outbound HTTPS to `raw.githubusercontent.com`, `github.com` and
  `release-assets.githubusercontent.com` (the release files and, if needed, cosign), to `api.github.com` when
  `VERSION` is not set, and to `tuf-repo-cdn.sigstore.dev` for the signature check unless
  `COSIGN_TRUSTED_ROOT` is set.
- Outbound HTTPS to `download.db-ip.com` for the country database (default `GEOIP=dbip`), or to
  `download.maxmind.com` with `GEOIP=maxmind`; not needed with `GEOIP=off` or your own file.
- The applications you want to publish must be reachable from the server, or from a second ray
  (see [Applications in another network](#applications-in-another-network)).

**DNS**

Records pointing at the public address, either one wildcard or the individual names:

| Name | Type | Value |
| --- | --- | --- |
| `*.<domain>` | A | public IP |

or `portal`, `admin`, `keycloak`, `tunnel` and one per web application (`<slug>.<domain>`). The script stops
with a clear message if a required name does not resolve to the same address.

## Step 1: get the bundle

### Quick install: get.sh

`get.sh` downloads the bundle of a GitHub release for this server's architecture, verifies it and runs its
installer. Always name the release to install with `VERSION`:

```sh
curl -fsSL https://raw.githubusercontent.com/zerorayhq/zeroray/main/deploy/single-node/get.sh \
  | sudo DOMAIN=demo.example.com VERSION=v0.1.0 ADMIN_ALLOW=<your office network> bash
```

Replace `v0.1.0` with the release you want (the newest is on the
[releases page](https://github.com/zerorayhq/zeroray/releases)). The script comes from `main`, so it is the
current `get.sh` with the signature check, and it installs exactly the release that `VERSION` names, signed by
that release's workflow; whatever it downloads is checked against that signature, so the script's own source
does not decide what gets installed. The `get.sh` of the v0.1.0 tag itself does not check signatures, so do
not fetch the script from that tag. To read the script before it runs, save it with `curl -fsSLo get.sh ...`
and run `sudo DOMAIN=... VERSION=... bash get.sh`.

From v1.0.0 and its release candidates on, every release also carries its own `get.sh` as a release asset, listed in the release's signed
`SHA256SUMS` and set to install that release, so no `VERSION` is needed:

```sh
curl -fsSL https://github.com/zerorayhq/zeroray/releases/latest/download/get.sh \
  | sudo DOMAIN=demo.example.com ADMIN_ALLOW=<your office network> bash
```

`latest` is the newest stable release; for another one use `releases/download/<tag>/get.sh`. `VERSION` still
picks a different release. This command works once v1.0.0 is published; for v0.1.0 use the command above. To
check the script itself before it runs as root, download it with the release's `SHA256SUMS` and Sigstore bundle,
verify the signature with cosign v3.1.6 and the script against the signed list, and then run it:

```sh
TAG=v1.0.0   # the release to install
base=https://github.com/zerorayhq/zeroray/releases/download/$TAG
for f in get.sh SHA256SUMS SHA256SUMS.sigstore.json; do curl -fsSLO "$base/$f"; done
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/tags/$TAG" \
  SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS   # must print "get.sh: OK"
```

Only when cosign printed `Verified OK` and `sha256sum` printed `get.sh: OK`, run it:

```sh
sudo DOMAIN=demo.example.com ADMIN_ALLOW=<your office network> bash get.sh
```

`get.sh` takes every setting of the installer (Step 2), plus:

| Setting | Default | Meaning |
| --- | --- | --- |
| `VERSION` | the release of the `get.sh` asset; otherwise the latest release | Release tag to install. Set it when the script comes from `main`: the latest release is then looked up through the GitHub API. |
| `WORKDIR` | `/opt/zeroray` | Where the release files are downloaded and the bundle is unpacked |
| `COSIGN` | | Path of the cosign binary to use |
| `COSIGN_TRUSTED_ROOT` | | A copy of Sigstore's trusted root (`trusted_root.json`) for a server that cannot reach `tuf-repo-cdn.sigstore.dev` (see below) |
| `ZERORAY_SKIP_SIGNATURE` | | `1` skips the signature check; see below |

Before anything is unpacked or run, `get.sh`

1. downloads the release assets `SHA256SUMS` and `SHA256SUMS.sigstore.json` and checks the Sigstore bundle with
   cosign (ADR-0079): the certificate must come from Sigstore's public Fulcio for the issuer
   `https://token.actions.githubusercontent.com` with the identity of ZeroRay's release workflow at the tag
   `VERSION` (`https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/tags/<VERSION>`; only
   v0.1.0-rc.3, rc.4 and v0.1.0, which were started from the Actions tab, are signed as `...@refs/heads/main`
   and accepted with that identity), and the signature must be
   in the public Rekor log;
2. downloads `zeroray-<version>-linux-<arch>.tar.gz` and checks it against the sha256 that the verified
   `SHA256SUMS` lists for it;
3. unpacks it into `WORKDIR` and runs its `install.sh`, which checks the signature, the archive and the unpacked
   files once more (Step 2).

Any failure stops it with a message that says which check failed; nothing is unpacked or run. A release
without `SHA256SUMS.sigstore.json` (up to v0.1.0-rc.3) is refused.

**cosign.** `get.sh` uses `COSIGN` if set, otherwise a `cosign` on `PATH` that reports exactly v3.1.6 (the
version pinned in `deploy/supply-chain/tools.sh`). Otherwise it downloads the released `cosign-linux-<arch>`
v3.1.6 from `github.com/sigstore/cosign` into a temporary directory, checks it against the sha256 pinned in the
script (amd64 `318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6`, arm64
`bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334`), runs it from there and deletes it at the
end. Nothing is installed on the server for this.

**Without access to Sigstore.** cosign fetches Sigstore's trusted root (the Fulcio certificates and the Rekor
key) from `tuf-repo-cdn.sigstore.dev`. The Sigstore bundle itself carries the Rekor entry with its signed
timestamp and inclusion proof, so with a local copy of the trusted root the check needs no Sigstore service at
all: on a machine with access, take `trusted_root.json` from Sigstore's TUF repository (for example from the
`targets/` directory of [sigstore/root-signing](https://github.com/sigstore/root-signing)), copy it to the
server and set
`COSIGN_TRUSTED_ROOT=/path/to/trusted_root.json`. The trusted root changes when Sigstore rotates keys; use a
current copy. cosign's `--offline` flag is deprecated in v3 and not needed.

**Opting out.** `ZERORAY_SKIP_SIGNATURE=1` skips the signature check, for example for a mirror that serves the
bundle and `SHA256SUMS` but not the Sigstore bundle. The archive is then checked only against the unsigned
`SHA256SUMS`, which shows a damaged download but not where it came from, and both `get.sh` and the installer
print a warning. Verify the release yourself first (below).

### A bundle you copy to the server

Get the bundle of the version you want from the GitHub release (or build it, see below). For the installer to
check its signature, put the release's `SHA256SUMS` and `SHA256SUMS.sigstore.json` in the same directory as the
archive and unpack it there:

```sh
ls   # SHA256SUMS  SHA256SUMS.sigstore.json  zeroray-<version>-linux-amd64.tar.gz
tar xzf zeroray-<version>-linux-amd64.tar.gz
cd zeroray-<version>-linux-amd64
```

When the directory above the unpacked bundle holds these three files, the installer checks, before anything
else, the signature of `SHA256SUMS` (as `get.sh` does, with `COSIGN` or a cosign v3.1.6 on `PATH`, and
`COSIGN_TRUSTED_ROOT` if set), the archive against it, and that the archive's own `SHA256SUMS` is the one of the
unpacked files; any failure stops it. It does not download cosign: without one it stops and says so. Without
`SHA256SUMS.sigstore.json` next to the bundle it prints that the signature was not checked and goes on, so
verify such a bundle yourself first.

The installer then checks every file against the bundle's `SHA256SUMS` and every imported image against the
digest recorded when the bundle was built.

### Verify the bundle yourself

On any machine with cosign v3 (and network access to Sigstore, or a copy of the trusted root), in the directory
with the downloaded release files:

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json SHA256SUMS \
  --certificate-identity 'https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/tags/v<version>' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com    # add --trusted-root trusted_root.json offline
sha256sum -c --ignore-missing SHA256SUMS
```

v0.1.0 was started from the Actions tab and is signed as
`https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/heads/main`; use that identity for it
(ADR-0079, amendment of 2026-12-23). Or, from a checkout of `main` or a later release tag,
`deploy/supply-chain/verify.sh --release v<version> --sums SHA256SUMS`, which does both and knows that exception. To
also tie the bundle's ZeroRay images to the signed image digests, see
[install.md](../../docs/operations/install.md#check-the-images-of-a-single-node-bundle). After that, copy the
archive to the server and run the installer with `ZERORAY_SKIP_SIGNATURE=1` if the signature files are not
next to it there (otherwise the installer checks them itself).

To build a bundle yourself, run on a machine with access to the registry and with `crane` installed:
`deploy/single-node/build-bundle.sh <image tag> [amd64|arm64]` from a checkout of the matching commit. It packs
the committed files (never uncommitted or untracked ones), pulls each image by tag, checks it against the pinned digest (or, for ZeroRay images, the digest the tag
resolved to) by its config digest, and writes
`~/zeroray-bundles/zeroray-<tag>-linux-<arch>.tar.gz` and its checksum (`OUT` to change the directory).

## Step 2: run the installer

```sh
sudo DOMAIN=demo.example.com ADMIN_ALLOW=203.0.113.0/24 ./install.sh
```

The script takes 5 to 15 minutes. It logs each step and does, in order:

1. Checks the host, the DNS records and the settings.
2. Installs K3s without its Traefik (if K3s is missing) with a pinned node name, waits until the node is
   registered and ready, and installs the bundle's Helm as `/usr/local/lib/zeroray/helm`, a copy of its own
   that the script calls by path. A `helm` you installed yourself (in `/usr/local/bin` or elsewhere, any
   version) is not used, replaced or removed. The script checks that the bundle's Helm is the one tested version
   and stops otherwise; K3s, its install script and Helm downloaded without a bundle are checked against sha256
   values pinned in the script, not against checksum files from the same server.
3. Imports the images from the bundle into K3s.
4. Installs the chart with `values-single-node.yaml`, with the break-glass token turned on for the setup.
5. Starts the front and waits for the first Let's Encrypt certificate.
6. Registers the bundled Keycloak as identity provider, enables the admin login (realm group
   `zeroray-admins` becomes System Administrator, `zeroray-policy-admins` Policy Administrator) and joins the data plane (edge link).
7. Starts one ray in the cluster and waits until it is online. It passes the component CA roots that the
   enrollment token lists (`ca_fingerprints`, ADR-0094) to the ray (key `ca-fingerprints` of the Secret
   `ray-enrollment` in `zeroray-ray`); a ray image that supports CA pinning (ADR-0094) then refuses a CA bundle
   from anywhere else, an older one ignores the value. With `OPERATOR=1` it then sets up the Kubernetes
   operator's Admin API CA and its two API tokens (see [Kubernetes operator](#kubernetes-operator-optional)).
8. Publishes the applications given in `APPS`, each with a policy for the realm group `engineering`.
9. Turns the break-glass token off again and deletes it (also when a step fails).
10. Checks the portal, the Admin API and Keycloak through the front at the node's own address, trusting what
    the control plane trusts (`TLS_CA_FILE`, else the public roots), waiting up to 5 minutes, and names the host
    that does not answer with its HTTP status. With `ADMIN_ALLOW` the front refuses `admin.<domain>` to the
    node's own address unless the list covers it; that 403 still proves the front answers with a trusted
    certificate, so the check accepts it.

Rerunning the script is safe: finished steps are skipped. Settings are environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `DOMAIN` | (required) | Base domain |
| `SECOND_FACTOR` | `webauthn` | Second factor a user sets up at the first login and is asked for first: `webauthn` (security key such as a YubiKey) or `totp` (authenticator app, QR code). The other stays available as an alternative and is the one set up by users with the alternative role (see Step 3). |
| `GEOIP` | `dbip` | Country database for country rules in policies: `dbip` (DB-IP IP to Country Lite, CC BY 4.0, no account), `maxmind` (MaxMind GeoLite2-Country, needs `MAXMIND_ACCOUNT_FILE`), `off`, or the absolute path of your own MaxMind DB (`.mmdb`) country file. See [Country rules](#country-rules). |
| `MAXMIND_ACCOUNT_FILE` | empty | File with `<account id>:<license key>` of a free MaxMind account, for `GEOIP=maxmind` |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | empty | Your own certificate (PEM, with its chain) and its key, served by the front instead of Let's Encrypt; see [Without Let's Encrypt](#without-lets-encrypt) |
| `TLS_CA_FILE` | empty | Root certificate (PEM) your certificate chains to when it is not publicly trusted (company or private CA); the control plane trusts it for `https://keycloak.<domain>` |
| `TLS_CA_DROP` | empty | `1` lets a run without `TLS_CA_FILE` drop the root an earlier run gave the control plane |
| `ADMIN_ALLOW` | empty | Comma-separated CIDRs allowed to reach `admin.<domain>`, for example `203.0.113.7/32`. Empty means anyone can reach the admin login page (login still needs Keycloak and a second factor). **Recommended** when ports 80 and 443 reach the server without source NAT; behind a NAT router or a tunnel every client has the same address (see Limitations), so the list cannot separate them. |
| `APPS` | empty | Applications to publish, see step 5 |
| `RAY_GROUP` | `local` | Ray group of the ray in the cluster and of `APPS` |
| `PUBLIC_IP` | what `portal.<domain>` resolves to | Address used for the DNS check |
| `EXTRA_VALUES` | empty | Your own additional Helm values file |
| `OPERATOR` | empty (off) | `1` installs the Kubernetes operator, `0` switches it off again; unset keeps what the last run chose. See [Kubernetes operator](#kubernetes-operator-optional) |
| `OPERATOR_NAMESPACES` | `default` | Namespaces whose custom resources the operator manages, space separated; kept like `OPERATOR` |
| `K3S_VERSION` | `v1.31.5+k3s1` | K3s release, used only when K3s is not installed yet. Another release also needs `K3S_INSTALL_SH_SHA256` (sha256 of its `install.sh`) and `K3S_SHA256` (sha256 of its `k3s` binary for the host's architecture, from the release's `sha256sum-<arch>.txt`); the script refuses unpinned downloads |
| `NODE_NAME` | the node of an existing K3s, else the host name | K3s node name, pinned in `/etc/rancher/k3s/config.yaml.d/40-zeroray-node-name.yaml` (see [Host name changes](#host-name-changes)) |
| `REALM_DISPLAY_NAME` | `ZeroRay` | Name the Keycloak login and account pages show (letters, digits, spaces, `.`, `-`, `_`, parentheses; at most 64). Unset, a rerun replaces only the test fixture's development wording and keeps a name you gave the realm in Keycloak's console; set, it always applies |
| `STATE_DIR` | `/var/lib/zeroray-install` | Install state (mode 0700) |
| `TIMEOUT` | `15m` | How long Helm and the rollouts of PostgreSQL and Keycloak may take |
| `RESTORE_DATA_DIR`, `RESTORE_SECRETS_DIR` | empty | The two parts of a backup made with `backup/backup.sh`: install from them instead of starting empty, see [Backup and restore](#backup-and-restore). Only on a host without an installation |
| `RESET` | empty | `1` deletes the earlier installation and all its data first |
| `UNINSTALL` | empty | `1` removes the installation instead of installing; see [Remove or start over](#remove-or-start-over) (with `UNINSTALL_DATA`, `UNINSTALL_K3S`, `UNINSTALL_UNMARKED`, `DRY_RUN`) |

At the end the script prints the URLs.

**From a repository checkout** (development): `deploy/single-node/install.sh` works the same way without a
bundle. It then pulls the images of `TAG` (default: the first 8 characters of the checkout's commit) from
`REGISTRY` (default `ghcr.io/zerorayhq/zeroray`), or imports archives (`*.tar`) from `IMAGES_DIR`. Only releases
publish images, tagged with the version without the leading `v` (`TAG=1.0.0`); for any other commit build the
images and pass them in `IMAGES_DIR`, as the nightly job does. The public release images need no credentials;
for a private `REGISTRY` set `REGISTRY_TOKEN_FILE` to a file with `<user>:<token>`. A checkout also needs `git`
when `TAG` is not set.

## Without Let's Encrypt

On a host without a public address, or in a network with its own CA, give the installer a certificate instead:

```sh
sudo DOMAIN=zeroray.corp.example TLS_CERT_FILE=/root/tls/wildcard.crt TLS_KEY_FILE=/root/tls/wildcard.key \
  TLS_CA_FILE=/root/tls/corp-root.crt ./install.sh
```

- The certificate must cover `portal`, `admin` and `keycloak` under `DOMAIN` and every web application of
  `APPS`; a wildcard `*.<domain>` does. The installer checks the names, that the key belongs to the
  certificate, that it is valid for at least another day and, with `TLS_CA_FILE`, that it chains to that root,
  and stops before changing anything otherwise.
- `TLS_CA_FILE` is required when the certificate is not publicly trusted: the control plane reaches Keycloak at
  `https://keycloak.<domain>` through the front and must trust the root. Without it the installer refuses a
  certificate that does not chain to a public root (Mozilla's list in `/usr/share/ca-certificates/mozilla`, the
  roots the control plane image trusts); a company root in the server's own store does not count. Give the root certificate only; a file with
  a private key is refused, and an encrypted `TLS_KEY_FILE` too (the front needs it without a passphrase).
  Browsers and ray hosts must trust the root as well (your company's devices usually do already). Keep
  `TLS_CA_FILE` on every rerun, also when you renew the certificate: a rerun without it stops while the
  installation still trusts the earlier root, unless you set `TLS_CA_DROP=1` to drop it (for example after
  switching to a publicly trusted certificate).
- No Let's Encrypt, so ports 80 and 443 need not be reachable from the internet, only from the users. The names
  still have to resolve to the server (internal DNS, or `/etc/hosts` on a test machine).
- Renewal is yours: rerun the installer with the new files before the certificate expires. A rerun without
  `TLS_CERT_FILE` returns to Let's Encrypt.

The nightly CI job installs this way on a GitHub runner with names in `/etc/hosts` and a CA made for the run
(`deploy/ci/nightly/single-node.sh`, ADR-0058 amendment of 2026-12-05).

## Step 3: first login to the portal

The test realm has three users. Their initial passwords are generated at install time and stored in a Secret:

```sh
sudo kubectl -n zeroray-controlplane get secret zeroray-generated -o jsonpath='{.data.bob-password}' | base64 -d; echo
```

| User | Groups | Use |
| --- | --- | --- |
| `alice` | `zeroray-admins`, `engineering` | Administrator (admin UI) and user |
| `bob` | `engineering` | User who may use the published applications |
| `carol` | `contractors` | User who is denied (to show a policy at work) |

Open `https://portal.<domain>/` and log in as `bob`. At the first login Keycloak asks you to register a
security key (WebAuthn, for example a YubiKey; Keycloak 26 calls it "Passkey"): insert it and touch it when the
browser asks. No PIN is needed: the password is the first factor. At later logins
Keycloak asks for the key first. An authenticator app (TOTP, QR code) can be added in Keycloak's account
console (`https://keycloak.<domain>/realms/zeroray-dev/account/`) and is then offered under "Try another
way". With `SECOND_FACTOR=totp` it is the other way round: the QR code at the first login, the key as an
alternative. A user who has set up both may be asked for the one registered first.

A second factor is always needed: a user who has none, a new user or one who removed their only key in the
account console, has to set one up before the login completes. Removing a key does not end sessions that are
already open. The login in which the user sets up the factor already counts as a login with it (`amr` `hwk` or
`otp`), so applications whose MFA rule requires it open right away; rerunning the installer brings a realm of
an earlier version in line. Password grants (logging in from a script with only a password) are refused for
every client of the realm. These flows need Keycloak 26.4 or later; the bundled Keycloak is 26.8.2.

**Users without a security key.** Assign the user the realm role `zeroray-totp` in Keycloak's admin console
(Users, the user, Role mapping, Assign role, filter by realm roles): at the next login the user sets up an
authenticator app instead. If the user already tried to log in, also remove the pending "Webauthn Register"
action on the user's Details tab. With `SECOND_FACTOR=totp` the role `zeroray-security-key` works the other
way round. Do not delete or rename these two roles: users with the default factor are recognised by not
having the role, and the installer recreates missing roles on its next run. To switch everybody, rerun the
installer with the other `SECOND_FACTOR`. The chart imports a fresh realm with the same settings
(`keycloak.bundled.secondFactor`, which the installer sets from `SECOND_FACTOR`).

**MFA rules in policies.** A login with a security key reports `amr` `hwk`, a login with a code `otp`. An MFA
rule in a policy must therefore list `hwk` and `otp` (or only `hwk` to require a key); a rule with only `otp`,
the admin UI's default, denies every security-key user.

## Step 4: admin UI

Open `https://admin.<domain>/` and log in as `alice` (password key `alice-password`). The admin UI manages
applications, policies, rays, identity providers, certificates, the audit log and recordings. Create
personal API tokens there for scripts.

The roles are kept apart (separation of duties): a System Administrator manages the installation but cannot
create or change policies, and a Policy Administrator edits policies but cannot change the installation.
Policies are edited by members of the realm group `zeroray-policy-admins`, which the installer creates
empty: add the policy editors to it in Keycloak (Users, the user, Groups, Join group). Giving one group both
roles undoes the separation.

**Trying policies as `alice`.** The bundled test user `alice` is only a System Administrator, so she cannot create
or change policies. To evaluate the policy editor with the same user, add her to
`zeroray-policy-admins` (she then holds both roles, which is acceptable for a test realm but not for real
administrators), then log out of the admin UI and in again:

```sh
sudo kubectl -n zeroray-idp exec deploy/zeroray-keycloak -- /bin/sh -ec '
  c=$(mktemp); trap "rm -f $c" EXIT
  k() { /opt/keycloak/bin/kcadm.sh "$@" --config "$c"; }
  k config credentials --server http://localhost:8080 --realm master \
    --user "$KC_BOOTSTRAP_ADMIN_USERNAME" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD" >/dev/null
  u=$(k get users -r zeroray-dev -q username=alice -q exact=true --fields id --format csv --noquotes)
  g=$(k get groups -r zeroray-dev -q search=zeroray-policy-admins --fields id,name --format csv --noquotes |
    grep ",zeroray-policy-admins$" | cut -d, -f1)
  k update "users/$u/groups/$g" -r zeroray-dev -s realm=zeroray-dev -s userId="$u" -s groupId="$g" -n'
```

For anything beyond a first look, create a separate policy editor instead (see "Users and Keycloak
administration").

The break-glass token (a System Administrator credential without MFA) does not exist after the installation.
The script creates a fresh one at the start of each run, uses it, and removes it at the end, also when the run
fails or is interrupted. For an emergency, rerun the installer: while it runs, the token is in the Secret
`zeroray-generated` (key `break-glass-token`).

## Step 5: publish applications

**With the installer.** List the applications in `APPS` and rerun the script with the same other settings:

```sh
sudo DOMAIN=demo.example.com ADMIN_ALLOW=203.0.113.0/24 \
  APPS="wiki=http://10.0.0.20:8080 build=https+noverify://10.0.0.21:443 jump=ssh://10.0.0.30:22" \
  ./install.sh
```

Each entry is `<slug>=<protocol>://<host>:<port>`:

| Protocol | Published as |
| --- | --- |
| `http`, `https` | Web application on `https://<slug>.<domain>/` (`https` verifies the target certificate) |
| `https+noverify` | Web application whose target certificate is not verified (self-signed targets) |
| `ssh`, `rdp`, `vnc`, `telnet` | Remote session in the browser, started from the portal |
| `rdp+ignorecert` | RDP without verifying the server certificate |

Remote applications ask the user for the target credentials at connect time; stored credentials (for example an
SSH key, needed for servers that refuse passwords) are set per application in the admin UI. Web applications
need their DNS name (covered by the wildcard record) and the rerun, which adds a route and a certificate to the
front.

**SSH targets** must allow what the application offers. Asking the user (the default) sends the typed user name
and password, so the target's `sshd_config` needs `PasswordAuthentication yes` or `KbdInteractiveAuthentication
yes`. A target that accepts only public keys (the default of many cloud images) needs stored credentials with
an SSH private key in the admin UI, and the public key in the account's `authorized_keys`. Otherwise the session
ends right after it starts: the user sees *Session ended*, and the audit log shows `target_error`
`client_unauthorized`. See [SSH target authentication](../../docs/manuals/admin-guide.md#ssh-target-authentication) in the
admin guide.

**In the admin UI.** Applications, policies and assignments can also be created in the admin UI. A web
application created there additionally needs a route on the front: add it to `APPS` and rerun the script (the
existing application is kept, only the route is added).

## Applications in another network

The ray in the cluster reaches what the server reaches. For applications in another network, run a
second ray there (a host with Docker and Compose that can reach the applications and
`tunnel.<domain>:443`):

1. In the admin UI, create a ray group (for example `office`) and an enrollment token for it. Copy the token
   and the fingerprints of its CA pin line (`ZERORAY_ENROLLMENT_CA_FINGERPRINTS` in `.env`).
2. Copy the data plane certificate to the ray host (the tunnel uses ZeroRay's own certificate):

   ```sh
   sudo kubectl -n zeroray-dataplane get secret zeroray-dataplane-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > dataplane-ca.crt
   ```

3. On the ray host, follow [rays.md](../../docs/operations/rays.md) with
   `ZERORAY_DATAPLANE_URL=https://tunnel.<domain>`, the same image tag as the server, and `compose.server-ca.yaml`:

   ```sh
   ZERORAY_SERVER_CA_FILE=./dataplane-ca.crt docker compose -f compose.yaml -f compose.server-ca.yaml up -d
   ```

4. Create the applications in the admin UI with that ray group.

## Kubernetes operator (optional)

The Kubernetes operator publishes applications, policies and ray groups from custom resources
(`zeroray.io/v1alpha1`) through the Admin API ([operator guide](../../docs/manuals/kubernetes-operator.md),
ADR-0085). The installer leaves it **off**. Turn it on with `OPERATOR=1` and the settings of your installation:

```sh
sudo DOMAIN=demo.example.com OPERATOR=1 OPERATOR_NAMESPACES="web-team" ./install.sh
```

The installer then:

- creates the namespaces of `OPERATOR_NAMESPACES` (default `default`) if they are missing; the operator manages
  custom resources only there, with a Role in each;
- enables the subchart `operator` of the release: the namespace `zeroray-operator`, the CRDs, two replicas with
  leader election, the instance name `single-node` (the operator appends the UID of `kube-system`), the operator
  image of `TAG` (from the bundle, which carries it, or from the registry) and, for RayGroups with in-cluster
  rays, the ray image of `TAG` and the data plane `https://tunnel.<domain>`;
- puts the Admin API's certificate into the ConfigMap `zeroray-operator/zeroray-admin-ca`;
- creates two API tokens, `zeroray-operator-system-administrator` (System Administrator) and
  `zeroray-operator-policy-administrator` (Policy Administrator), valid for 364 days, and stores each in the
  Secret of the same name in `zeroray-operator`. They appear under *System > API tokens* in the admin UI, and
  every change the operator makes is audited under their names.

The choice is saved in `STATE_DIR`: a rerun without `OPERATOR` keeps the operator on with the same namespaces, so
upgrades and other reruns need no extra setting. A rerun replaces a token that expires within 30 days, or whose
Secret you deleted, so rerunning the installer (for example with each upgrade) rotates them; the operator reads
the new Secret without a restart.

`OPERATOR=0` switches the operator off again: the release no longer runs it, the two tokens are revoked and their
Secrets deleted. The CRDs and your custom resources stay (`helm.sh/resource-policy: keep`). Delete the custom
resources while the operator still runs if ZeroRay should forget the applications it published; without the
operator, resources with its finalizer wait until it runs again.

Rays of a RayGroup with `spec.rays` dial `https://tunnel.<domain>`, which the front passes to the data plane;
give the RayGroup the data plane's CA (`spec.rays.dataPlaneCA`, the certificate of the Secret
`zeroray-dataplane/zeroray-dataplane-tls`, in a ConfigMap of the RayGroup's namespace), as the installer's own
ray does. With a bundle the ray image is already on the host, and the default pull policy uses it.

## Users and Keycloak administration

Keycloak's admin console is deliberately not published. Open it through a port-forward from your workstation:

```sh
ssh -L 8080:localhost:8080 <server>
sudo kubectl -n zeroray-idp port-forward svc/zeroray-keycloak 8080:8080
```

Then browse to `http://localhost:8080/admin/` and log in as `admin` with the password from
`sudo kubectl -n zeroray-idp get secret zeroray-keycloak -o jsonpath='{.data.admin-password}' | base64 -d`.
Create users in realm `zeroray-dev` and put them in group `engineering` (users), `zeroray-admins`
(System Administrators) or `zeroray-policy-admins` (Policy Administrators). Keycloak keeps its data on the volume `zeroray-keycloak-data`, so users and their second
factors survive restarts and upgrades.

The public `https://keycloak.<domain>/` sends browsers to the realm's account console
(`https://keycloak.<domain>/realms/zeroray-dev/account/`); `/admin` there answers 404.

To use your organization's identity provider (Keycloak or Microsoft Entra ID) instead, see
[identity-providers.md](../../docs/operations/identity-providers.md).

## Upgrade

Back up first with the `backup/backup.sh` of the bundle that is installed now, not the new one (see
[Backup and restore](#backup-and-restore); when upgrading from v0.1.0, take a VM snapshot or the manual backup of
the v0.1.0 guide instead): it is the only way back after the upgrade (see [Rollback](#rollback)). Read the
"Upgrading" section of the new release's notes ([docs/releases](../../docs/releases/)) first; from v0.1.0 the
Admin API closes to everything not listed in `controlplane.networkPolicy.adminIngressFrom`, which the installer
handles for its front, and the control plane image has no shell any more
([upgrade.md](../../docs/operations/upgrade.md#upgrading-from-010)).
Then unpack the bundle of the new version next to the old one and run its installer with the
same settings:

```sh
tar xzf zeroray-<new version>-linux-amd64.tar.gz
cd zeroray-<new version>-linux-amd64
sudo DOMAIN=demo.example.com ADMIN_ALLOW=<as before> APPS="<as before>" ./install.sh
```

With get.sh, run it again with the new release in `VERSION` and the same settings; it unpacks the new bundle next
to the old one in `WORKDIR`.

The script imports the new images, upgrades the chart (database migrations run at the control plane start) and
moves the ray in the cluster to the new image. Keep `DOMAIN`, `APPS`, `ADMIN_ALLOW` and `RAY_GROUP`
as before. Data, users and applications stay. Rays on other hosts are upgraded as described in
[rays.md](../../docs/operations/rays.md); see [upgrade.md](../../docs/operations/upgrade.md) for the details of
database migrations.

What an upgrade keeps: the database with applications, policies, ray groups, rays and the audit trail; the
PKCS#11 token on the volume `zeroray-controlplane-token` with the master key and the internal CA, so sealed values
stay readable and the data plane and the rays keep trusting the control plane; the Secret `zeroray-generated`
(passwords of the realm users, join and API tokens); the Keycloak data with users and their second factors; the
recordings in MinIO; and the install state in `/var/lib/zeroray-install`.

**Tested path.** The nightly job `single-node-upgrade` installs the previous release (v0.1.0) with its signed
bundle through get.sh, runs the installer of the commit over it and requires that the internal CA, the master key,
ray groups, rays, identity providers, Keycloak users and audit events are still there and that every migration ran,
then runs the single-node feature tour on the upgraded installation ([ci/README.md](../../ci/README.md), issue
#260). Upgrades that skip a release, or start from a release candidate, are not tested; go through each release in
turn if you can.

### Rollback

There is no downgrade. Database migrations only go forward: they have no down steps, and nothing undoes them, so
neither the installer of the older bundle nor a `helm rollback` returns the database to the older schema. An older
control plane starts on a newer schema (it logs "database has migrations newer than this binary"), but it may
refuse or misread what the newer version wrote. Running the older installer over a newer installation is therefore
not supported.

To go back to the older version, restore the backup you took before the upgrade, with the installer of the older
version (a restore needs the installer of the version that made the backup):

```sh
sudo UNINSTALL=1 UNINSTALL_DATA=1 ./install.sh                 # the newer installer; deletes the data
cd ../zeroray-<old version>-linux-amd64
sudo DOMAIN=demo.example.com ... RESTORE_DATA_DIR=/mnt/backup-a/zeroray-data \
  RESTORE_SECRETS_DIR=/mnt/backup-b/zeroray-secrets ./install.sh
```

**From v0.1.0.** The v0.1.0 installer has no `RESTORE_DATA_DIR` and `RESTORE_SECRETS_DIR`, so the restore above
cannot bring back a v0.1.0 installation. Before you upgrade from v0.1.0, take a VM snapshot of the host (or the
backup by hand that the v0.1.0 guide describes); going back then means restoring that snapshot.

Everything written after the backup is lost: audit events, recordings, users who signed in for the first time,
changed settings and second factors set up since. Export audit events to a SIEM destination first if you need
them. A failed upgrade that ran no migration yet (the control plane did not start) can also be retried: fix the
cause and run the newer installer again.

Never change chart objects by hand (`kubectl edit`, `kubectl set image`): the next run of the script would
conflict with them. Put changes in an `EXTRA_VALUES` file. Helm replaces lists instead of merging them: if
that file sets `controlplane.networkPolicy.adminIngressFrom`, keep the entry for the `zeroray-front` namespace,
or `admin.<domain>` stops answering.

To run Helm by hand (to look at the release, or for a `helm rollback`), call the installer's own copy by path,
as root so that it reads the K3s kubeconfig: `sudo KUBECONFIG=/etc/rancher/k3s/k3s.yaml
/usr/local/lib/zeroray/helm -n zeroray status zeroray` (release `zeroray` in the namespace `zeroray`); a `helm`
on your PATH may be another version.

**From v0.1.0-rc.1 or rc.2.** The first run of a later installer also:

- pins the K3s node name to the node the installation runs on (see [Host name changes](#host-name-changes)). If
  the host was restarted already and K3s lists two nodes, the installer takes the one the control plane pods are
  bound to, restarts K3s under that name and names the other node for you to delete;
- renames the realm from "ZeroRay development (fixture data only)" to `REALM_DISPLAY_NAME` (default `ZeroRay`);
  a name you already gave the realm in Keycloak's console stays unless you set `REALM_DISPLAY_NAME`;
- sends `https://keycloak.<domain>/` to the account console instead of `http://localhost:8080/admin/`.

These installers recorded nothing about the K3s and Helm they installed; for their removal see
[K3s and Helm of rc.1 and rc.2](#k3s-and-helm-of-rc1-and-rc2).

**Data plane join token.** The data plane joins with a token valid for one year. Before it expires (or after it
was revoked), delete `/var/lib/zeroray-install/join-ca-fingerprint` and rerun the script: it creates a new
token and updates the Secret.

## Host name changes

K3s registers its node under the host name it finds at start. On cloud VMs the host name can differ between
boots (for example the short name before the guest agent sets the full one), and K3s then registers a second
node: the pods stay bound to the old one, which turns `NotReady`, and ports 80 and 443 stop answering. The
installer therefore pins the node name in `/etc/rancher/k3s/config.yaml.d/40-zeroray-node-name.yaml`: the
node of an existing K3s, otherwise the current host name (`NODE_NAME` to choose another). When your own K3s
configuration already sets `node-name` (`config.yaml`, another drop-in, `K3S_NODE_NAME` or `--node-name`), the
installer leaves it alone.

To repair a host that an older installer set up and that lost its node at a restart, rerun the installer of
this version (see [Upgrade](#upgrade)), or by hand:

```sh
sudo kubectl get nodes                                    # the old node NotReady, a new one Ready
printf 'node-name: "%s"\n' <old node name> | sudo tee /etc/rancher/k3s/config.yaml.d/40-zeroray-node-name.yaml
sudo systemctl restart k3s
sudo kubectl delete node <new node name>                  # once the old node is Ready again
```

## Backup and restore

`backup/backup.sh` (in a checkout `deploy/backup/backup.sh`) backs up everything a restore needs, in two parts
that you store apart: the database, the control plane token volume `zeroray-controlplane-token` and the Secret
`zeroray-generated` (without them the encrypted data cannot be read), the private ACME CA volume `zeroray-acme-ca`
(ADR-0056), the session recordings in MinIO and the Keycloak data volume `zeroray-keycloak-data` (users, second
factors):

```sh
sudo KUBECONFIG=/etc/rancher/k3s/k3s.yaml ./backup/backup.sh /mnt/backup-a/zeroray-data /mnt/backup-b/zeroray-secrets
```

The private ACME CA, MinIO and Keycloak are stopped while their volumes are copied; run it in a quiet hour.
Keep your installer settings with the backup. The two directories must be on different filesystems (the script
refuses otherwise; `--same-place` overrides that for a part you move away at once). Use the `backup/` of the
installed bundle: its scripts match the control plane image they run against.

To restore, on a new host or on this one after `UNINSTALL=1 UNINSTALL_DATA=1`, run the installer of the same
version with the same settings and the two parts:

```sh
sudo DOMAIN=zeroray.example.com ... RESTORE_DATA_DIR=/mnt/backup-a/zeroray-data \
  RESTORE_SECRETS_DIR=/mnt/backup-b/zeroray-secrets ./install.sh
```

Details, and what the installer does in a restore, are in
[backup-and-restore.md](../../docs/operations/backup-and-restore.md#single-node-installation). The nightly
workflow rehearses this restore with the installer and scripts of the checkout. For a demo host a VM snapshot is
a simple alternative.

## Country rules

Policies can allow or deny by the country of the client address (section 5.3 of the specification). The
installer gives the control plane a country database: by default DB-IP's IP to Country Lite, downloaded to
`/var/lib/zeroray/geoip/country.mmdb`. Its licence (CC BY 4.0) asks for attribution: "IP Geolocation by
DB-IP (https://db-ip.com)", also written to `ATTRIBUTION` next to the file. A systemd timer
(`zeroray-geoip-update.timer`) downloads a new release each month; the control plane loads a replaced file
within a minute, and a failed download keeps the previous file. Run `sudo systemctl start zeroray-geoip-update` to
refresh now. The refresh runs as the unprivileged user `zeroray-geoip` in a systemd sandbox, downloads over
HTTPS only and checks the file format; DB-IP publishes no checksum or signature, MaxMind's archive is checked
against its published SHA-256. `GEOIP=maxmind` uses MaxMind's GeoLite2-Country instead. It needs a free MaxMind account and is governed by
the GeoLite2 End User License Agreement (https://www.maxmind.com/en/geolite2/eula): among other terms, it asks
for attribution ("This product includes GeoLite2 data created by MaxMind"), limits the use to your own
operations, and requires replacing the data with updates and deleting outdated copies, which the timer does.
Switching `GEOIP` to another value removes the stored MaxMind key; `GEOIP=off` also removes the timer.
`GEOIP=/path/file.mmdb` uses your own file, which nothing replaces.

If the first download fails, the installation goes on without a database and country conditions are false
(deny-safe); the installer warns, and the next run after a successful timer run enables the database.

Country rules only work with real client addresses: behind a source-NATing router or a tunnel every client has
the router's or the node's private address, which has no country (see Limitations).

## Remove or start over

**Start over.** `RESET=1` with the other settings deletes the installation, including all data, and installs
again. Use it when `DOMAIN` changes.

**Remove.** `UNINSTALL=1` removes what the installer created. Run it from the bundle you installed with (with
`get.sh`: `/opt/zeroray/zeroray-<version>-linux-<arch>/`); `DOMAIN` and the other settings are not needed:

```sh
sudo UNINSTALL=1 DRY_RUN=1 ./install.sh           # print the steps, change nothing (needs root too)
sudo UNINSTALL=1 ./install.sh                     # remove; asks before deleting the data
sudo UNINSTALL=1 UNINSTALL_DATA=1 ./install.sh    # remove, data included, without asking
sudo UNINSTALL=1 UNINSTALL_DATA=1 UNINSTALL_K3S=1 ./install.sh   # also remove K3s
sudo UNINSTALL=1 UNINSTALL_DATA=1 UNINSTALL_K3S=1 UNINSTALL_UNMARKED=1 ./install.sh   # also K3s and Helm of rc.1/rc.2
```

| Removed | Always | With the data |
| --- | --- | --- |
| Helm release `zeroray` | yes | yes |
| The front (namespace `zeroray-front`) and the ray (namespace `zeroray-ray`) | workloads | with their volumes |
| Namespaces `zeroray`, `zeroray-controlplane`, `zeroray-dataplane`, `zeroray-idp`, with their PersistentVolumeClaims and Secrets (database, session recordings, keys, Keycloak users), and `zeroray-operator` (operator token Secrets) | kept | yes |
| PersistentVolumes of these namespaces, also retained ones, and their K3s local-path directories | kept | yes |
| Key `zeroray.override` of ConfigMap `kube-system/coredns-custom` (other keys stay) | yes | yes |
| Images of the installation (ZeroRay, chart dependencies, front); an image another pod still runs stays | yes | yes |
| GeoIP refresh: `zeroray-geoip-update.timer`, `.service`, `/usr/local/sbin/zeroray-geoip-update`, user `zeroray-geoip` | yes | yes |
| K3s drop-in `/etc/rancher/k3s/config.yaml.d/50-zeroray.yaml` (K3s restarts and deploys its bundled Traefik again) | yes | yes |
| K3s drop-in `/etc/rancher/k3s/config.yaml.d/40-zeroray-node-name.yaml` (the pinned node name). Kept when K3s stays and its node name is not the host name: without it the K3s restart of the removal would register a new node and leave your other workloads on a `NotReady` one; the script says how to remove it later | yes | yes |
| The installer's own Helm `/usr/local/lib/zeroray/helm` (and the directory, when empty) | yes | yes |
| `/etc/rancher/k3s/registries.yaml`, and `/usr/local/bin/helm` when an installer up to v0.1.0 put it there (marker `installed-helm`; for rc.1 and rc.2 see below) | yes | yes |
| `/var/lib/zeroray` (GeoIP database) and `/var/lib/zeroray-install` (`STATE_DIR`, install state and secrets) | kept | yes |

**Data protection.** The data goes only with `UNINSTALL_DATA=1`, or when you type `delete` at the prompt. Without
a terminal (a pipe, cron, CI) and without `UNINSTALL_DATA`, the data stays and the script says so;
`UNINSTALL_DATA=0` keeps it without asking. The kept namespaces hold the volume claims and Secrets as the chart
leaves them on uninstall (`helm.sh/resource-policy: keep`); the volumes stay under `/var/lib/rancher/k3s/storage`.
Rerun with `UNINSTALL=1 UNINSTALL_DATA=1` to delete them later. Back up first (see [Backup and restore](#backup-and-restore)) if you may need it.

**Helm.** The removal deletes only the installer's own copy in `/usr/local/lib/zeroray`. A `helm` in
`/usr/local/bin` stays unless an installer up to v0.1.0 recorded it as its own (those versions installed Helm
there when it was missing or not v3) or it is one of rc.1 and rc.2 (below).

**K3s** stays unless `UNINSTALL_K3S=1`, and goes only together with the data (its removal deletes every volume)
and only when the installer installed it (it records that in `STATE_DIR`). Otherwise remove it yourself with
`sudo /usr/local/bin/k3s-uninstall.sh`, which also deletes everything else in the cluster. When the first run of
the installer finds K3s or Helm already installed, it records them as yours (`found-k3s`, `found-helm`), and the
removal never offers to remove them.

### K3s and Helm of rc.1 and rc.2

The installers of v0.1.0-rc.1 and rc.2 installed K3s `v1.31.5+k3s1` and Helm `v3.19.0` when they were missing,
but recorded nothing. The removal treats K3s and Helm without a record as possibly theirs when `STATE_DIR` holds
an earlier installer run and the versions are exactly these, and then still asks, because you may have installed
them yourself:

- `UNINSTALL_UNMARKED=1` removes them (K3s only together with `UNINSTALL_K3S=1` and the data);
- `UNINSTALL_UNMARKED=0` keeps them;
- unset, the script asks once on the terminal (type `remove`; one answer covers both K3s and Helm), and keeps
  them without a terminal. `DRY_RUN=1` lists them.

K3s or Helm of another version, or recorded as yours, is never removed. To remove them by hand instead:
`sudo /usr/local/bin/k3s-uninstall.sh` (after the removal with `UNINSTALL_DATA=1`) and `sudo rm /usr/local/bin/helm`.

`UNINSTALL`, `UNINSTALL_K3S` and `DRY_RUN` take `1`, `0` (off) or nothing; any other value stops the script.
Before it changes anything, the removal checks `STATE_DIR`: it refuses system and user directories (after
resolving `.`, `..`, `//` and symbolic links) and deletes the directory as a whole only when it holds the
installer's marker file `.zeroray-install-state`. The installer writes that marker only while `STATE_DIR` holds
nothing but its own files, and refuses system and user directories as `STATE_DIR` too; give it a directory of its
own (the default `/var/lib/zeroray-install`), not one shared with the bundle or other data. A state directory
without the marker (an earlier version, or a shared directory) loses only the files the installer writes there
and is removed only if nothing else is left in it. A `STATE_DIR` given as a symbolic link is removed together
with its target.

Each step checks first, so rerunning the removal after an interruption finishes it. When K3s is installed but
stopped, the script asks you to start it first. The unpacked bundle (or `/opt/zeroray` of `get.sh`) is not
removed: delete it yourself.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `... does not resolve to ...` | DNS records (see Requirements); wait for the TTL after creating them. |
| `bundle files do not match SHA256SUMS`, `cannot import ...` or `image ... expected config ...` | The bundle is damaged or for another architecture: unpack a fresh copy. |
| `zeroray-get: FAIL: SHA256SUMS of v... has no valid signature ...` or `zeroray-install: FAIL: .../SHA256SUMS has no valid signature ...` | cosign's own error is printed above the message. `no matching CertificateIdentity` or `invalid signature`: the files are not the release's; do not install them. A TUF or network error (`tuf-repo-cdn.sigstore.dev`): the server cannot reach Sigstore; set `COSIGN_TRUSTED_ROOT` (see [Quick install](#quick-install-getsh)). |
| `... does not match the sha256 in the signed SHA256SUMS` or `... differs from the one in the signed archive` | The download or the unpacked files changed after signing: download the release again and unpack a fresh copy. |
| `cosign v3.1.6 is needed to check the release signature of this bundle` | The release signature files are next to the bundle but no cosign v3.1.6 is on `PATH`: install it (sha256 values in [Quick install](#quick-install-getsh)), set `COSIGN`, or use `get.sh`. |
| `LoadBalancer Services already use ports 80 or 443` | Another ingress (for example the bundled Traefik of an older K3s setup) holds the ports: remove it. |
| `... without its network policy controller ...` | The existing K3s does not enforce NetworkPolicies; see Requirements. |
| `the K3s ... install script failed` or `.../k3s-uninstall.sh failed` | The installer keeps the output of the upstream K3s scripts out of the terminal and prints the last lines only when a script fails. The whole output is in `/var/lib/zeroray-install/k3s-install.log` (`STATE_DIR`, readable by root only) for the install, and in the temporary file `zeroray-k3s-uninstall.*` under `$TMPDIR` (default `/tmp`) that the message names for the removal (deleted after a successful removal, since `STATE_DIR` is gone by then). A line `k3s-install.sh: 1107: [: Illegal number:` in the install log is harmless: the K3s install script checks the memory cgroup in `/proc/cgroups`, and a host whose `/proc/cgroups` lists no `memory` controller (some recent kernels with cgroup v2) makes that check print this line; K3s itself is not affected. After a failed install, fix the cause the log shows and rerun the installer: it runs the K3s install again, although the `k3s` binary is already in place, as long as `/var/lib/zeroray-install` is kept (otherwise see the next row). |
| `k3s is on the PATH ... but there is no k3s systemd service` | A `k3s` binary without its service that this installer's records do not explain (for example left over from a failed install after `/var/lib/zeroray-install` was deleted). Remove the binary the message names and rerun the installer, which installs K3s; for a K3s of your own, set up and start its `k3s` service first. |
| `K3s registered no node ...` or `K3s node ... not ready` | `sudo journalctl -u k3s`; `sudo kubectl get nodes`. Rerunning the installer is safe. |
| `K3s has several nodes ...`, or after a restart pods `Pending`/`Unknown` and ports 80 and 443 silent | The host name changed and K3s registered a second node: see [Host name changes](#host-name-changes). |
| A pod shows `ErrImageNeverPull` | An image of the bundle is missing in K3s: rerun the installer of the bundle, which imports it again. |
| `cannot pull ...` (checkout without bundle) | `TAG` must exist in the registry (release images only, version without `v`); with a private `REGISTRY`, the token in `REGISTRY_TOKEN_FILE` must be allowed to read its images. |
| `not answering through the front after 5 minutes: ... (HTTP 000) ...` | No connection, or a certificate that does not verify. With Let's Encrypt, ports 80 and 443 must reach the server from the internet; with `TLS_CERT_FILE`, check it and `TLS_CA_FILE`. `sudo kubectl -n zeroray-front logs deploy/front` shows the errors. |
| `not answering through the front after 5 minutes: ... (HTTP 5xx or 4xx)` | The front answers with a trusted certificate but the service behind it does not: the pod logs of that host (control plane for portal and admin, Keycloak in `zeroray-idp`) and `sudo kubectl -n zeroray-front logs deploy/front`. |
| `no trusted certificate on https://keycloak...` | Ports 80 and 443 must reach the server from the internet. `sudo kubectl -n zeroray-front logs deploy/front` shows the Let's Encrypt errors. Let's Encrypt limits failed attempts; fix the cause before retrying. |
| Portal login loops or shows an error | `sudo kubectl -n zeroray-controlplane logs deploy/zeroray-controlplane` |
| Ray not `online` | `sudo kubectl -n zeroray-ray logs deploy/ray` |
| A web application answers 404 on the front | It is missing in `APPS`: add it and rerun the script. |
| An SSH application ends with *Session ended* right after it starts; the audit log shows `target_error` `client_unauthorized` | The target refuses the offered authentication: allow password or keyboard-interactive authentication on it (for users asked at connect time), or store an SSH private key for the application. See [SSH target authentication](../../docs/manuals/admin-guide.md#ssh-target-authentication). |
| `Warning: would violate PodSecurity "restricted:latest": hostPort ...` for namespace `zeroray-front` | Expected. The front binds ports 80 and 443 with host ports, which `restricted` forbids; the namespace enforces `privileged` and keeps `restricted` for warnings and audit only (see [Limitations](#limitations), ADR-0058). Nothing to fix; do not change the namespace labels. |
| Pods not running | `sudo kubectl get pods -A`; `sudo kubectl -n <namespace> describe pod <pod>` |

## Limitations

These hold for this installation only (ADR-0058):

- **Client addresses.** The front receives connections on the node's host ports and sees the real client
  address; it enforces `ADMIN_ALLOW` with it. The data plane takes the client address from the front's
  `X-Forwarded-For` header and accepts that header only from the front's network, which is the only peer
  allowed on its public port (ADR-0059). Policy conditions on address ranges and countries, rate limits and
  the audit log therefore see the real client. Ray enrollment on `tunnel.<domain>` still sees the
  front's address. Clients whose traffic reaches the front through a source-NATing router, or through a
  forwarder on the node itself (for example an SSH reverse tunnel to `localhost:443`), and pods that hairpin
  through the node's public address appear with that router's or the node's address (`10.42.0.1`): address
  conditions, rate limits and the audit log then see that address. For real client addresses, forward ports
  80 and 443 to the server without source NAT.
- **Pod Security of the front.** Host ports are not allowed by the `restricted` or `baseline` levels, so the
  namespace `zeroray-front` enforces `privileged`; the front's pod otherwise meets `restricted`, and
  violations of it are still reported as warnings and audit events.
- **Certificates per host over HTTP-01.** The front obtains one certificate per host name from Let's Encrypt,
  not the wildcard certificate over DNS-01 that the control plane will manage itself (FR-CRT-02).
- **New web applications** need a rerun of the script to get a route and a certificate on the front.
- **Test realm.** The realm comes from `test/fixtures/keycloak`: fixed user names, a second factor required
  (security key first by default, TOTP as an alternative). Its login pages show `REALM_DISPLAY_NAME`, not the
  fixture's development wording; its name stays `zeroray-dev` (it is part of the token issuer URL).
