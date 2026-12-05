# ADR-0058: Single-node installation bundle with a Traefik front

- **Status:** proposed
- **Date:** 2026-11-28
- **Workstream:** WS12
- **Issue:** #115

## Context

The owner asked for a simple, reproducible deployment with a guide: one Ubuntu server with a public DNS name,
stood up by one script, for demos, evaluations and internal tests. The installation on the project's test host
(`deploy/play`, not on `main`) showed what such a host needs and which manual fixes it took.

Section 5.13 names the demo environment "the chart's `demo` profile"; the Environments table of section 9 (Demo
row) describes it: single-node K3s, Keycloak with MFA enforced in the realm (a security key by default, TOTP as
the alternative, since !328), step-ca with SoftHSM2, MinIO, sample targets, seeded policies. The specification is silent on how
browsers reach a single node with publicly trusted certificates before the control plane can obtain them itself:

- FR-CRT-01 and FR-CRT-02 want the control plane to obtain the public wildcard certificate from Let's Encrypt
  over DNS-01. Its ACME client supports DNS-01 with Google Cloud DNS only (ADR-0045); HTTP-01 challenge serving
  on the data plane is not wired. A customer's demo domain is usually not in Google Cloud DNS.
- The data plane trusts client addresses only from a PROXY protocol header (#55). Traefik 3.3, which
  terminates TLS, sends that header inside the TLS session it opens to a TLS backend, not before it, so the data
  plane cannot read it (checked locally with `traefik:v3.3.4`; passthrough routes send it correctly).
- ADR-0021 keeps the break-glass token off outside the k3d profile; the specification has the break-glass
  account disabled after setup. The installer needs an administrator credential to configure the installation
  through the Admin API.

## Decision

1. **Profile.** `deploy/helm/zeroray/values-single-node.yaml` is the single-node profile: bundled PostgreSQL,
   Keycloak (data on a chart-created claim, `keycloak.bundled.persistence.size`), MinIO and the private ACME CA,
   one data plane replica, everything `ClusterIP`. The chart's `demo` profile of section 5.13 builds on it later
   by adding the sample targets with step-ca certificates and seeded policies (#115); it does not replace it.
2. **Installer and bundle.** `deploy/single-node/install.sh` runs as root on the host. It installs a pinned K3s
   (without its Traefik) if missing, the chart, the front, the identity provider registration, the admin login,
   the data plane join, one ray in the cluster and optional applications. It is idempotent. The owner
   wants ZeroRay delivered like commercial installation software, so the unit of delivery is a versioned
   **installation bundle** built by `deploy/single-node/build-bundle.sh`:
   `zeroray-<version>-linux-<arch>.tar.gz` with the installer, the guide, the chart, the realm, every image
   as an archive (the ZeroRay images of that version and the third-party images exactly as the chart pins
   them) and Helm with its licence, with `SHA256SUMS`. The files come from the committed tree (`git archive`).
   `build-bundle.sh` resolves each tag to a digest (the pin for third-party images), pulls the image and fails
   unless the archive's config digest equals that of the platform image under the digest; `images/images.txt`
   records reference, manifest digest and config digest. Run from a checkout, the installer pulls from the
   registry with a deploy token. Guide: `deploy/single-node/README.md`.
3. **Bundle integrity and image references.** Run from a bundle, the installer first checks `SHA256SUMS`,
   imports the images into K3s, checks each reference against the recorded config digest and pins it against
   image garbage collection. Imported archives carry no registry digest, so the chart and the front reference
   these images by tag with the digests cleared, which extends ADR-0048 decision 7 (the k3d profile) to the
   bundle: there is no pull-time digest check or signature verification on the node, and the build-time check
   replaces it. The pull policy is `Never`, so a missing image fails instead of falling back to an unpinned pull
   by tag from a public registry. The outer `.sha256` and `SHA256SUMS` show damage, not authenticity; a signed
   bundle is a follow-up.
4. **Distribution.** A bundle contains the ray image (GPL components) and MinIO (AGPL-3.0), and so takes
   these images out of the private registry. The owner decided (2026-11-28) that bundles go only to the project's
   own hosts. Handing them to third parties or attaching them to releases first needs the source offer and the
   notices of #124 and ADR-0048 decision 6.
5. **Front.** A Traefik (`traefik:v3.3.4`, pinned by tag and digest per ADR-0048) in namespace
   `zeroray-front` owns ports 80 and 443 through `hostPort`, not a K3s ServiceLB `LoadBalancer`: ServiceLB's
   svclb pod masquerades, so the front would see the svclb address instead of the client. The CNI portmap plugin
   keeps the source address. Host ports are forbidden by the `baseline` and `restricted` Pod Security levels, so
   the namespace enforces `privileged` and keeps `restricted` for `warn` and `audit`; the pod itself meets
   `restricted` otherwise. The front's Service is `ClusterIP`, used in the cluster only. The front
   obtains one Let's Encrypt certificate per host name over HTTP-01, terminates TLS for the portal, the web applications, the admin host and Keycloak (with `/admin`
   blocked), and verifies the in-cluster hops against the component certificates. `tunnel.<domain>` is passed
   through unchanged, so rays keep mutual TLS with the data plane. In-cluster DNS (`coredns-custom`, key
   `zeroray.override` only) sends `keycloak.<domain>` and `tunnel.<domain>` to the front as well, so the
   front is the only peer of the data plane's public port (`dataplane.networkPolicy.publicIngressFrom`).
   Keycloak trusts the front's forwarded headers (`keycloak.bundled.proxyHeaders`) and serves its admin console
   only on a port-forward (`keycloak.bundled.adminHostname`).
6. **Client addresses (ADR-0059).** The data plane takes the client address of portal and application
   requests from the front's `X-Forwarded-For`: the installer sets `dataplane.forwarded.trustedCIDRs` to the
   node's pod CIDR without its bridge address (`10.42.0.1` on `cni0`), and the profile allows only the front's namespace on the data plane's public port, so no
   other pod in that range can choose its address. The installer refuses a K3s whose NetworkPolicy controller
   is off (`disable-network-policy`) or that runs another CNI (`flannel-backend: none`). Traffic from the node
   itself (host processes, `hostNetwork` pods) comes from the bridge address, and so do connections that reach
   the host ports locally, such as through an SSH reverse tunnel ending on the node: the portmap plugin
   masquerades them. Because the bridge address is not trusted, the front's `X-Forwarded-For` then names it as
   the client: such requests are served with the node's address, and node processes cannot choose a client
   address. Were it trusted, those requests would carry no usable client address and fail with 400 (seen on
   the project's test host, whose public traffic arrives through a reverse tunnel). Traefik keeps `forwardedHeaders.trustedIPs`
   empty and so overwrites client-supplied headers. Ray enrollment on the passthrough route still sees
   the front's address. The admin allowlist (`ADMIN_ALLOW`) is enforced by the front, which sees real addresses
   on host ports when ports 80 and 443 are forwarded without source NAT; behind a source-NATing router or a
   tunnel ending on the node, every client has the same address, so the allowlist cannot tell them apart.
7. **Second factor.** At the owner's request (2026-11-30 07:21Z) security keys are the primary second factor; the
   Demo row of the section 9 Environments table and the WS0 `make dev` criteria were aligned with it by !328
   (security key by default, TOTP as the alternative). The installer keeps a second factor mandatory and adds
   WebAuthn to the realm's browser flow as an alternative to the OTP form. That subflow runs only for users who
   have a second factor, so the installer adds a setup subflow after it: when no second factor was used in the
   login (`Condition - credential`, `otp` and `webauthn` not included), a REQUIRED authenticator the user has
   not configured adds its required action, and the login does not complete until the user has set one up.
   This covers new users and users who removed their only credential; enrolment does not rely on default
   required actions, which Keycloak sets only when a user is created. `SECOND_FACTOR` (default `webauthn`)
   picks the factor set up there and the alternative a user with one second factor is guided to; a user with
   both may be asked for the one registered first, with "Try another way" for the other. Users with the realm
   role for the alternative (`zeroray-totp` when security keys are the default, `zeroray-security-key`
   when TOTP is) set up the other factor, the fallback for users without a key. When the setting is new or
   changed (realm attribute `zeroraySecondFactor`), pending second-factor required actions of users without
   a second factor are removed, so the setup subflow decides at their next login. The direct grant bypasses the browser
   flow: with a public client such as `admin-cli` a password alone yields a token, and with `manage-account`
   that token deletes the user's security key, after which the attacker enrols their own. The realm's direct
   grant flow is therefore bound to a flow that only denies access (`zeroray direct grant denied`), and
   direct access grants are turned off on every client of the realm; no component uses password grants in
   it. `Condition - credential` needs Keycloak 26.4 or later (bundled: 26.8.2). TOTP stays one setting away
   (`SECOND_FACTOR=totp`). The WebAuthn policy asks for an external authenticator (`cross-platform`, so macOS does
   not save a platform passkey instead) and a touch without the key's PIN (user verification `discouraged`: the
   password is the first factor). Each login step may take 15 minutes (`accessCodeLifespanUserAction`, Keycloak's
   default is 5): a first login sets a new password and registers a key. The chart's `controlplane.identity.loginTTL`
   (default 30 minutes, the control plane's own default is 10) bounds the whole sign-in, so the longer Keycloak steps
   are not cut off by the control plane's login transaction. The realm gets the `delete_credential` required action, so users can remove
   credentials in the account console, and every user gets the realm's default roles, which the imported test
   users lack (the account console needs `view-profile` and `manage-account`). A WebAuthn login yields `amr`
   `["pwd","hwk"]` (FR-IDN-04): policy MFA rules on such an installation must accept `hwk` (and `otp` while users
   may still use codes), or every security-key user is denied.
8. **Break-glass token.** Off in the profile. The installer deletes any old value from `zeroray-generated`,
   turns the token on with its first `helm upgrade` (so every run gets a fresh token), uses it over a
   port-forward, and turns it off with a final `helm upgrade` right after the last Admin API call, then deletes
   the key from the Secret again (the chart carries switched-off generated keys forward). A failed or
   interrupted run turns it off in its exit handler. Old values remain in the Helm release history but are no
   longer accepted.
9. **GeoIP country database.** At the owner's request (2026-11-30 11:51Z) the installation has a country
   database for country rules (ADR-0032 decision 4 leaves supplying one to the operator). `GEOIP` (default
   `dbip`) picks DB-IP's IP to Country Lite (CC BY 4.0, no account, attribution in the guide and in
   `ATTRIBUTION`), MaxMind GeoLite2-Country (`maxmind`, needs the operator's account), `off`, or the operator's
   own `.mmdb` file. The host keeps it in `/var/lib/zeroray/geoip`; a systemd timer refreshes `dbip` and
   `maxmind` monthly with an atomic replace after a format check (the MaxMind DB metadata marker), and the
   control plane reloads a replaced file (ADR-0032). Downloads use HTTPS only, also after redirects. MaxMind's
   archive is checked against its published SHA-256; DB-IP publishes no checksum or signature, so its file
   rests on HTTPS to `download.db-ip.com` alone. The refresh handles internet data and therefore runs as the
   system user `zeroray-geoip` in a systemd sandbox (no capabilities, `NoNewPrivileges`, `ProtectSystem=strict`
   with only the database directory writable, private /tmp, IP and Unix sockets only); the MaxMind key stays
   root-only and reaches it as a systemd credential, archive members must be regular files and are extracted
   without owners. Another `GEOIP` value removes the stored MaxMind key, and `off` or an own file removes the
   timer. The chart's `controlplane.geoip.volume` gets a
   PersistentVolumeClaim bound to a `hostPath` PersistentVolume: Pod Security `restricted` in the control
   plane namespace forbids a `hostPath` pod volume, not a claim. The value is set only when the file and the
   namespace exist, because a configured but unreadable file stops the control plane; the first run's second
   chart upgrade adds it. No database ships in the bundle.
10. **Admin roles.** The installer maps realm group `zeroray-admins` to System Administrator and a group it
   creates, `zeroray-policy-admins`, to Policy Administrator, so the roles stay with different people
   (separation of duties, section 5.9), as in the existing-cluster guide. It never maps one group to both.
11. **Node name and readiness (issue #165).** The installer pins the K3s node name in its own drop-in
   `config.yaml.d/40-zeroray-node-name.yaml`: `NODE_NAME`, else the node of the running K3s (with several nodes,
   the one the control plane pods are bound to), else the host name. A host name that changes between boots
   (cloud guest agents, Spot restarts) then no longer makes K3s register a second node while the pods stay on
   the first. A `node-name` the operator set elsewhere wins and the drop-in is not written. The installer waits
   for its own node to be registered and Ready rather than for all nodes, which fails at once on the empty node
   list right after K3s starts. Other nodes that are not Ready are named, never deleted. The removal keeps the
   drop-in when K3s stays and its node name differs from the host name, because its own K3s restart would
   otherwise register a new node and strand the remaining workloads.
12. **Keycloak root and realm name on the public host (issues #166, #167).** The admin console stays off the
   public host and keeps its port-forward URL (`KC_HOSTNAME_ADMIN`), so Keycloak's own root redirect points
   there; the front instead redirects exactly `/` of `keycloak.<domain>` to the realm's account console. The
   login pages show `REALM_DISPLAY_NAME` (default `ZeroRay`) through the chart value
   `keycloak.bundled.realmDisplayName` for a new realm and a `kcadm` update for an existing one; the test realm
   fixture and its name `zeroray-dev` (part of the issuer URL) stay unchanged.
13. **Removal of what installers before markers installed (issue #168).** v0.1.0-rc.1 and rc.2 recorded nothing
   about the K3s and Helm they installed. The removal treats unrecorded K3s (`v1.31.5+k3s1`) and Helm (`v3.19.0`)
   as theirs only when `STATE_DIR` shows an earlier installer run and the version is exactly the one they
   pinned, and even then removes them only with `UNINSTALL_UNMARKED=1` or a typed confirmation, because the
   operator may have installed the same version. To make the guess unnecessary from now on, the first run of
   a marker-aware installer records K3s or Helm it finds already installed as the operator's (`found-k3s`,
   `found-helm`), which the removal never offers to remove.
14. **The installer's own Helm (issue #175).** Up to v0.1.0 the installer put its pinned Helm in
   `/usr/local/bin/helm` whenever the `helm` on the `PATH` was missing or not v3, and so replaced an operator's
   Helm v2 or v4 without asking. From then on it installs the pinned Helm (from the bundle, or downloaded and
   checksum verified from a checkout) as `/usr/local/lib/zeroray/helm`, a directory of its own, and calls it by
   path (`$HELM`) for every Helm command, also when the operator has a Helm v3: one tested version, and nothing
   on the `PATH` changes. It no longer writes the `installed-helm` marker. The removal deletes the private copy
   and its directory when empty; it uses the private copy for `helm uninstall`, else the `helm` on the `PATH`
   (installations of earlier versions). A `/usr/local/bin/helm` is removed only as before: with the
   `installed-helm` marker of an earlier version, or as rc.1 and rc.2 Helm after confirmation (decision 13).

## Consequences

- One bundle, one script and one guide give a working installation with trusted certificates and no manual patching; the
  chart values replace the `kubectl set env` and hand-made claim of the test host, which conflicted with later
  `helm upgrade` runs.
- A bundle holds one architecture and is about 0.6 GB. Bundles are built from published images. Attaching them
  to releases (WS0) waits for the source offer of #124 (decision 4).
- A Pod Security exception for one namespace (`zeroray-front`), for host ports only.
- Revisit the front when the data plane serves ACME HTTP-01 itself or when the control plane's ACME client can
  use the operator's DNS (FR-CRT-02); then the data plane takes ports 80 and 443 directly and the front goes
  away.
- Every run restarts the control plane twice (break-glass on and off).
- New web applications need a rerun of the installer for their front route.
- WS13 may link the guide from `docs/operations/`; WS12 keeps the script and the profile.

## Amendment 2026-12-05: own certificate instead of Let's Encrypt

- **Workstream:** WS12 (platform-engineer)
- **Issues:** #158 (tour feature `login.single-node-identity-provider-pages`), #166, #167

**Context.** The installer required a public DNS name and Let's Encrypt over HTTP-01 (decision on the front).
The owner decided that tour features the k3d job cannot run get nightly CI jobs (ADR-0061 amendment of
2026-12-05); the single-node feature needs the real installer, and a GitHub runner has neither a public name
nor inbound ports 80 and 443. Hosts in a company network, with an internal DNS name and the company's CA, are
in the same position.

**Decision.**

1. `TLS_CERT_FILE` and `TLS_KEY_FILE` give the front an own certificate (PEM with its chain, and its key) that
   it serves as the default certificate of its TLS store for every terminated host; no Let's Encrypt resolver
   is configured then. Before anything changes, the installer checks with `openssl` that the files are PEM,
   that key and certificate belong together, that the certificate is valid for at least one more day and that
   it covers `portal`, `admin`, `keycloak` and every web application of `APPS` under `DOMAIN` (a wildcard
   does). The certificate goes into the Secret `zeroray-front/front-tls`; a run without the settings removes
   that Secret and returns to Let's Encrypt.
2. `TLS_CA_FILE` names the root the certificate chains to when it is not publicly trusted. The installer checks
   the chain and passes the root to the chart as `controlplane.extraRootCAs.pem`: the control plane reaches the
   issuer `https://keycloak.<domain>` through the front, so it must trust that root. The chart mounts it at
   `/etc/zeroray/extra-roots` and sets `SSL_CERT_DIR` there, which Go adds to the image's system bundle (the
   bundle file stays trusted). The value is process wide, not limited to the identity provider; a dedicated
   CA setting of the identity provider in the Admin API would be a contract change and is not needed for this.
3. The DNS check stays: the names must resolve to `PUBLIC_IP` on the host, through DNS or `/etc/hosts`.
4. Without `TLS_CA_FILE` the certificate must chain to a public root as the control plane image has them
   (Mozilla's list, `/usr/share/ca-certificates/mozilla` on Ubuntu as in Debian's `ca-certificates`), never to
   the host's own store, which may hold a company root the image does not know; otherwise the installer stops
   before changing anything. A run without `TLS_CA_FILE` also stops while the release still has a root from an
   earlier run (`helm get values`), because dropping it would break every login, unless `TLS_CA_DROP=1` (or
   `RESET=1`). `TLS_CA_FILE` and `controlplane.extraRootCAs.pem` must not hold a private key, and only the
   certificate blocks reach the chart. An encrypted `TLS_KEY_FILE` is refused with that reason.
5. Before it prints "done", every installation (own certificate or Let's Encrypt) checks the portal (2xx or
   3xx), the Admin API and the issuer through the front at the node's address, trusting `TLS_CA_FILE` or else
   the same public roots, waiting up to five
   minutes (the control plane has just restarted, and Let's Encrypt may still be issuing), and names the host
   that does not answer.

**Consequences.** The nightly workflow installs on the runner with `*.zeroray.test` in `/etc/hosts` and a CA
made for the run (`deploy/ci/nightly/single-node.sh`). Browsers must trust the operator's root themselves; the
guide says so. Certificate renewal is the operator's: a rerun with the new files rolls the front.
