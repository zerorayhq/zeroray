# ADR-0060: Manual installation into an existing Kubernetes cluster

- **Status:** proposed
- **Date:** 2026-11-30
- **Workstream:** WS12 (deployment and packaging)
- **Merge request:** !331 (guide `deploy/kubernetes/README.md`)

## Context

The owner asked (2026-11-30) for a step-by-step installation that a junior operator can follow by hand in a
Kubernetes cluster that already exists and is shared with other applications. ADR-0058 covers one Ubuntu host
where the installer owns K3s and ports 80 and 443 through its own Traefik front. In an existing cluster none of
that holds: the node ports belong to someone else, an ingress controller usually exists, and load balancer
addresses come from the cluster's own implementation. The specification describes the chart (section 5.13) and
the split topology but not this installation path, and the first review (note 5198) asked for the choices to be
recorded.

## Decision

1. **Same bundle, no installer.** The installation uses the ADR-0058 bundle (chart, realm, image archives) and
   ships the guide, its values file `values-existing-cluster.yaml`, the Keycloak realm script and three manifests
   in the bundle directory `kubernetes/`. Every step is a command the operator runs and checks; there is no
   script that changes the cluster on its own. The bundle stays internal (ADR-0058 decision 4).
2. **No front.** The data plane and the Admin API each get a `LoadBalancer` Service with
   `externalTrafficPolicy: Local`, so both see real client addresses (policy conditions, rate limits, audit) without
   a forwarding proxy, and the data plane keeps terminating TLS itself (ray tunnels keep mutual TLS end to
   end). A cluster that cannot hand out two addresses (one-node K3s with ServiceLB) is out of scope and uses
   ADR-0058.
3. **Keycloak behind the cluster's ingress controller.** Only `/realms/` and `/resources/` are published; the
   admin console stays on a port-forward. Keycloak trusts `X-Forwarded-*` (`proxyHeaders: xforwarded`), so
   `keycloak.bundled.ingressFrom` must name the ingress controller (namespace and pod label, or the node network
   for a `hostNetwork` controller); the values file has no permissive default. The bundled Keycloak remains a test
   dependency.
4. **A publicly trusted wildcard certificate is a prerequisite.** One `kubernetes.io/tls` Secret
   (`zeroray-tls`) for `*.<domain>` in the control plane, data plane and identity provider namespaces. It must be
   publicly trusted because the control plane verifies the Keycloak issuer against the system roots and rays
   verify the tunnel host the same way; the chart has no option to add a private root for the issuer. cert-manager
   with DNS-01 is offered as an option, not required.
5. **Images by digest.** Option A pulls from the project registry pinned to the per-platform manifest digests in
   the bundle's `images/images.txt`. Option B copies the archives into the operator's registry, checks each copy's
   configuration digest against `images.txt`, and pins the copy's manifest digest. Both write `my-images.yaml`, so
   ADR-0048 decision 7 holds without exception.
6. **Second factor on every login.** The realm script makes a security key (WebAuthn) the default second factor
   with TOTP as the alternative, and adds two safeguards the chart realm lacks (issue #180):
   - a conditional subflow *zeroray second factor setup* after the second-factor subflow. Its condition
     "Condition - credential" (no `webauthn` or `otp` used in this login) holds the chosen authenticator as
     REQUIRED, so a user without any second factor (new, or after deleting the last one) must register one before
     the login completes. This needs Keycloak 26.4 or later;
   - the realm's direct grant flow only denies, so no client (including `admin-cli`) trades a password alone for a
     token that could reach the account API.
   With both in place, users may delete their own credentials (`delete_credential`), and the lost-key procedure is
   credential deletion plus a temporary password.
7. **Security key policy.** Authenticator attachment `cross-platform` and user verification `discouraged`: the key
   is the second factor after the password, platform authenticators (Windows Hello, Touch ID) are not offered, and
   no PIN is asked (owner decision on the play installation, 2026-11-30). Keys report `amr` `hwk`; policies list
   `hwk` and `otp`.
8. **Admin console URL.** The master realm's frontend URL is `http://localhost:8080` and
   `keycloak.bundled.adminHostname` the same, so the admin console and its login work only over the port-forward.
9. **Break-glass token only during setup.** As in ADR-0058, the token is generated for the first configuration
   through the Admin API, then switched off with the same upgrade that enables the edge link, and its key is
   deleted from `zeroray-generated`. The operator keeps it in a mode 0700 directory and passes it to curl as a
   header file; client secrets go from their Secret to the request body on a pipe.

## Consequences

- A second supported path for evaluations and pilots in shared clusters; production still replaces the bundled
  database, identity provider and object store (install.md).
- The realm safeguards of decision 6 exist only in this script until #180 brings them to the chart realm and the
  single-node installer (!330 uses the same pattern).
- Verified: the realm script against Keycloak 26.8.2 with the chart-rendered realm, in a browser with a virtual
  security key (register, log in with the key, delete the key, log in again: registration is required before the
  login completes; password grant answers `Access denied`). Not yet verified: the whole guide on a multi-node cluster.
