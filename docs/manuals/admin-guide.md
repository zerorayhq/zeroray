# ZeroRay administrator guide

This guide is for the people who run ZeroRay day to day: they publish applications, decide who may use
them, watch the audit log and keep the installation healthy. It describes the admin UI and the Admin API as
they are on `main`.

How to install ZeroRay is not repeated here:

- [Single-node install](../../deploy/single-node/README.md): one Ubuntu server with K3s, Keycloak, Let's Encrypt
  and a ray, set up by one script. Start here for a demo or a small installation.
- [Operator guide](../operations/README.md): the Helm chart, the data plane join, certificates, rays
  with Compose, identity providers, monitoring, SIEM, backup and upgrade in depth.
- [Kubernetes operator guide](kubernetes-operator.md): applications, policies and ray groups as Kubernetes
  custom resources, rays that run in the cluster, and publishing from a stock Ingress.

End users have their own [user guide](user-guide.md).

Contents:

1. [How ZeroRay works](#1-how-zeroray-works)
2. [Administrator roles](#2-administrator-roles)
3. [Signing in to the admin UI](#3-signing-in-to-the-admin-ui)
4. [Working in the admin UI](#4-working-in-the-admin-ui)
5. [Identity providers](#5-identity-providers)
6. [Administrator role mappings and API tokens](#6-administrator-role-mappings-and-api-tokens)
7. [Ray groups, rays and enrollment tokens](#7-ray-groups-rays-and-enrollment-tokens)
8. [Applications](#8-applications)
9. [Stored credentials and SSH host keys](#9-stored-credentials-and-ssh-host-keys)
10. [Policies](#10-policies)
11. [Webhook endpoints](#11-webhook-endpoints)
12. [Sessions](#12-sessions)
13. [Certificates and ACME](#13-certificates-and-acme)
14. [Audit log and SIEM export](#14-audit-log-and-siem-export)
15. [Session recordings](#15-session-recordings)
16. [Dashboard, issues and monitoring](#16-dashboard-issues-and-monitoring)
17. [System settings](#17-system-settings)
18. [Emergency access: break-glass token and break-glass account](#18-emergency-access-break-glass-token-and-break-glass-account)
19. [Backup and restore](#19-backup-and-restore)
20. [Upgrades](#20-upgrades)
21. [Troubleshooting](#21-troubleshooting)
22. [Time-limited access requests](#22-time-limited-access-requests)

Conventions: `<domain>` is your base domain (for example `example.com`). `$ADMIN` is the Admin API base URL
`https://admin.<domain>/api/admin/v1` and `$TOKEN` an API token (section 6). Every Admin API write that
changes an existing resource needs `If-Match` with the resource's `etag`. Every `PATCH` is a JSON Merge Patch
(RFC 7396) and must be sent with `Content-Type: application/merge-patch+json`; the API refuses
`application/json` on `PATCH`. The contract is [`api/openapi/admin.yaml`](../../api/openapi/admin.yaml).

Applications, policies and ray groups can carry an ownership marker `managed_by` `{tool, id}` that says which
external tool (for example the Kubernetes operator or the OpenTofu provider) manages them (ADR-0085). The API
stores, returns and audits it, and lists find marked resources with the exact filters `managed_by_tool` and
`managed_by_id`. A `PATCH` replaces the marker as a whole (an `id` left out is cleared) and `null` clears it;
a marker change alone creates no new policy version. The API does not block changes to a managed resource,
but the tool overwrites them on its next run, so change the tool's own configuration instead. The
[Kubernetes operator guide](kubernetes-operator.md) describes how the operator sets, checks and hands over the
marker.

## 1. How ZeroRay works

ZeroRay publishes internal applications to browsers without a VPN client. It has three parts:

| Part | Where it runs | What it does |
| --- | --- | --- |
| **Control plane** | Management network | Admin UI and Admin API, sign-in through the identity provider, policy decisions, the internal certificate authority, the audit log and the recordings index. Keeps its keys in a PKCS#11 token (SoftHSM2 by default). |
| **Data plane** | DMZ, public TCP 443 | Serves the portal (`portal.<domain>`), every published web application (`<slug>.<domain>`), the browser side of remote sessions and the ray tunnels (`tunnel.<domain>`). Enforces the control plane's decisions on every request. |
| **Ray** | Inside each internal network | Opens an outbound tunnel to the data plane and forwards the allowed traffic to the targets next to it. Needs no inbound firewall opening. Also runs the remote desktop gateway for RDP, VNC, SSH and telnet. |

A user signs in at the portal through your identity provider (Keycloak or Microsoft Entra ID). For each
application, the policy engine evaluates the application's **policy** against the user, their groups and the
request context (time, location, IP address, browser, operating system, MFA). Access is **denied by
default**: an application without a policy that allows the user is invisible and unreachable. Decisions are
re-evaluated continuously: policy changes, revocations and terminated sessions take effect within about 10
seconds, while time-window and client context changes apply at the next grant renewal, within 5 minutes.

## 2. Administrator roles

ZeroRay has three administrator roles. They separate *making an application reachable* from *deciding who
may use it*.

| Area | System Administrator | Policy Administrator | Auditor |
| --- | --- | --- | --- |
| Identity providers, certificates, system settings, SIEM export | write | read | read |
| Ray groups, rays, enrollment tokens | write | read | read |
| Applications (address, protocol, ray group, credentials, recording) | write | read | read |
| Policies, sub-policies, webhook endpoints, assigning policies to applications | read | write | read |
| Active sessions: list and terminate | write | write | read |
| Audit log: read, search, verify | read | read | read |
| Recordings: search, replay, export | yes | no | yes |
| Administrator role mappings and API tokens | write | none | read |

A System Administrator can publish an application but cannot grant anyone access to it; a Policy
Administrator can grant access but cannot change where an application points. A person who needs both holds
both roles, through two group mappings. The admin UI shows only the areas and buttons your roles allow.

A fourth role, **Access Approver**, approves and rejects time-limited access requests and revokes temporary
grants, and does nothing else; Policy Administrators can decide requests too (section 22).

## 3. Signing in to the admin UI

The admin UI is served by the control plane at `https://admin.<domain>/`. It should be reachable from the
management network only: the chart's default admits nobody to it until you list the allowed peers in
`controlplane.networkPolicy.adminIngressFrom` (until then only `kubectl port-forward` reaches it), and a
public front end should add an IP allow list.

### With the identity provider (normal case)

1. Open `https://admin.<domain>/`.
2. Select **Sign in with <provider>**. You sign in at the identity provider with your password and second
   factor and come back to the dashboard.
3. Your roles come from your groups at the identity provider and the **Administrator roles** mappings
   (section 6). They are recomputed on every request, so removing a group or a mapping takes effect without a
   new login (group changes at the identity provider after the next claim refresh, at most 15 minutes).

If a login fails, the browser comes back to the admin login page with **Login failed** and the reason:
*Your groups at the identity provider grant no administrator role* when your account is in no group that is
mapped to a role, *Too many login attempts in a short time* after repeated attempts, otherwise *The identity
provider did not complete the login…*. The page also shows a **Request ID**; give it to the administrator, who
finds the failed `auth` / `login` event with that `request_id` in the audit log. The event names the user once
the identity provider has verified the sign-in.

With the single-node install, the bundled Keycloak imports the realm `zeroray-dev` with the group
`zeroray-admins` and the first administrator account `alice` in that group, and the installer maps the group
to **System Administrator**. Its initial
password is in the Secret `zeroray-generated` in the namespace `zeroray-controlplane` (key
`alice-password`); the first login registers a second factor (a security key by default, TOTP for users with
the realm role `zeroray-totp`). See the [single-node install](../../deploy/single-node/README.md).

Admin login through an identity provider needs two things:

- the control plane's admin origin, Helm value `controlplane.identity.adminURL` (for example
  `https://admin.example.com`), and
- an **admin client** on the identity provider (section 5) with the redirect URI
  `https://admin.<domain>/api/admin/v1/auth/callback`.

Without them the login page says *No identity provider is configured for admin login*; API tokens and
the break-glass access (section 18) keep working.

### Admin sessions

Admin sessions use the same idle timeout and absolute lifetime as portal sessions (section 17). **Log out**
in the top bar ends the session. Every change you make is written to the audit log under your name.

## 4. Working in the admin UI

- **Navigation.** The menu groups the areas: *Overview* (Dashboard, Issues), *Access* (Applications,
  Policies, Webhook endpoints), *Connectivity* (Ray groups, Rays, Enrollment tokens), *Identity*
  (Identity providers, Sessions), *Certificates*, *Audit* (Audit log, Recordings, SIEM export) and *System*
  (Settings, Administrator roles, API tokens).
- **Help.** Every page has a **Help** panel with a short description of the page, in every UI language.
- **Language.** The admin UI is available in English, German, Italian, Russian, Bulgarian, Czech and
  Romanian (Moldova). Use the language selector in the top bar.
- **Lists** have filters (**Apply filters**, **Reset**) and **Load more** for long lists. **New ...** creates
  a resource.
- **Secrets** (client secrets, passwords, private keys, HMAC secrets) are write-only. After saving you see
  *A value is stored*; leave the field empty to keep it, or type a new value to replace it.
- **One-time values** (API tokens, enrollment tokens) are shown once in *Copy the token now*. Copy them
  before you select **I have copied it**.
- **Concurrent edits.** If another administrator saved the same item while you were editing, you see
  *Someone else changed this in the meantime* with a field-by-field comparison. **Apply my changes to the
  latest version** keeps their changes to fields you did not touch; **Discard my changes and reload** drops
  yours.
- **Deleting** asks for confirmation. Every create, change and delete is audited with the values before and
  after (secrets redacted).

## 5. Identity providers

*Identity > Identity providers* (System Administrator). ZeroRay signs users and administrators in with
OpenID Connect and stores no passwords. Users and groups are kept as shadow records, so policies can name them
before their first login.

To add a provider, select **New identity provider** and fill in:

| Field | Meaning |
| --- | --- |
| Display name | Shown on the login page (**Sign in with ...**) |
| Type | **Keycloak** or **Microsoft Entra ID** (Entra adds *Tenant ID* and *Resolve group overage*) |
| Issuer URL | The OIDC issuer exactly as browsers see it, for example `https://keycloak.example.com/realms/zeroray` |
| Client ID, Client secret | The confidential client for the **portal**, with redirect URI `https://portal.<domain>/api/portal/v1/auth/callback` |
| Scopes | Default `openid profile email`. Add `offline_access` for Entra ID so that claims can be refreshed |
| Claims | User name, email, display name and groups claims (defaults `preferred_username`, `email`, `name`, `groups`) |
| Email domains | Users who enter an address in one of these domains go straight to this provider |
| Admin client ID, Admin client secret | A separate client for **admin** login, redirect URI `https://admin.<domain>/api/admin/v1/auth/callback`. Leave empty to disallow admin login through this provider |
| Person identifier claim | Keycloak only. A claim that both the portal client and the admin client put in the ID token with the same value for the same person; default `sub`. Set it when either client uses pairwise subjects (section 22) |
| Enabled | Disable to stop new sign-ins; existing sessions end at their next claim refresh, within 15 minutes |

With one enabled provider, the portal sends users straight to it. With several, the portal asks for the email
address or offers a list.

**Groups.** Policies and role mappings use the group IDs the provider sends in the groups claim: group names
for Keycloak with the *Group Membership* mapper and "Full group path" off (for example `engineering`), object
IDs (GUIDs) for Entra ID.

**MFA.** For MFA rules (section 10) the ID token must carry `amr`. Keycloak sends `pwd` plus `otp` for a TOTP
login. The single-node installer makes a security key (WebAuthn) the default second factor with TOTP as the
alternative, and configures its realm to send `pwd` plus `hwk` for a security-key login; stock Keycloak sends no
`hwk` unless the WebAuthn step is given that reference value. The chart's bundled realm has the same setup
(`keycloak.bundled.secondFactor`, default `webauthn`; the k3d profile keeps the test realm's own flow, TOTP by default). A new MFA rule in
the admin UI accepts both `otp` and `hwk`, so either second factor passes; remove a value only if you want to
require one specific kind. Entra ID sends neither: use `mfa` there. Check the values your provider actually
sends in a session's *Authentication methods*.

Provider set-up steps on the Keycloak and Entra ID side are in
[identity-providers.md](../operations/identity-providers.md).

### Managing users in the bundled Keycloak

ZeroRay does not manage user accounts. With the bundled Keycloak, use its admin console. In the
single-node install it is not published; reach it with a port-forward:

```sh
kubectl -n zeroray-idp port-forward svc/zeroray-keycloak 8080:8080   # then open http://localhost:8080/admin/
```

The Keycloak admin user is `admin`; its password is in the Secret `zeroray-generated` in the namespace
`zeroray-controlplane`, key `keycloak-admin-password`. Use
the console to create users, put them in groups, reset passwords, and remove a lost TOTP device or security
key (*Users > user > Credentials*). The user is asked to set up a new factor at the next login. The bundled
Keycloak is meant for demos and tests; connect your own Keycloak or Entra ID in production.

## 6. Administrator role mappings and API tokens

### Administrator roles

*System > Administrator roles* (System Administrator writes, Auditor reads). A mapping gives every member of
an identity provider group one role:

1. Select **New role mapping**.
2. Choose the **Identity provider**, enter the **Group ID at the identity provider** (the value in the groups
   claim, not a display label), optionally a display name, and the **Role**.

A user's roles are the union of all mapped groups. Typical set-up with Keycloak groups (the single-node
installer creates only the `zeroray-admins` mapping; create the others yourself):

| Group | Role |
| --- | --- |
| `zeroray-admins` | System Administrator |
| `zeroray-policy-admins` | Policy Administrator |
| `zeroray-auditors` | Auditor |
| `zeroray-access-approvers` | Access Approver (section 22) |

Create the groups in the identity provider first. The last System Administrator mapping cannot be changed or
deleted unless the break-glass account is enabled (section 18), so you cannot lock everyone out by accident.

Because a System Administrator cannot write policies, map a Policy Administrator group before you publish the
first application through the UI.

### API tokens

*System > API tokens* (System Administrator). An API token lets a script or another system use the Admin
API with one role. Creating a token is a role assignment and is audited with the creator and the role.

1. Select **New API token**, enter a name and choose the role.
2. Copy the value from *Copy the token now*. It is never shown again; store it in a secret store.
3. Use it as `Authorization: Bearer <token>`.

Every change made with a token is attributed to the token in the audit log. Delete a token to revoke it.
Never keep tokens in shell history on shared hosts; read them from a file.

What stays compatible across upgrades, how elements are deprecated and how the Admin API is versioned is
described in [Admin API compatibility](../api/compatibility.md).

## 7. Ray groups, rays and enrollment tokens

*Connectivity* (System Administrator). A **ray group** is a set of rays in the same network
segment. An application names one group, and each new connection goes to the least-loaded healthy ray
in it. Run at least two rays per group, on different hosts. The single-node installer creates the group
`local` with one ray in the cluster.

To roll out a ray:

1. **Ray groups > New ray group**: name it after the network, for example `dc1-web`.
2. **Enrollment tokens > New enrollment token**: kind **Ray enrollment**, the **Ray group**, a description and
   **Valid for (seconds)** (at most 86400, which is also the default). Copy the token; it is shown once and
   works for one enrollment. Copy the **CA pin for the ray** line from the same dialog as well (see
   [CA pin of an enrollment token](#ca-pin-of-an-enrollment-token)).
3. Start the ray on a host in that network with Docker Compose from `deploy/ray/`, with
   `ZERORAY_DATAPLANE_URL=https://tunnel.<domain>` and the token in a `.env` file. Details, firewall rules and
   private CA trust: [rays.md](../operations/rays.md). Rays that the Kubernetes operator runs in a cluster are
   enrolled by the operator itself ([operator guide](kubernetes-operator.md#raygroup)).
4. **Rays** shows it **Online** with its version, last contact, tunnels, certificate and open streams.

States: **Online**, **Offline** (no tunnel), **Draining** (stopping, takes no new streams), **Revoked**.

- **Revoke** a ray whose host may be compromised; a reason is required and recorded in the audit log. Its
  certificate is revoked and its tunnels close within 10 seconds. Rebuild the host and enroll a new ray with a
  new token; never reuse the old state volume.
- **Delete** a ray record only after revoking it (or for a ray that never connected); otherwise the delete is
  refused.
- **Revoke** an unused or leaked enrollment token in *Enrollment tokens* (it stays listed as **Revoked** until it
  is pruned after its expiry). A used token cannot be revoked; if a leaked token was already used, revoke the ray that used it.
- Upgrade rays one at a time per group, after the cluster (see [rays.md](../operations/rays.md)).

Enrollment tokens of kind **Data plane join** are for data plane replicas, not rays. See
[data-plane-join-tokens.md](../operations/data-plane-join-tokens.md).

### CA pin of an enrollment token

When the control plane creates an enrollment token it records the fingerprints of the component CA roots that
may issue the certificate for it (ADR-0094): the root that signs now, and during a root rotation also the root
that is published and not yet signing. The dialog that shows the new token shows them next to it, each with a
**Copy** button that reports whether the value reached the clipboard (if the browser refuses, the text is
selected so that you can copy it yourself):

- **Ray enrollment**: the field **CA pin for the ray** holds one line,
  `ZERORAY_ENROLLMENT_CA_FINGERPRINTS=<fingerprint>[,<fingerprint>]`, the fingerprints separated by commas.
  Pass it to the ray as an environment variable, next to the token. A ray version that supports CA pinning then
  trusts at enrollment only these roots of the CA bundle it receives, so a data plane cannot hand a new ray
  another CA; without the variable the ray trusts the bundle it receives on first use. The setting is described in `cmd/ray/README.md`; rays read it from the release
  that implements the ray side of ADR-0094 (#428). With the Compose example in `deploy/ray/`, put the line in
  `.env`; with `deploy/kubernetes/ray.yaml`, put the fingerprints in the key `ca-fingerprints` of the Secret
  `ray-enrollment`. The single-node installer and the Kubernetes operator pass them to the rays they enroll.
- **Data plane join**: the field **Join pin for the data plane** holds the first fingerprint, the root that signs
  now, which is the value for `dataplane.edge.joinCAFingerprint` in the data plane's Helm values. During a root
  rotation, do not change a join pin that is already set; follow the order in
  [certificates.md](../operations/certificates.md#rotating-the-internal-ca-root-by-hand). A data plane token is valid for
  up to a year, so its page labels the pin as recorded when the token was created and repeats this caveat.

The fingerprints are public, not secret. Unlike the token they stay visible on the token's page, with the same
copy button. A token does not change when a root rotation happens after it was created. Tokens created by a
control plane older than ADR-0094 have no fingerprints; for them the UI shows no pin.

## 8. Applications

*Access > Applications*. A System Administrator defines where an application points; a Policy Administrator
assigns the policy that decides who may use it.

### Creating an application (System Administrator)

Select **New application**:

| Field | Meaning |
| --- | --- |
| Name, Description | Shown to users in the portal |
| Hostname label | The application's public name: label `wiki` becomes `https://wiki.<domain>/`. Lowercase letters, digits and hyphens |
| Protocol | **HTTP** or **HTTPS** for web applications; **RDP**, **VNC**, **SSH** or **Telnet** for remote access in the browser |
| Target host, Target port | The address as the ray sees it (host name or IP) |
| Ray group | The group whose rays reach the target |
| Enabled | A disabled application cannot be opened |

**Web applications (HTTP, HTTPS):**

- *Verify the target certificate* (HTTPS, on by default). Turning it off is audited. Prefer adding the
  target's CA under *Trusted CA certificates (PEM)* or setting the *TLS server name*. The ray's system roots and
  the private ACME CA (section 13) are always trusted; without a per-application bundle, the default trust for
  HTTPS targets from the settings applies as well, and a per-application bundle replaces it for that application.
- *Request timeout* (default 60 s) and *Maximum request body* (default 100 MiB).
- *Send identity headers*: passes the user and their groups to the target in request headers, for
  applications that use header-based single sign-on.
- *Send the public hostname as Host*: forwards `wiki.<domain>` instead of the target host name, for
  applications that check the Host header.
- *Redirects to the target's own address* are rewritten automatically: when the target answers with a
  `Location`, `Content-Location` or `Refresh` URL naming the host name ZeroRay sends it as Host (or the
  application's hostname over plain HTTP), the browser gets `https://wiki.<domain>/` with the same path and
  query instead. A URL on the target's own port counts too, so a target configured with a base URL such
  as `http://wiki.internal:8080/` (target port 8080) works without changes. URLs for other hosts, URLs on
  any other port, and page contents are not changed (ADR-0087).

**Remote applications (RDP, VNC, SSH, telnet):**

- *Allow clipboard*, *Allow file transfer*: both off by default.
- *Target credentials*: **Ask the user** (the user types a user name and password, and for RDP a domain, for each session; nothing
  is stored) or **Stored credentials** (section 9). For SSH, **Ask the user** works only when the target
  accepts password or keyboard-interactive authentication; see [SSH target authentication](#ssh-target-authentication).
- RDP: *RDP security mode* (Network Level Authentication by default, TLS, Standard RDP or Negotiate), *RDP
  domain*, *Ignore the RDP server certificate*.
- *Session recording*: **Off**, **On** (the session continues if recording fails) or **Required** (the
  session does not start, or ends, if it cannot be recorded). *Recording retention (days)* overrides the
  default from the settings. See section 15.

### Assigning a policy (Policy Administrator)

On the application's page, the **Access policy** box shows *No policy* until one is assigned: nobody can open
the application then. Choose a policy and select **Assign policy**. Only policies of kind *Policy* can be
assigned; sub-policies cannot.

A published application is reachable at `https://<slug>.<domain>/` and appears in the portal of every user the
policy allows. Check it by signing in at the portal as such a user and finding the `access` / `allow` entry in
the audit log.

## 9. Stored credentials and SSH host keys

### Stored credentials

With *Target credentials* set to **Stored credentials**, ZeroRay signs users in to the target with a
shared account, so users never learn the password or key:

- *User name* and *Password* for RDP, VNC, SSH and telnet.
- For SSH also *SSH private key (PEM)* and *Private key passphrase*. A key is the better choice: put its
  public half in the target account's `authorized_keys`, ideally restricted to the ray network
  (`from="<ray network>"`).

Credentials are stored encrypted with the control plane's master key, are never shown again, and never reach
the browser; only the ray receives them for the session.

**Changing the target host or port clears the stored credentials.** Enter them again after you move an
application to another host or port, so a password never goes to a host it was not meant for.

### SSH target authentication

The ray's SSH client signs in to the target with what the application provides. Check that the target's SSH
server (`sshd_config`) allows the matching method:

| Target credentials | What the ray offers | The target must allow |
| --- | --- | --- |
| **Ask the user** | The user name and password the user types | `PasswordAuthentication yes` or `KbdInteractiveAuthentication yes` (keyboard-interactive) |
| **Stored credentials** with a password | The stored user name and password | The same as above |
| **Stored credentials** with an *SSH private key (PEM)* | The stored user name and key (and passphrase) | `PubkeyAuthentication yes` and the public key in the account's `authorized_keys` |

The user is never asked for a key: a target that accepts only public keys (for example
`PasswordAuthentication no` and keyboard-interactive off, the default of many cloud images) needs **Stored
credentials** with a private key.

When the target refuses every method the ray offers, the session ends right after it starts:

- the user sees *Session ended* with *The target system cannot be reached right now.*,
- the audit log has `access.session_end` with outcome *failure*, `reason` `target_closed`, `target_error`
  `client_unauthorized` and `target_status` `769`,
- the ray's log may show guacd's own message, for example *Password and keyboard-interactive authentication are
  not supported by the SSH server*.

Fix it on the target (allow password or keyboard-interactive authentication) or store a private key for the
application. A wrong password or an unknown user name ends the same way.

### SSH host keys

ZeroRay protects SSH sessions against a changed or impersonated target:

1. The first SSH connection to an application learns the target's host key and pins it. The application page
   then shows *Pinned SSH host key* with its SHA-256 fingerprint, and the audit log has
   `system.host_key_pin`.
2. Later connections to a target that presents another key are refused before any login, and the audit log
   has `system.host_key_mismatch`. The user sees that the target cannot be reached.

If the target's key changed legitimately (re-installed server), verify the new fingerprint with the server's
owner and clear the pin through the Admin API, so that the next connection pins again; or set the new key
directly:

```sh
APP=<application id>
ETAG=$(curl -sSi -H "Authorization: Bearer $TOKEN" "$ADMIN/applications/$APP" | awk 'tolower($1)=="etag:"{print $2}' | tr -d '\r')
# clear the pin
curl -sS -X PATCH -H "Authorization: Bearer $TOKEN" -H "If-Match: $ETAG" \
  -H 'Content-Type: application/merge-patch+json' \
  -d '{"remote":{"ssh_host_key":null}}' "$ADMIN/applications/$APP"
# or set it: -d '{"remote":{"ssh_host_key":{"public_key":"ssh-ed25519 AAAA..."}}}'
```

Changing the target host, port or protocol also clears the pin. To avoid any first-use window, create the
application disabled, set the key, then enable it.

## 10. Policies

*Access > Policies* (Policy Administrator writes; everyone else reads). A policy is a tree of conditions. A
**sub-policy** is a reusable tree that other policies include; it is never assigned to an application.

### Building a policy

1. Select **New policy**, give it a name and choose the kind (*Policy* or *Sub-policy*).
2. Build the tree in the **Tree** view, or edit the document (format `zeroray.policy/v1`) in the **JSON**
   view.
3. Combine conditions with **All of (AND)**, **Any of (OR)** and **Not**, and include sub-policies with
   **Sub-policy**. Use **Add condition**, **Move up**, **Move down** and **Remove**; give nodes an optional label
   so that the decision trace is readable.
4. Set the policy's **Time zone** (IANA name such as `Europe/Prague`; default UTC) for date and time rules.
5. Save. Invalid trees cannot be saved; the problem is shown next to the node.

Condition types:

| Condition | Matches when |
| --- | --- |
| **Users** | The user's subject ID at the chosen identity provider is listed |
| **Groups** | The user is in one of the listed group IDs |
| **Multi-factor authentication** | The login carries one of the listed methods (`amr`, for example `otp` or `hwk`) or levels (`acr`) |
| **Browser** | The browser family is Chrome, Firefox, Edge or Safari as listed |
| **Minimum browser version** | The browser's major version is at least the given one; a browser left empty is denied |
| **Operating system** | Windows, macOS, Linux, iOS, Android or ChromeOS as listed |
| **Date range** | The request falls between two dates (inclusive) |
| **Time window** | The request falls on the listed days between two times; a window that ends before it starts runs past midnight |
| **Country** | The client's country (ISO codes such as `CZ`) is listed. Needs the GeoIP database (`controlplane.geoip`); unknown locations never match |
| **IP range** | The client address is in one of the CIDR ranges |
| **External check (webhook)** | An external system says allow (section 11). *While no verdict is known* and *On error or timeout* choose what the rule counts as |
| **Temporary access (approved request)** | The user holds an approved, unexpired, unrevoked temporary grant for this application. Makes the application requestable in the portal; *Maximum duration (hours)* limits requests (section 22) |

Browser and operating system are reported by the user's device and can be forged. Use them as hygiene
signals, not as proof of device state. ZeroRay does not check whether a device is managed; the
[trust model and limits](../security/trust-model.md) explains this and the other boundaries of the design.

A typical policy for an internal application: **All of** { *Groups* `engineering`, *Multi-factor
authentication* `otp`, `hwk` }. Keep group names and MFA methods exactly as your identity provider sends them.

### Testing with a dry run

**Dry-run** (on a saved policy) describes a user and a request: identity provider, subject, groups, `amr` and
`acr`, client IP, country, user agent, time, and an assumed verdict for each webhook. **Run dry-run** shows the
decision and a decision trace that marks every node as *matches*, *does not match*, *pending* or *skipped*.
Nothing is changed and no webhook is called. *Evaluate my unsaved changes* tests the draft before saving.

### Versions and changes

- Every save creates a version. **Version history** shows earlier versions; **Load into the editor** brings an
  old version back, and saving makes it current.
- **Used by** lists the applications and policies that use this policy.
- Changes reach active sessions within about 10 seconds; a session that is no longer allowed ends.
  Conditions that depend on time or on the client context (time window, date range, IP range, country, browser)
  are re-checked at the next grant renewal, within 5 minutes.
- If another administrator saved a newer version while you edited, you are offered to merge your edits into
  it.

## 11. Webhook endpoints

*Access > Webhook endpoints* (Policy Administrator). A webhook rule asks an external system (for example a
ticketing or approval system, or a device posture service) for a verdict.

| Field | Meaning |
| --- | --- |
| URL | The external system's endpoint |
| HMAC secret | Signs ZeroRay's calls (at least 32 characters); stored encrypted |
| Trusted CA certificates | For an endpoint with a private certificate |
| Timeout | Default 3000 ms |
| Default verdict lifetime | How long a verdict is cached when the external system sends no lifetime (default 300 s) |
| Callback authentication | How the external system authenticates when it pushes verdict changes: HMAC signature or mutual TLS |

While a verdict is pending, users see the *Waiting for approval* page, which retries for the *Waiting page
timeout* from the settings. The page keeps the address the user asked for (path and query, on the same
application host only) and opens it again once the verdict allows. Verdict changes pushed by the external
system take effect on active sessions. The list shows the last successful call and the last error.

The push endpoint (`/api/webhook/v1/verdicts`) is served on the Admin API port, so the network the external
system pushes from must be allowed there: add it to `controlplane.networkPolicy.adminIngressFrom` (an `ipBlock`,
or a `namespaceSelector` for a system inside the cluster), or the pushes time out.

A verdict is cached for the user, the application and the request context the call described (client IP,
country, browser, operating system and user agent, and the user's groups). When the same user opens another
application with a webhook rule on the same endpoint, or comes back from another network or browser, ZeroRay
asks the external system again. A verdict lifetime of 0 means the verdict is not cached: it answers only the
waiting page that was waiting for it, and the next access asks again. Do not combine a lifetime of 0 with
*While no verdict is known: allow*: then every access except the one that receives the verdict is let in
without one. A deny pushed for a user applies to all of that user's applications and contexts on the
endpoint; an allow pushed for a user applies only to the contexts the external system has already answered
for, not to calls still waiting for an answer.

When upgrading a control plane whose policies use webhook rules to a version with this per-context cache,
upgrade all control plane replicas together: an older replica running next to a newer one may reuse a
verdict across contexts, or fail its webhook rules, until it is replaced.

## 12. Sessions

*Identity > Sessions* lists users' portal sessions with user, email, identity provider, client IP and
country, start and end. The detail shows the authentication methods (`amr`), browser, idle timeout,
absolute expiry and the applications used.

**Terminate session** (System Administrator or Policy Administrator) ends a session at once, with an optional
reason. All of the user's application sessions in that portal session end within seconds, and the user must
sign in again and is checked against the current policies. Use it, for example, when a device is lost or an
employee leaves (also disable the account at the identity provider).

Sessions also end on logout, idle timeout, absolute lifetime, a failed claim refresh (for example a disabled
account at the identity provider), and when the client's IP address or browser changes.

## 13. Certificates and ACME

*Certificates* (System Administrator). ZeroRay uses three kinds of certificates:

| Kind | Certificates | Handled by |
| --- | --- | --- |
| Public | `portal.<domain>`, `tunnel.<domain>`, `*.<domain>` on the data plane; the Admin API host | You: for the data plane a Kubernetes Secret, ACME or upload; for the Admin API host a Kubernetes Secret (`controlplane.tls.existingSecret`) |
| Internal applications | Server certificates of HTTPS targets | Your private CA, or the bundled private ACME CA |
| ZeroRay components | Mutual TLS between control plane, data planes and rays | The built-in internal CA, automatically |

Certificates of this list (ACME, upload, self-signed) reach every data plane replica in its configuration and
take precedence over the chart's Secret for the names they cover; the Admin API host always uses its Secret.
The **Certificates** list shows each certificate's source, host names, status (**Pending**, **Valid**,
**Expiring soon**, **Expired**, **Failed**) and expiry. A certificate close to expiry also raises an issue on
the dashboard.

Sources:

- **Kubernetes secret**: a certificate imported from a Kubernetes Secret; it cannot be changed in the UI. The
  chart does not import the data plane's `dataplane.tls.existingSecret` yet, so that certificate is served but
  not listed here, and no issue warns before it expires ([certificates.md](../operations/certificates.md#status)).
  Replace the Secret to renew it.
- **ACME**: ZeroRay obtains and renews the certificate itself. Enter the *Hostnames* (one per line,
  wildcards allowed), the *ACME directory URL* (for example Let's Encrypt
  `https://acme-v02.api.letsencrypt.org/directory`), the *Challenge type* and an *ACME account email*.
  **DNS-01** (default, required for wildcards) needs a *DNS provider* configured on the control plane,
  currently `google-cloud-dns` (Helm values `controlplane.pki.acme.googleCloudDNS`, set-up in
  [certificates.md](../operations/certificates.md#with-acme-lets-encrypt-or-another-acme-ca)). A name and its
  wildcard share one TXT record; ZeroRay writes both answers before the CA validates them. **TLS-ALPN-01** is
  answered by every data plane replica on port 443, so the ACME server must reach the data plane under each
  host name; no wildcards. While a connected data plane replica runs a version that cannot answer it, the
  order fails and is retried. HTTP-01 is not offered (no inbound port 80); the form answers that the
  challenge is not available. Certificates renew automatically at two thirds of their lifetime.
- **Upload**: paste the certificate chain and the private key (PEM). Renew by uploading a new one.
- **Self-signed**: for tests only.

**Renew now** requests a new certificate at once, for example after a key compromise; the current certificate
stays in use until the new one is issued. Failed orders show *Last error* and retry with back-off.

The single-node install obtains the public certificates with Let's Encrypt in its front end; see the
[single-node install](../../deploy/single-node/README.md).

**Private ACME CA.** With `acmeCA.enabled`, the chart runs a private ACME CA (step-ca with its keys in
SoftHSM2) for the internal HTTPS targets. Target web servers get certificates with any ACME client from
`https://zeroray-acme-ca.<control plane namespace>.svc/acme/acme/directory`, and every ray trusts its
root automatically. Restrict the names it may issue with `acmeCA.allowedDNSNames`.

More detail: [certificates.md](../operations/certificates.md).

## 14. Audit log and SIEM export

### Audit log

*Audit > Audit log* (all roles). Every access decision, sign-in and administrative change is recorded, in four
classes: **Access** (allow and deny, application sessions), **Authentication** (login, logout, lockouts),
**Administration** (every change with the values before and after, secrets redacted, attributed to the
administrator or API token), and **System** (ray enrollment, data plane joins, certificates, host keys,
component state).

- Filter by class, actor, application, outcome and time range; open an entry for the **Complete entry**.
- A denial names the reason (*Denied by the policy*, *No policy assigned*, *Policy not usable*, *Application
  disabled*, *Client context changed*, *Waiting for an external check*, *Evaluation error*) and links to the
  decision trace that shows which rule decided.
- Users see a **request ID** on error and denial pages. Search for it to find the matching entry.
- **Lockouts.** The data plane limits sign-in, launches and portal calls per client address, access decisions
  per session and per user (all sessions of a user share one allowance), access request creation per user, and
  ray enrollment and certificate renewal per client address. A refused request gets *Too many requests* (HTTP
  429; a remote session that is just connecting closes with code 4429) and is let through again within seconds. The first refusal is recorded as an Authentication lockout, or
  for enrollment and renewal as a System lockout naming the endpoint, the client address and the failed attempts
  counted in the current 60-second window, then at most one entry every 60 seconds for the same address, session or
  user. The control plane limits data plane joins and ray enrollment per client address too, more strictly
  (by default one attempt per 10 seconds after a burst of 5), and records its own System lockout for the join
  and enroll endpoints. Each component records only the refusals it made itself: an enrollment lockout is
  usually recorded once, by the control plane, but a client that exhausts both limits in the same window
  produces one entry from the data plane and one from the control plane. Each replica counts on its own, so with several
  replicas a client can send that many more requests before it is refused.

**Verify the audit chain.** Entries are hash-chained and cannot be changed or deleted by the application.
**Verify** checks that no entry was changed, removed or inserted (leave the times empty for the whole log).
The result is *The chain is intact*, or *The chain is broken* with the first problem. Old entries are pruned
after the audit retention (section 17); a signed checkpoint keeps the remaining chain verifiable. Verify after
every restore and upgrade. The control plane writes a signed checkpoint every hour; the operator changes the
interval with the control plane setting `audit.checkpoint_interval` (chart value
`controlplane.audit.checkpointInterval`, `1m` to `24h`, [siem.md](../operations/siem.md#checkpoint-interval)).

In the Admin API, verification is a read, `GET /audit-events:verify` (System Administrator, Policy Administrator or Auditor; `POST` is answered
with 405). The optional `from` (inclusive) and `to` (exclusive) bound the check by time; without them it covers
everything since the last checkpoint:

```sh
curl -sS -H "Authorization: Bearer $TOKEN" "$ADMIN/audit-events:verify"
# a time range:
curl -sS -G -H "Authorization: Bearer $TOKEN" --data-urlencode 'from=2026-11-01T00:00:00Z' \
  --data-urlencode 'to=2026-12-01T00:00:00Z' "$ADMIN/audit-events:verify"
```

The answer has `valid`, `checked_events`, the `checkpoint` it started from (with `signature_valid`) and, for a
broken chain, `broken_at` with the first bad `event_id` and the `reason`. A broken chain is `valid: false` with
status 200, not an error.

### SIEM export

*Audit > SIEM export* (System Administrator). Audit entries are forwarded over syslog to your SIEM:

| Field | Meaning |
| --- | --- |
| Name, Enabled | A name for the destination; clear **Enabled** to pause it |
| Host, Port | The syslog receiver (default port 6514) |
| Transport | **TCP with TLS** (recommended) or UDP, which can lose messages |
| Format | **ArcSight CEF** (preselected) or **Key-value (Splunk)**; choose key-value for the destination that keeps the audit checkpoints |
| TLS server name, Trusted CA certificates (PEM) | For the TLS connection: the name in the receiver's certificate (default the host) and the CA that issued it; empty trusts the control plane's system roots and `controlplane.extraRootCAs` |
| Exported classes | Which classes to send (default all four) |

Delivery is at least once: after an outage the export continues where it stopped. The list shows *Events not
yet sent* per destination; a destination's page adds *Last sent* and, while delivery fails, *Last error*. More detail: [siem.md](../operations/siem.md); receiver setup
and verification, including the signed checkpoints: [siem-integration.md](../operations/siem-integration.md).

## 15. Session recordings

Remote sessions (RDP, VNC, SSH, telnet) are recorded when the application's *Session recording* is **On** or
**Required** (section 8). Users see a notice before the session and an indicator during it. Web applications
are not recorded.

*Audit > Recordings* (Auditor and System Administrator only):

- Search by user, application and time. The state is **Recording**, **Complete** or **Failed**.
- **Start replay** plays a completed recording in the browser, with play, pause, seek and speed. Starting a
  replay is audited.
- The integrity status shows whether the recording was *Verified against the audit chain*.
- **Export file** downloads the recording; exports are audited too.
- Recordings are deleted automatically after the retention period (90 days by default, per application
  configurable). A System Administrator can delete one earlier; the deletion is audited.

Recordings are stored in the S3-compatible object store configured in the chart (the bundled MinIO is a test
dependency). The notice text users see is set in the settings (section 17).

## 16. Dashboard, issues and monitoring

**Dashboard** (*Overview*): component health of the control plane, the data plane replicas and the
rays; active sessions, remote sessions and sessions being recorded; rays online and offline;
critical issues and warnings; and the recent denials with a link to their audit entry. It refreshes
automatically.

**Issues**: problems the installation detects by itself, such as a ray that stopped reporting, a data
plane replica that is down, a failing target or a certificate close to expiry. Filter by severity
(**Critical**, **Warning**, **Information**) and state. An issue closes on its own when the cause is gone.

### Monitoring with Prometheus and Grafana

The admin UI dashboard needs nothing else. Operators who already run the Prometheus Operator (for example
kube-prometheus-stack) and Grafana can let the Helm chart set up scraping, alert rules and two dashboards
(FR-MON-04, FR-MON-05). Every part has its own switch and is off by default:

| Value | Installs |
| --- | --- |
| `metrics.enabled` (with `metrics.scrapeFrom` and a listener certificate) | Opens the observability listener of the control plane and data plane pods on port 9090 with TLS, and a headless Service `zeroray-<component>-metrics` per component |
| `monitoring.serviceMonitor.enabled` or `monitoring.podMonitor.enabled` | A `ServiceMonitor` (or `PodMonitor`) per component that scrapes `/metrics` over HTTPS and trusts the listener certificate's issuer |
| `monitoring.prometheusRule.enabled` | A `PrometheusRule` with the shipped alert rules (`deploy/grafana/zeroray-alerts.yaml`) |
| `monitoring.grafanaDashboards.enabled` | A ConfigMap `zeroray-grafana-dashboards` labelled `grafana_dashboard: "1"` with both dashboards, for Grafana's dashboard sidecar |

Example values for a kube-prometheus-stack release named `kube-prometheus-stack` in the namespace
`monitoring`, with self-signed listener certificates:

```yaml
metrics:
  enabled: true
  scrapeFrom:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: monitoring
  tls:
    selfSigned: true    # or controlplaneSecret / dataplaneSecret from your CA
monitoring:
  serviceMonitor:
    enabled: true
    labels:
      release: kube-prometheus-stack   # the serviceMonitorSelector of your Prometheus
  prometheusRule:
    enabled: true
    labels:
      release: kube-prometheus-stack   # the ruleSelector of your Prometheus
  grafanaDashboards:
    enabled: true
    annotations:
      grafana_folder: ZeroRay          # if the sidecar sorts dashboards into folders
```

Check after `helm upgrade`:

1. In Prometheus, *Status > Targets* lists `serviceMonitor/zeroray-controlplane/zeroray-controlplane/0` and
   `serviceMonitor/zeroray-dataplane/zeroray-dataplane/0` with every replica **up**. A target that is down
   with a TLS error means the CA key is wrong (`monitoring.tlsCA.key`: `tls.crt` for self-signed listener
   certificates, `ca.crt` for Secrets that cert-manager issued from a CA issuer; Secrets from other issuers,
   such as ACME, carry no `ca.crt`, so name a key that holds the issuer, and use
   `monitoring.tlsCA.controlplaneKey` or `dataplaneKey` when the two components differ); a timeout means
   `metrics.scrapeFrom` does not admit the Prometheus pods.
2. *Alerts* lists the `zeroray-*` rule groups.
3. Grafana has the dashboards **ZeroRay overview** and **ZeroRay security and access**.

Prometheus must select the resources: kube-prometheus-stack by default only picks up `ServiceMonitor`,
`PodMonitor` and `PrometheusRule` objects with its `release` label, and Grafana's sidecar must watch the
control plane namespace (or all namespaces) for ConfigMaps with the `grafana_dashboard` label. Both namespaces
can be changed with `monitoring.prometheusRule.namespace` and `monitoring.grafanaDashboards.namespace`.

Rays run outside the chart. To scrape a ray, give its observability listener an address and a certificate in
its configuration ([monitoring.md](../operations/monitoring.md#observability-listener)) and add it as a static
target; the rays also appear in the control plane's
`zeroray_controlplane_rays` gauge without that.

**Overview dashboard:** health, open issues, certificate expiry, rays online, traffic and latency, tunnels and
remote sessions, webhooks, SIEM backlog and recordings.

**Security and access dashboard:** sign-ins and failed sign-ins, with the failures by reason (for example
`idp_error` for an error answer of the identity provider, `expired` for a login that took too long), active
sessions, policy decisions (allow, deny, pending), denials by reason (`second_factor_required` counts the
second-factor denials), requests the data planes refused (401, 403), grants issued and renewed, revocations
by reason, stream rejects at data planes and rays, access requests (created, approved, rejected, cancelled,
expired) and temporary grants (issued, revoked, expired), webhook calls and verdicts per endpoint, admin
changes and refused Admin API calls, rays per group, audit events and the SIEM backlog. Metric labels never
carry users, sessions or applications, so the dashboard shows totals. The recent denials per application are on
the admin UI dashboard; who did what, including allows, denials and sessions per application, is in the audit
log (section 14, filter by target).
Some panels stay empty until their event first happens (a webhook call, a SIEM destination, a stream
reject); `deploy/grafana/metrics-after-event.yaml` lists them.

For the alert rules, Zabbix and what to alert on first, see [monitoring.md](../operations/monitoring.md).

## 17. System settings

*System > Settings* (System Administrator writes, others read):

| Setting | Default | Meaning |
| --- | --- | --- |
| Session idle timeout | 1800 s (30 min) | A portal or admin session ends after this long without activity (300 to 86400 s) |
| Absolute session lifetime | 36000 s (10 h) | A session ends after this long regardless of activity (900 to 604800 s) |
| Default recording retention | 90 days | For applications without their own retention |
| Recording notice (English), (German) | | Text users must accept before a recorded session. German is shown in the German portal, English in every other language |
| Audit retention | 400 days | Older audit entries are pruned (at least 30) |
| Waiting page timeout | 10 s | How long the waiting page retries a pending webhook decision |
| Default trust for HTTPS targets (PEM) | | CA certificates trusted for every HTTPS target; the private ACME root is always trusted too |
| Allow emergency login | off | Enables the break-glass account (section 18) |
| Access request decision timeout | 86400 s (24 h) | An access request nobody decides expires after this time (3600 to 604800 s, 1 hour to 7 days; section 22) |
| Approver identity provider | Not set | The identity provider through which administrators must sign in to approve or reject access requests. Not set works only while exactly one enabled provider has an admin client; set it whenever more than one provider is configured (section 22) |

## 18. Emergency access: break-glass token and break-glass account

There are two separate emergency mechanisms. Keep both off in normal operation.

### Break-glass token (bootstrap)

A bearer token with the System Administrator role, generated by the chart with
`controlplane.breakGlassToken.generate=true` (stored in the Secret `zeroray-generated`, key
`break-glass-token`) or provided with `controlplane.breakGlassToken.existingSecret`. It exists for the first
setup and automation:

```sh
TOKEN=$(kubectl -n zeroray-controlplane get secret zeroray-generated -o jsonpath='{.data.break-glass-token}' | base64 -d)
curl -sS -H "Authorization: Bearer $TOKEN" "$ADMIN/me"
```

Use it to create the first role mappings or role-scoped API tokens, then turn it off
(`controlplane.breakGlassToken.generate=false` and `helm upgrade`). The control plane reads the token only at
start, so restart it after rotating the token. Details: chart README, section "Break-glass token".

### Break-glass account (identity provider outage)

A local System Administrator account with password and TOTP for the case that no identity provider works.
It is configured only through environment variables of the control plane and can log in only while
**Allow emergency login** is on in the settings.

1. Choose a strong password and create its Argon2id hash in PHC format, for example with the `argon2` tool
   (Debian/Ubuntu package `argon2`; `-m 16` means 64 MiB):

   ```sh
   printf '%s' "$PASSWORD" | argon2 "$(openssl rand -hex 16)" -id -t 3 -m 16 -p 4 -l 32 -e
   ```

   The minimum is 19 MiB memory, one pass and a 16-byte salt.
2. Create a TOTP secret (base32, at least 128 bits, for example `openssl rand 20 | base32`) and add it to an
   authenticator app as a 6-digit, 30-second SHA-1 TOTP.
3. Store both in a Secret in the control plane namespace and pass them with `controlplane.extraEnv`:

   ```yaml
   controlplane:
     extraEnv:
       - name: ZERORAY_IDENTITY_BREAK_GLASS_PASSWORD_HASH
         valueFrom: {secretKeyRef: {name: zeroray-break-glass, key: password-hash}}
       - name: ZERORAY_IDENTITY_BREAK_GLASS_TOTP_SECRET
         valueFrom: {secretKeyRef: {name: zeroray-break-glass, key: totp-secret}}
   ```

   The user name is `breakglass` unless `identity.break_glass_username` is set.
4. Keep the password and the TOTP device in a sealed, access-controlled place (for example a safe), apart
   from each other.

During an identity provider outage nobody can sign in to the admin UI to change the setting, so turn on
**Allow emergency login** with a System Administrator API token or the break-glass token:

```sh
ETAG=$(curl -sSi -H "Authorization: Bearer $TOKEN" "$ADMIN/settings" | awk 'tolower($1)=="etag:"{print $2}' | tr -d '\r')
curl -sS -X PATCH -H "Authorization: Bearer $TOKEN" -H "If-Match: $ETAG" \
  -H 'Content-Type: application/merge-patch+json' \
  -d '{"break_glass":{"enabled":true}}' "$ADMIN/settings"
```

The admin login page then shows **Emergency login** with user name, password and
one-time code. Every attempt is audited. Five failed attempts lock the account for 15 minutes. Turn the
setting off as soon as the identity provider works again: that also ends all break-glass sessions, which do
not appear in the sessions list.

## 19. Backup and restore

Back up three things, and store the secrets apart from the data:

- the **PostgreSQL database** (configuration, users, policies, audit log, encrypted credentials),
- the **PKCS#11 token volume** `zeroray-controlplane-token` (master key, internal CA, grant signing key;
  without it the encrypted data in the database cannot be read),
- the generated **Secrets** (`zeroray-generated` and the data plane join token Secret).

`deploy/backup/backup.sh <data-dir> <secrets-dir>` takes all three; `deploy/backup/restore.sh` restores them
into a new installation. Back up after installing, before every upgrade, and after rotating keys. Recordings
live in the object store and are backed up with its own tools. Test a restore regularly.

The full procedure: [backup-and-restore.md](../operations/backup-and-restore.md).

## 20. Upgrades

1. Read the release notes in [`docs/releases/`](../releases/) for the target version.
2. Back up (section 19) and check that the dashboard shows no open critical issue.
3. Upgrade the chart with `helm upgrade` and your values file. The control plane restarts and migrates the
   database; meanwhile established sessions continue for up to 5 minutes and new logins wait. The data plane
   rolls without downtime.
4. Upgrade the rays afterwards, one per group at a time.
5. Sign in at the portal, open an application, and **Verify** the audit chain (or `GET
   $ADMIN/audit-events:verify`, section 14).

`helm rollback` does not undo database migrations; if the upgrade migrated the database, roll back together
with the backup. The full procedure: [upgrade.md](../operations/upgrade.md). For the single-node install,
follow its [upgrade section](../../deploy/single-node/README.md#upgrade); where it needs `helm upgrade` or
`helm rollback` by hand, use the installer's own Helm, `sudo KUBECONFIG=/etc/rancher/k3s/k3s.yaml
/usr/local/lib/zeroray/helm -n zeroray ...`, not a `helm` on the PATH.

## 21. Troubleshooting

Start with the user's **request ID** and time: search the audit log for it.

| Symptom | Check |
| --- | --- |
| A user sees no applications | Is a policy assigned to the application, and does it allow the user? Use **Dry-run** with the user's subject and groups (from *Sessions*). Check that the groups claim carries the expected values. |
| Access denied with *No policy assigned* | Assign a policy (Policy Administrator). |
| Access denied with *Denied by the policy* | Open the audit entry and its decision trace to see which condition failed. Common causes: missing group, no MFA in `amr` (for example the first login that set up a second factor, in your own realm without the setup step of ADR-0072), time window time zone, country without GeoIP data. |
| Users lose access when switching networks | Expected: sessions are bound to the client IP address and browser. |
| Admin login: *your groups at the identity provider grant no administrator role* | Add a role mapping for one of the user's groups, with the group ID exactly as in the groups claim. |
| Admin login page offers no provider | Set `controlplane.identity.adminURL` and the provider's admin client, and register the admin redirect URI at the identity provider. |
| A web application shows an error page, or a remote session says *The target system cannot be reached right now.* | Its ray group has no online ray, or the ray cannot reach the target. Check *Rays* and *Issues*. |
| SSH application suddenly unreachable | Look for `system.host_key_mismatch` in the audit log (section 9). |
| SSH session shows *Session ended* right after it starts; the audit has `target_error` `client_unauthorized` | The target refused the sign-in: it accepts no password or keyboard-interactive authentication and no key is stored, or the credentials are wrong. See [SSH target authentication](#ssh-target-authentication). |
| An API `PATCH` fails with *request content type 'application/json' does not exist* | Send `Content-Type: application/merge-patch+json` (see Conventions at the top). |
| Single-node `install.sh` prints `Warning: would violate PodSecurity "restricted:latest": hostPort (container "traefik" uses hostPorts 443, 80)` | Expected and harmless. The front binds the host's ports 80 and 443 with `hostPort`, which the restricted level forbids. Its namespace `zeroray-front` enforces `privileged` and only warns and audits at `restricted`, so every other deviation from restricted would still be reported (ADR-0058). Nothing is blocked. |
| A remote session ends with a recording error | The application's recording is *Required* and the object store is unavailable. Check the issues and the object store. |
| Ray stays offline | See [rays.md](../operations/rays.md) (expired or used token, wrong tunnel URL, untrusted certificate). |
| ACME certificate **Failed** | Open it for *Last error*: DNS provider credentials, DNS propagation (`controlplane.pki.acme.dnsPropagationDelay`), or rate limits at the CA. Then **Renew now**. |
| SIEM *Events not yet sent* grows | Check the receiver, the TLS settings and *Last error*. Nothing is lost; delivery resumes. |
| *The chain is broken* | Treat it as a security incident: secure the database, compare with the SIEM copy, and restore from a known good backup if needed. |

### Follow one request

Every component writes one JSON object per line to stdout, and every record that belongs to a request carries
its ID in the field `request_id` (FR-MON-01, [`api/spec/observability.md`](../../api/spec/observability.md)
section 4). The data plane creates the ID when a browser request arrives and returns it in the response header
`X-Request-ID`; error pages show it at the bottom. It travels with the request to the control plane and, in
`StreamOpen.request_id`, to the ray, and audit events carry the same `request_id`.

1. **Get the ID.** Ask the user for the code on the error page, or read `X-Request-ID` in the browser's developer
   tools (*Network*, response headers). Note the time as well.
2. **Data plane.** Search every replica; the request was served by one of them:

   ```sh
   ID=0193a6f0-0000-7000-8000-00000000a267
   kubectl -n zeroray-dataplane logs -l app.kubernetes.io/name=zeroray,app.kubernetes.io/component=dataplane \
     -c dataplane --since=1h --prefix --tail=-1 | grep "\"request_id\":\"$ID\""
   ```

3. **Control plane.** The same with `-n zeroray-controlplane`, `component=controlplane` and `-c controlplane`.
4. **Ray.** On the ray host, in the directory of its `compose.yaml`:

   ```sh
   docker compose logs --since 1h ray | grep "\"request_id\":\"$ID\""
   ```

5. **Audit log.** The access decision of the request is an audit event (*Audit* in the admin UI, or
   `GET $ADMIN/audit-events`) whose `request_id` is the same ID and whose details carry the `decision_id` of the
   control plane record.

What each component logs for a request through a ray:

| Component | Record (`msg`) | Level | When | Further fields |
| --- | --- | --- | --- | --- |
| Data plane | `client error answered` | info (debug for 401) | The data plane itself answered 4xx (denied, invalid ticket, ...) | `status`, `code`, `detail`, `path` |
| Data plane | `tunnel stream opened` | info | A new tunnel stream to the ray was opened for the request | `application_id`, `ray_group`, `ray_id`, `grant_jti` |
| Data plane | `authorization unavailable` | warn | The control plane could not decide | `application_id`, `error` |
| Control plane | `access decision` | info | The control plane decided on access for the session and application | `decision_id`, `application_id`, `session_id`, `allowed`, `reason` |
| Ray | `stream accepted` | info | The ray accepted the stream and connected to the target | `application_id`, `grant_jti`, `stream_type` |
| Ray | `target unreachable` | info | The ray could not reach the target (a `stream rejected` record follows) | `application_id`, `error` |
| Ray | `stream rejected` | info | The ray refused the stream | `application_id`, `code`, `grant_jti` (when the grant was read) |

Not every request appears in all three logs. The data plane keeps the access grant of a session for an
application and reuses open streams to the ray, so only the request that needed a new decision (the first one
after sign-in, after a grant expired or after a policy or application change) has a control plane record, and
only a request that opened a new stream has ray records. Later requests of the same session are in the data plane
log only when they failed; follow them through `session_id`, `application_id` and `grant_jti` instead. The
`grant_jti` field links the data plane and ray records to the grant of that decision.

Logs never contain tokens, cookies or the grant itself (section 4.2 of the observability contract). The end-to-end
test `TestRequestIDInAllLogs_FR_MON_01` checks on every run of the k3d job that one request ID reaches all three
logs.

## 22. Time-limited access requests

Users can ask in the portal for access to an application for a limited time; a person with the **Access
Approver** or **Policy Administrator** role approves or rejects the request, and access ends on its own when the
approved time is up. The design is [ADR-0069](../adr/0069-time-limited-access-requests.md); the feature has
priority L (built after release 1.0).

### How it fits the policy

The policy decides which applications can be requested and what still applies while a grant is used. Add the
condition **Temporary access (approved request)** to the application's policy where an approved request
should count, for example:

**All of** { *Groups* `finance`, *Multi-factor authentication* `otp`, `hwk`, **Any of** { *Groups*
`finance-close`, *Temporary access*, maximum 4 hours } }

- Members of `finance-close` have standing access; other members of `finance` may request up to 4 hours.
- A grant makes only the temporary access condition true. Every other condition of the tree still applies at
  every use: the MFA rule, groups and users, time windows, IP ranges, countries, browsers and webhooks. A grant
  never widens what the policy allows.
- **Who may request.** The portal offers an application when its policy has a temporary access condition and the
  tree would allow the user if that condition were true. Only users and groups count for this; time,
  network, country, browser, second factor and webhooks are ignored when deciding who may request, and are checked
  when the grant is used. So a user can request outside office hours and use the grant later inside the window,
  and a user who has access from the office can request access for working from home. An application the user
  can already open, or for which they have a pending request or an active grant, is not offered.
- **Dry-run** on a saved policy shows *User could request access* and *Longest duration the user may request*
  for the described user; tick *Assume an active temporary grant* to see whether the allow would depend on the
  grant (*Allowed only because of the temporary grant*).

### Limits

| Limit | Value | Where |
| --- | --- | --- |
| Maximum duration of a request | 8 hours unless the condition sets *Maximum duration (hours)*; 1 to 720 hours | Policy condition. With several temporary access conditions, the user gets the largest maximum of the branches they can reach |
| Hard limit | 30 days (720 hours) | Fixed |
| Shortest grant | 15 minutes, whole minutes | Fixed |
| Pending timeout | 24 hours by default, 1 hour to 7 days | *System > Settings*, *Access request decision timeout* (System Administrator) |
| Justification | 1 to 1000 characters | Shown to approvers, written to the audit log and exported to the SIEM |
| Approver comment, revocation reason | at most 500 characters | Shown to the user (comment) and audited |

The timeout is copied into each request when it is created, so changing it affects only new requests. A request
past its deadline is reported as *Expired* everywhere at once, even before the background job records it.

### Configuring approvers

1. Create a group for approvers at the identity provider, for example `zeroray-access-approvers`, and add team
   leads or application owners.
2. *System > Administrator roles* (System Administrator): map the group to **Access Approver** (section 6). The
   identity provider needs an admin client, because approvers sign in to the admin UI, and it must be the
   approver identity provider (below) when more than one provider is configured.
3. An Access Approver sees only *Time-limited access > Access requests* and *Temporary grants*; every other
   page shows the permission page. Policy Administrators see the same pages in addition to their own.

The role is global: an approver can decide requests for every requestable application. There is no approver list
per application in this version; if different teams must approve different applications, keep the requestable
applications of each team in separate installations or give the role only to people trusted for all of them.

**API tokens cannot approve.** A token is not tied to a person, so the self-approval rule cannot be checked. A
token with the Policy Administrator or Access Approver role gets 403 `approval_requires_user` when it approves;
a token with another role gets the generic 403 `forbidden` of the role table. Tokens with the Policy Administrator or Access
Approver role may reject requests and revoke grants, which only reduce access. The break-glass account is a
System Administrator and can only read requests and grants.

### Approver identity provider

Administrators approve and reject access requests only when they signed in to the admin UI through one identity
provider, the **approver identity provider**. Without this rule, a person with an account in a second provider
(for example a partner directory) could be mapped to a deciding role there and approve requests that their other
account filed. The design is ADR-0069 decision 5, amendment #147.

**Setting.** *System > Settings*, *Approver identity provider* (System Administrator; Admin API
`PATCH /settings`, `Content-Type: application/merge-patch+json`, with
`{"policy": {"access_approver_idp_id": "<provider ID>"}}`, `null` clears it). It is
*Not set* by default.

- **Not set.** The approver identity provider is the only provider that is enabled and has an admin client. With
  one company provider and a portal-only provider (no admin client, for example for contractors) nothing needs
  to be configured.
- **Fail closed with several providers.** As soon as a second enabled provider has an admin client and the
  setting is not set, nobody can approve or reject until a System Administrator chooses a provider. The same
  happens when the chosen provider is disabled, has no admin client, or no longer exists: every decision is
  refused, and no other provider takes its place. The settings page warns in each of these cases.
- **Wrong provider.** An administrator who signed in through another provider than the approver identity provider
  is refused (403 `approver_idp_mismatch`) and has to sign in again through the right one.
- **Who is not affected.** Revoking temporary grants, reading requests and grants, and rejections by API tokens of
  a deciding role work as before; API tokens still cannot approve. The setting applies to every decision made
  after the change, including requests that are already pending.

**Recommendation.** Set the approver identity provider whenever more than one identity provider is configured,
even while only one of them has an admin client. While it is not set, the approver identity provider follows
whichever single provider allows admin login, so adding an admin client to another provider, or disabling the
company provider, changes who can approve without anybody choosing it.

**Disabling and deleting the chosen provider.** The setting is never changed implicitly.

- *Disable* is always allowed, because it is the response to a compromised or misbehaving directory. The setting
  keeps naming the provider, and every decision fails closed until the provider is enabled again or a System
  Administrator chooses another one.
- *Delete* is refused with 409 `in_use` while the setting names the provider. Choose another provider or clear
  the setting first (the change is audited as `admin.update` of the settings), then delete.

**The notice above the queue.** When an administrator with the Policy Administrator or Access Approver role cannot
decide any request, *Access requests* shows a notice with the reason and no decision buttons
(`decisions_blocked_reason` in the Admin API list):

| Reason | Meaning | What to do |
| --- | --- | --- |
| `approver_idp_not_configured` | No approver identity provider can be determined: more than one enabled provider has an admin client and none is chosen, or the chosen one is disabled, has no admin client or no longer exists | A System Administrator chooses the approver identity provider (the notice links to the settings for those who may open them) |
| `approver_idp_mismatch` | You signed in through another provider than the approver identity provider | Sign in through the approver identity provider; its name is shown when your role may read identity providers |
| `person_key_missing` | Your sign-in carries no person identifier, so ZeroRay cannot check that a request is not your own (see below) | Sign in again, or check the provider's *Person identifier claim* |

When several apply, the notice shows the first in this order. A refused approve or reject writes no audit event;
it appears in the request log with the problem code.

**What it does not cover.** The rule cannot recognise a person whose approver account is in the approver
identity provider and who files the request through a portal account in another provider. Such an approval is
auditable (the approval event names the approver, the request names the requester's provider) but not detected
automatically, because requesters from other providers are normal. Keep it an organisational rule that approvers
hold no portal account in another provider, and let an Auditor review approvals (threat model,
[section 7](../security/threat-model.md#7-time-limited-access-with-an-approval-workflow-adr-0069), row TA3 and
procedure 7.1).

### Nobody decides their own request

Approving or rejecting one's own request fails with 403 *You cannot decide your own access request*, and the
buttons are not shown. The requester cancels instead. ZeroRay recognises the same person by the user record, by
the identity provider's **person identifier**, and, within one identity provider, by the same email address or
user name.

The person identifier matters because the portal and the admin UI sign in through two different OIDC clients,
and some providers give the same person a different `sub` per client (pairwise subjects):

- **Microsoft Entra ID** always issues a pairwise `sub` per app registration. ZeroRay uses the tenant and object
  ID (`tid` and `oid`) instead, which are the same for every app registration. Keep the scope `profile`; ZeroRay
  refuses to save an Entra ID provider without it, because `oid` would be missing from the ID token.
- **Keycloak** uses the claim named in *Person identifier claim* on the identity provider (default `sub`). The
  default is right only while neither client uses a *Pairwise subject identifier* mapper. With pairwise subjects,
  add a mapper to **both** clients that puts the same stable value in the ID token (for example a *User Property*
  mapper for `id` into a claim `zeroray_person`) and enter that claim name.

Operator caveats:

- **A missing identifier fails closed at the feature, never at login.** A user whose ID token lacks the claim
  signs in as usual but sees no requestable applications, and an administrator without it gets 403
  *person_key_missing* on approve and reject (revoking still works). Check this after changing mappers.
- **Changing the claim** clears the identifier of every user of that provider. Users with an active session get
  it back at their next claim refresh (within 15 minutes); others when they next sign in. Until then they cannot
  request or decide.
- **Several identity providers.** One person with accounts in two providers is not recognised as the same
  person; there is no identifier shared across providers. The approver identity provider (above) keeps a second
  provider from producing an approver; set it whenever more than one provider is configured, give approvers no
  portal account in another provider, and let the SIEM or an Auditor review approvals (threat model,
  [section 7](../security/threat-model.md#7-time-limited-access-with-an-approval-workflow-adr-0069)).
- **Editable email or user name.** In a realm where users can change their own email address or user name, a
  user can copy an approver's value and so stop that approver from deciding their requests (other approvers
  still can). Turn off *Edit username* in Keycloak and require verified email addresses.

### Deciding requests

*Time-limited access > Access requests* opens on the pending queue, oldest decision deadline first. The badge in
the navigation counts pending requests and refreshes every 30 seconds while the admin UI is open; there are no
email or chat notifications in this version, so approvers need to look at the queue (or watch the
`access.request_create` events in the SIEM).

- **Approve** opens a dialog with the requested duration, which you may shorten (never lengthen, at least 15
  minutes), and an optional comment the user sees. Access starts at approval; there is no scheduled start. The
  user can open the application right away.
- **Reject** asks for an optional comment the user sees.
- Approval checks again that the application exists, is enabled and still offers the request to the user, and
  that the duration is within the current maximum; otherwise it fails and the request stays pending until it is
  rejected, cancelled or expires.

The justification is user input shown as plain text. Treat links or instructions in it with the same caution as
in an email from an unknown sender.

### Temporary grants

*Time-limited access > Temporary grants* lists active grants first with the time remaining. **Revoke** asks for a
reason; the user's open sessions to the application end within about 10 seconds, other applications are not
affected. When the grant's time is up it ends on its own the same way. Users cannot extend a grant or end it
early; they file a new request after it ends.

A grant belongs to the user, not to a session: it survives logout and is used by every session of the user. If
a policy loses its temporary access condition, active grants stop giving access but stay listed until they end
or are revoked. If the control plane is unreachable, revocations cannot be sent; access still ends at the
grant's end time, because the data plane never holds a decision beyond it.

### Audit and SIEM

Every step is audited in class `access` with the application as target: `request_create` (with the
justification), `request_approve`, `request_reject`, `request_cancel`, `request_expire`, `grant_revoke`,
`grant_expire`, and `grant_use` at the first use in a session. They are exported to the SIEM like other events
([siem.md](../operations/siem.md)).

### What users see

The portal's launcher has **Request access** and **My requests**; a tile opened through a grant shows *Access
until <time>*. Users are told not to put passwords or other secrets in the justification. The
[user guide](user-guide.md#12-requesting-time-limited-access) describes the portal side. The access-denied page
has no request button; users go to **Request access** in the launcher.
