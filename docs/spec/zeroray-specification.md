# ZeroRay Specification and Implementation Plan

Status: draft for owner review · 2026-11-23 · Exported from the living specification document; this file is the copy agents work from.

## 1. Purpose, scope and goals

ZeroRay is a self-hosted, clientless zero-trust access gateway: users reach internal web, RDP, VNC, SSH and telnet applications through a browser, and every access is authenticated, authorized per application and logged. This document is the single source of truth for building it. Sections 2 to 9 specify the product; sections 10 to 12 split the work into 14 workstreams that specialized agents implement in parallel.

**Goals**

- Publish internal applications to a browser without a VPN client or any software on the user device.
- Enforce default-deny, per-application access rules that combine identity, device and context signals.
- Keep internal networks closed: rays dial out to a rendezvous point, and no inbound firewall rule toward the internal network is needed.
- Authenticate through existing identity providers (Microsoft Entra ID, Keycloak), several at once.
- Record every user access and every administrative change in a tamper-evident audit log with SIEM export.
- Run on Kubernetes (K3s) under the operator's full control, with active-active data plane and ray groups.

**Non-goals for version 1**

- Network-level (layer 3/4) tunneling or arbitrary TCP/UDP forwarding to a native client.
- An endpoint agent or device posture collection on the client; posture comes from external systems through the webhook rule.
- Multi-tenant SaaS operation. One installation serves one operator organization, with users from one or more identity providers.
- Acting as an identity provider or user directory.

**Glossary**

| Term | Meaning |
| --- | --- |
| Control plane (CP) | Management component: configuration, identity integration, policy decisions, audit, admin UI. Lives in the management network. |
| Data plane (DP) | Internet-facing rendezvous point in the DMZ: terminates user TLS, enforces decisions, relays traffic to rays. |
| Ray | Lightweight agent deployed next to target applications. Dials out to the data plane and forwards traffic to targets. |
| Ray group | One or more rays that serve the same applications, active-active. |
| Application | A published internal target: protocol, internal address, ray group, attached policy. |
| Policy | A tree of rules joined by logical operators that decides access to an application. |
| Sub-policy | A reusable policy referenced from other policies. |
| PDP / PEP | Policy decision point (control plane) and policy enforcement point (data plane, ray). |
| Access grant | Short-lived signed token that authorizes one user session to one application. |
| Portal | The user-facing web page: login, application launcher, in-browser remote clients. |

## 2. Design origins

ZeroRay was specified and implemented by AI agents (see section 12) under the direction of one maintainer. The starting point was a capability list for a clientless, browser-based zero-trust access gateway, assembled from publicly available information about how products in this category are generally described: what they publish, which identity providers and protocols they support, and how they are operated. Public material of that kind stops at the feature level, so every protocol, data model, API, storage layout and user interface in this document is an original ZeroRay design.

**Baseline capability set**

| Area | Capability ZeroRay must offer |
| --- | --- |
| Architecture | A control plane in the management network, an internet-facing data plane in a DMZ, and rays next to the internal applications. Rays connect outward to the data plane, which joins user and ray traffic, so the internal network accepts no inbound connections. |
| Protocols | HTTP and HTTPS applications, plus RDP, VNC, SSH and telnet in a browser-based remote client. |
| Access rules | Conditions on user, group, browser and its minimum version, operating system, date range, time of day, country, source IP ranges, and an asynchronous webhook that asks an external system (for example EDR or UEBA) for a verdict. |
| Policy structure | Rules combined with logical operators into policies, and reusable sub-policies. |
| Identity | OpenID Connect providers such as Microsoft Entra ID and Keycloak, several at a time, with single sign-on and multi-factor authentication delegated to the provider. |
| Certificates | Self-signed for evaluation, Kubernetes secrets through the Helm chart, upload in the admin UI, and ACME (public or private CA). |
| Audit | Every user access and every administrative change recorded, with SIEM export in CEF and a key-value syslog format. |
| Availability | Active-active data plane behind a load balancer, control plane restarted by Kubernetes, active-active ray groups. |
| Monitoring | Dashboard, structured logs on stdout, Prometheus metrics and a Zabbix integration. |
| Administration | Web UI with built-in help and separate roles for system and policy administration. |
| Platform | Ubuntu LTS with K3s for the gateway; rays as containers on amd64 Linux; current Chrome, Firefox, Edge and Safari. |

**Designed here.** The ray tunnel and how the data plane pairs user and ray traffic; policy evaluation, including what a pending asynchronous webhook means; the administration roles; MFA, sessions, clipboard, file transfer and session recording; the database, internal APIs and sizing.

**Originality rule.** ZeroRay reuses no other vendor's names, text, graphics or user interface.

## 3. Requirements

Each requirement has a stable ID that workstreams, tests and commits reference. Priority: **M** = walking skeleton (milestone M1), **V1** = required for version 1, **L** = later, designed for but not built in version 1, **R** = exit criterion of a release gate, release v0.1.0 or milestone v1.0 (section 11): built now and checked by that gate's release checklist, outside the strict V1 traceability gate until its evidence can be collected automatically.

Time-limited access with an approval workflow (FR-POL-08 to FR-POL-10, FR-ADM-05, FR-AUD-05) was added by owner decision on 3 Dec 2026 (#54) with priority L: it is designed in [ADR-0069](../adr/0069-time-limited-access-requests.md) and its contracts are in `api/`, and it is built after release 1.0, outside gates M1 to M3.

The OpenTofu provider, the observability deliverables of the Helm charts and the feature tour release gate (FR-ADM-06, FR-ADM-07, FR-MON-04, FR-MON-05, NFR-QA-02, section 3.8) were added by owner decision on 4 Dec 2026 (#155, #156) with priority R; they are exit criteria of release v0.1.0 (section 11).

Kubernetes-native management (FR-ADM-08, FR-ADM-09, section 3.9) was added by owner decision on 19 Dec 2026 (#272, #308) with priority R: it is designed in [ADR-0085](../adr/0085-kubernetes-operator-and-ingress-adapter.md) and delivered for release 1.0 (milestone v1.0), and it stays outside the strict V1 traceability gate until the operator's tests produce evidence.

### 3.1 Access and protocols

| ID | Requirement | Prio |
| --- | --- | --- |
| FR-ACC-01 | Users reach published applications from Chrome, Firefox, Edge and Safari (current and previous major version) with no installed software. | M |
| FR-ACC-02 | HTTP and HTTPS applications are published as a reverse proxy, each under its own hostname, including WebSocket and server-sent events. | M |
| FR-ACC-03 | RDP, VNC, SSH and telnet targets are rendered in the browser by an HTML5 client. | V1 |
| FR-ACC-04 | The portal lists only the applications the user is currently allowed to open. | M |
| FR-ACC-05 | Clipboard and file transfer in remote sessions are switchable per application, default off. | V1 |
| FR-ACC-06 | Target credentials for RDP/SSH/VNC can be stored per application (encrypted) or prompted from the user. | V1 |
| FR-ACC-07 | Upstream HTTPS targets are verified against a configurable CA bundle; verification can be disabled per application with an audit entry. | V1 |
| FR-ACC-08 | Remote sessions can be recorded per application (off, on, required) and replayed in the admin UI; details in FR-REC-01 to FR-REC-04. | V1 |

### 3.2 Identity and sessions

| ID | Requirement | Prio |
| --- | --- | --- |
| FR-IDN-01 | Authentication through OpenID Connect with Microsoft Entra ID and Keycloak 26.1 or higher. | M |
| FR-IDN-02 | Several identity providers are active at once; the user picks one at login or is routed by email domain. | V1 |
| FR-IDN-03 | Group membership is taken from IdP claims (and Microsoft Graph for Entra group overage) and refreshed at every login and token refresh. | V1 |
| FR-IDN-04 | MFA is enforced at the IdP; ZeroRay verifies `amr`/`acr` claims and can require MFA per policy. | V1 |
| FR-IDN-05 | Single sign-on: one login covers the portal and all applications the user may open. | M |
| FR-IDN-06 | Sessions have an idle timeout and an absolute lifetime, both configurable; logout ends all application sessions. | V1 |
| FR-IDN-07 | Admins can list and terminate active user sessions. | V1 |

### 3.3 Zero-trust policy

| ID | Requirement | Prio |
| --- | --- | --- |
| FR-POL-01 | Default deny: an application without an allowing policy is unreachable and invisible. | M |
| FR-POL-02 | Rule types: user, group, browser, minimum browser version, OS, date range, time period on weekdays, country, IP ranges, webhook. | V1 (user, group: M) |
| FR-POL-03 | Rules combine with AND, OR and NOT into policies; policies can reference reusable sub-policies. | V1 |
| FR-POL-04 | Decisions are re-evaluated on every new connection and at a fixed interval for long-lived sessions; a deny ends the session. | V1 |
| FR-POL-05 | The webhook rule calls an external system asynchronously, caches the verdict, and accepts pushed verdict changes. | V1 |
| FR-POL-06 | Admins can dry-run a policy against a described user and context and see which rule decided. | V1 |
| FR-POL-07 | Policy changes take effect on active sessions within 10 seconds. | V1 |
| FR-POL-08 | Time-limited access: the `temporary_access` rule makes an application requestable and is true only while the user holds an approved, unexpired, unrevoked temporary grant for it; a grant never overrides the policy's other rules (deny conditions, second factor, time rules). | L |
| FR-POL-09 | Users request access in the portal to applications whose policy makes them eligible, with a duration (at most the policy's maximum, default 8 hours, at most 30 days) and a justification; they see their requests' status and can cancel a pending one. Undecided requests expire after a configurable time (default 24 hours). | L |
| FR-POL-10 | When a temporary grant expires or is revoked, access and running sessions that depend on it end within 10 seconds. | L |

### 3.4 Rays

| ID | Requirement | Prio |
| --- | --- | --- |
| FR-CON-01 | Rays run as a Docker container on amd64 Linux (Docker 23.0 or higher) and need outbound TCP 443 only. | M |
| FR-CON-02 | Enrollment uses a one-time token; afterwards the ray holds an auto-rotated client certificate. | M |
| FR-CON-03 | Ray groups run active-active; traffic is balanced across healthy members (with at least as many tunnels per ray as data plane replicas, section 5.5) and fails over within 5 seconds. | V1 |
| FR-CON-04 | A ray only opens connections to targets of applications assigned to its group. | M |
| FR-CON-05 | Admins can revoke a ray; revocation takes effect within 10 seconds. | V1 |

### 3.5 Administration, audit and monitoring

| ID | Requirement | Prio |
| --- | --- | --- |
| FR-ADM-01 | Web admin UI with context help, reachable from the management network only. | V1 |
| FR-ADM-02 | Three admin roles: System Administrator, Policy Administrator, Auditor (section 5.9). | V1 |
| FR-ADM-03 | Everything the UI does is available through a versioned REST API. | M |
| FR-ADM-04 | Dashboard with component health, active sessions, ray state, recent denials and open issues. | V1 |
| FR-ADM-05 | Policy Administrators and a fourth role, Access Approver, approve, reject and revoke access requests and temporary grants in the admin UI and the Admin API, with a pending-request queue; nobody decides their own request (section 5.9). | L |
| FR-AUD-01 | Every user access attempt (allow and deny) and session end creates an audit entry. | M |
| FR-AUD-02 | Every admin change creates an audit entry with before and after values. | V1 |
| FR-AUD-03 | Audit entries are hash-chained and cannot be changed or deleted through any API. | V1 |
| FR-AUD-04 | Export to SIEM over syslog in ArcSight CEF and in a structured key-value format suited to Splunk. | V1 |
| FR-AUD-05 | Access request creation, approval, rejection, cancellation and expiry, and temporary grant revocation, expiry and first use, create audit entries that reach the SIEM export. | L |
| FR-MON-01 | All components log structured JSON to stdout. | M |
| FR-MON-02 | All components expose Prometheus metrics and health endpoints. | M |
| FR-MON-03 | A Zabbix template covers the same health and performance data. | V1 |
| FR-CRT-01 | Server certificates: self-signed (development), Kubernetes secret through Helm, upload in the admin UI, ACME (Let's Encrypt or self-hosted). | V1 (self-signed, secret: M) |

### 3.6 Non-functional requirements

| ID | Requirement |
| --- | --- |
| NFR-SEC-01 | All traffic between all components and to users is encrypted with TLS 1.3 (TLS 1.2 allowed only toward legacy targets). |
| NFR-SEC-02 | No component in the internal network accepts inbound connections from the DMZ or the internet. |
| NFR-SEC-03 | A compromised data plane cannot open connections to targets without a valid control-plane-signed access grant. |
| NFR-SEC-04 | Secrets (IdP client secrets, target credentials, private keys) are encrypted at rest with a key held outside the database. |
| NFR-HA-01 | Data plane runs two or more replicas active-active; losing one replica drops only the connections it carried. |
| NFR-HA-02 | Control plane restart does not interrupt established application sessions for at least 5 minutes. |
| NFR-PERF-01 | Assumed sizing target: 2,000 named users, 500 concurrent sessions, 50 rays, 200 applications on a 3-node K3s cluster. |
| NFR-PERF-02 | Added latency for proxied HTTP requests is under 20 ms at the 95th percentile, excluding network distance. |
| NFR-PERF-03 | Policy evaluation, matching a request against the rules of its policy, takes under 10 ms at the 95th percentile, webhook rules excluded. |
| NFR-PERF-04 | A whole policy decision, including the session lookup, signing the grant and its durable record with the audit event, takes under 50 ms at the 95th percentile at the NFR-PERF-01 sizing, webhook waits excluded. |
| NFR-OPS-01 | Installation is one Helm chart on K3s (Ubuntu 22.04 and 24.04 LTS); upgrades are rolling and schema migrations are automatic. |
| NFR-OPS-02 | The system runs fully offline from vendor services; no telemetry leaves the installation. |
| NFR-QA-01 | Every requirement marked M or V1 is covered by at least one automated test that names its ID. |

NFR-PERF-03 was narrowed to policy evaluation and NFR-PERF-04 was added by owner decision on 30 Dec 2026 (#409, [ADR-0093](../adr/0093-policy-evaluation-and-decision-latency-limits.md)): the durable commit of a grant and its audit event to a synchronous database replica cannot reliably fit in 10 ms, so the whole decision has a limit of its own.

### 3.7 Requirements added by owner decisions on 23 Nov 2026

All are priority V1.

| ID | Requirement |
| --- | --- |
| FR-REC-01 | Each RDP, VNC, SSH and telnet application has a recording mode: off, on, or required. In mode required a session that cannot be recorded is not started, and it ends if recording fails. |
| FR-REC-02 | The user sees a recording notice before the session starts and a visible indicator during it. |
| FR-REC-03 | Recordings are stored encrypted outside the DMZ, with integrity protection, configurable retention (default 90 days) and deletion that is audited. |
| FR-REC-04 | Auditors and System Administrators can search recordings by user, application and time and replay them in the admin UI; every replay and export is audited. |
| FR-CRT-02 | The public base domain (portal, application hostnames, tunnel endpoint) uses Let's Encrypt certificates obtained with DNS-01 validation, including a wildcard certificate. |
| FR-CRT-03 | A private ACME certificate authority (step-ca with a local private root, issuing keys in the PKCS#11 token; ADR-0056) is part of the deployment and issues certificates for the published internal applications; rays trust it when verifying HTTPS targets. |
| FR-CRT-04 | All CA and signing private keys are used only through PKCS#11. SoftHSM2 is the initial token; a hardware HSM can replace it by configuration, without code changes. |
| FR-CRT-05 | A planned rotation of the internal component CA root keeps every enrolled ray that implements signed root rotation (ADR-0094) working without re-enrollment if it connects at least once between the publish phase and the end of its certificate's life; rays built before ADR-0094 are enrolled again inside the publish window (21 days by default). Joined data planes keep their edge link through the rotation; the operator changes a data plane's join pin by configuration between the publish phase and the retirement of the old root (ADR-0047). After an emergency rotation following a root compromise, the operator enrolls again every ray that was reachable through a possibly compromised data plane while the root was compromised; other rays that implement signed root rotation keep working if they renew onto the emergency root before the compromised root is retired. |
| FR-UI-01 | Portal, admin UI and online help are complete in English, German, Italian, Russian, Bulgarian, Czech and Romanian (Moldova, `ro-MD`). English is the fallback language (ADR-0057). |
| NFR-OPS-03 | Control plane and data plane are deployable to separate Kubernetes clusters (management and DMZ) from the first release; this split topology is the reference for testing. A single-cluster profile exists for development and demo. |
| NFR-SEC-05 | No connection is opened from the DMZ into the management network: the control plane dials out to the data planes. |
| NFR-HA-03 | PostgreSQL runs as a replicated cluster with automatic failover; recording and audit storage survive the loss of one node. |

FR-CRT-05 was added on 1 Jan 2027 (#431) to state what ADR-0047 and ADR-0094 deliver; it is priority V1 like the rest of this table.

### 3.8 Requirements added by owner decision on 4 Dec 2026 (release v0.1.0)

All are priority R (release v0.1.0). They are exit criteria of release v0.1.0 (section 11, #155) and are checked by that gate. They join the strict V1 traceability gate once WS13's report can count their evidence, including the provider repository's acceptance test results.

| ID | Requirement |
| --- | --- |
| FR-ADM-06 | An OpenTofu provider manages ZeroRay through the public Admin API (IF-1) only, authenticated with an API token: it has a resource for every mutable Admin API resource, a data source for each of them, and import of existing objects. Updates and deletes send the `ETag` read last in `If-Match` and fail with a clear drift message on `412` instead of overwriting a concurrent change. Secret values (IdP client secrets, target credentials, webhook secrets, uploaded private keys) are write-only: they are never read back from the API and never stored in plan or state. The provider also works with Terraform. |
| FR-ADM-07 | The provider is developed and released from the separate repository `zerorayhq/terraform-provider-zeroray` (ADR-0070). Its acceptance tests exercise every resource, data source and import against ZeroRay installed on k3d, and every release is signed and published to the OpenTofu and Terraform registries with documentation and an example for every resource and data source. |
| FR-MON-04 | The Helm charts can install, each switched on separately and off by default: a `ServiceMonitor` or `PodMonitor` for every component's observability listener, a `PrometheusRule` with the shipped alert rules, and the shipped Grafana dashboards as ConfigMaps for Grafana's dashboard provisioning. With the Prometheus Operator and Grafana in the cluster, scraping, alerts and dashboards work without manual steps. |
| FR-MON-05 | Two Grafana dashboards are shipped: the overview dashboard and a security-and-access dashboard (proposed by the release lead in #159; sign-ins and failures by reason, second-factor denials, access allows and denials with the denials by deny reason, access requests and temporary grants, grant revocations, stream rejects at data plane and ray, webhook rule failures and verdicts, admin changes, audit and SIEM export health). Both use only metrics documented in `api/spec/observability.md`. Metric labels carry no application IDs or names (`observability.md` section 3.2: bounded cardinality and data minimisation), so Grafana shows no per-application breakdown: the recent denials per application are on the admin UI dashboard (IF-1 `dashboard`), and allows, denials and sessions per application are in the audit log (filter by target) (release lead decision on #189, ADR-0077). |
| NFR-QA-02 | Release gate: the feature tour (ADR-0061) runs in CI on k3d at level `full`, on `main` and for every release, and a release needs 100% pass: every catalogue feature ends `pass` (none fails, is not run, not implemented or not applicable) in the run of the k3d profile or, for a feature that profile hands to a scoped profile (`runs_elsewhere`), in the run of that profile in the nightly workflow, which the release also runs (a scoped profile runs on its own installation at the level its features need). No catalogue feature is `planned` or `quarantined`; requirements that no tour feature can walk are listed in `catalogue/excluded.yaml` with the reason and where they are tested instead. |

### 3.9 Requirements added by owner decision on 19 Dec 2026 (Kubernetes operator)

All are priority R: exit criteria of the milestone v1.0 release gate (section 11, ADR-0085). They are delivered in the phases of ADR-0085 decision 13 (#313 to #316) and join the strict V1 traceability gate once their tests run in CI. Their feature tour entries in the `kubernetes` area are added to the catalogue as active features when the phase that delivers them lands, not earlier as `status: planned` placeholders, so the NFR-QA-02 release gate (`--require-all-pass`) does not block releases made before v1.0.

| ID | Requirement |
| --- | --- |
| FR-ADM-08 | ZeroRay applications, policies and ray groups can be managed as Kubernetes custom resources (`zeroray.io/v1alpha1`: `Application`, `AccessPolicy`, `ClusterAccessPolicy`, `RayGroup`) through an operator that uses only Admin API v1 with API tokens. The CRD schemas are generated from `admin.yaml`, and a coverage test accounts for every mutable Admin API resource. Every resource the operator writes carries the `managed_by` marker of its custom resource; the operator never adopts, rewrites or deletes a resource that another tool or another custom resource claims, and adopts an existing resource only after an administrator hands it over (ADR-0085 decision 6). It corrects drift with `If-Match`, reports `Synced` and `Ready` conditions with Events, reads write-only values only from Secrets and never logs or stores them, keeps the System Administrator and Policy Administrator split with two tokens, and lets an application use a policy or an external ray group only in the namespaces their owners admitted. A `RayGroup` can run its rays in the cluster with automatic enrollment, and deleting a custom resource deletes its resource in ZeroRay or, with `Retain`, releases it. Verified on k3d by the operator job of ADR-0085 decision 12. |
| FR-ADM-09 | An Ingress of the operator's Ingress class publishes a Kubernetes Service as a ZeroRay application at `<slug>.<base-domain>`, through a generated `Application` custom resource that the Ingress owns. It requires a policy annotation that names a policy allowed in the Ingress's namespace, and it is rejected with an Event that names the rule, with nothing created, for another host, a wildcard host or no host; another path, path type or several backends; a default backend; no policy annotation, a policy that does not exist, or a policy not allowed in the namespace; a ray group not allowed in the namespace; a namespace the class does not allow; or a remote protocol (ADR-0085 decision 11). Deleting the Ingress removes the application. Verified on k3d by the operator job of ADR-0085 decision 12. |

## 4. System architecture

ZeroRay has three runtime components in three network zones, and every connection between zones is opened from the more trusted side toward the rendezvous point. The data plane in the DMZ is the only component reachable from the internet; rays in the internal network and users on the internet both dial in to it, and it pairs the two.

```mermaid
flowchart TB
  subgraph INT["Internal network"]
    T1["Web applications (HTTP/S)"]
    T2["RDP and VNC hosts"]
    T3["SSH and telnet hosts"]
    CA["Ray group A<br/>verifies the grant, then dials the target"]
    CB["Ray group B<br/>translates RDP, VNC, SSH and telnet locally"]
  end
  subgraph DMZ["DMZ"]
    DP["Data plane (rendezvous point)<br/>terminates TLS, serves the portal, proxies HTTP<br/>enforces decisions, relays streams to rays<br/>stateless, 2+ replicas, no long-lived secrets"]
  end
  subgraph MGMT["Management network"]
    CP["Control plane<br/>sessions, policy decisions<br/>grant signing, CA, audit log<br/>Admin UI and Admin API"]
    IDP["Identity providers"]
    ADM["Admin browser"]
  end
  U["User browsers (internet)"]
  CA --> T1
  CA --> T2
  CB --> T2
  CB --> T3
  CA -- "outbound mTLS tunnel, TCP 443" --> DP
  CB -- "outbound mTLS tunnel, TCP 443" --> DP
  U -- "HTTPS and WebSocket, TCP 443" --> DP
  CP -- "edge link: gRPC, mTLS" --> DP
  CP -- "OIDC" --> IDP
  ADM -- "HTTPS" --> CP
```

Arrows point from the side that opens the connection. The only arrows that enter the internal network's targets start at a ray inside it.

### 4.1 Zones and connection directions

| From | To | Port | Purpose |
| --- | --- | --- | --- |
| User browser (internet) | Data plane (DMZ) | TCP 443 | Portal, HTTP applications, WebSocket for remote sessions |
| Ray (internal network) | Data plane (DMZ) | TCP 443 | Outbound tunnel, mutual TLS |
| Ray (internal network) | Target application | per application | Local delivery to the target |
| Control plane (management) | Data plane (DMZ) | TCP 8443 | Edge link opened by the control plane; the Edge API (gRPC, mutual TLS) runs over it with the control plane as server: sessions, decisions, configuration, telemetry, recordings |
| Admin browser (management) | Control plane (management) | TCP 443 | Admin UI and Admin API |
| Control plane (management) | Identity provider | TCP 443 | OIDC discovery, token and group endpoints |
| Control plane (management) | SIEM, webhook targets, ACME server | configurable | Audit export, webhook rule calls, certificate issuance |

Nothing dials into the internal network, and the control plane is never exposed to the internet. Nothing dials from the DMZ into the management network either: the control plane opens the edge link to every data plane replica. The reference deployment runs the control plane and the data plane in two separate K3s clusters, one per zone; a single-cluster profile with namespaces and NetworkPolicies exists for development and demo (section 5.13). The control plane additionally reaches the private ACME CA, the PKCS#11 token, PostgreSQL and the recording store, all inside the management network.

### 4.2 Responsibilities at a glance

- **Control plane** owns all state and all decisions: configuration, identity provider integration, sessions, policy evaluation (PDP), internal certificate authority, audit log, admin UI. It holds every long-lived secret.
- **Data plane** is stateless and holds no long-lived secret other than its own identity: it terminates TLS, serves the portal, enforces decisions (PEP), proxies HTTP, bridges remote-session WebSockets, and relays streams to rays.
- **Ray** is a second enforcement point: it accepts a stream only when it carries a valid control-plane-signed access grant for an application assigned to its group, then connects to the target. For RDP, VNC, SSH and telnet it runs the protocol translation locally, so native protocols never leave the internal network. Stored target credentials are sealed with HPKE to the credential keys of the rays of the application's group, so the data plane relays them without being able to read them (ADR-0003, decision 9).

### 4.3 Flow A: login and opening an HTTP application

1. The user opens `https://portal.<base-domain>`. The data plane finds no session cookie and asks the control plane to start a login (`StartLogin`), then redirects the browser to the chosen identity provider.
2. The identity provider authenticates the user (including MFA) and redirects back to `https://portal.<base-domain>/api/portal/v1/auth/callback` (IF-6, section 6.6) with an authorization code.
3. The data plane passes the code to the control plane (`CompleteLogin`). The control plane exchanges it at the identity provider, validates the ID token, resolves groups, creates the session and returns an opaque session ID. The identity provider client secret never reaches the DMZ.
4. The portal calls `ListApplications`; the control plane evaluates every application's policy for this session and context and returns only the allowed ones.
5. The user opens `https://crm.<base-domain>`. The data plane sees no application cookie, redirects through the portal host, and calls `Authorize(session, application, context)`.
6. The control plane evaluates the policy. On allow it returns a signed access grant (5 minutes, renewable) and writes an audit entry. On deny it returns the reason category and the user sees an access-denied page.
7. The data plane sets a host-only cookie for the application hostname, picks a healthy ray in the application's group, opens a stream in that ray's tunnel with the access grant in the stream header, and proxies the request.
8. The ray verifies the grant signature, expiry and application binding, connects to the target and copies bytes both ways.
9. While the session lives, the data plane renews the grant before expiry. A failed renewal, a pushed revocation or a logout closes all streams of the session.

### 4.4 Flow B: remote session (RDP, VNC, SSH, telnet)

1. Steps 1 to 6 as in flow A; the application is launched from the portal.
2. The portal loads the HTML5 remote client and opens a WebSocket to `wss://portal.<base-domain>/remote/v1/connect?application=<id>`.
3. The data plane authorizes, selects a ray and opens a stream of type `remote` with the grant and the connection parameters (protocol, screen size, clipboard and file-transfer flags from the application settings).
4. The ray hands the stream to its local protocol gateway, which connects to the target with RDP, VNC, SSH or telnet and speaks a display protocol back through the tunnel.
5. The data plane relays display-protocol frames between WebSocket and stream without interpreting them, except to enforce clipboard and file-transfer flags and to end the session on revocation.

### 4.5 Flow C: ray enrollment

1. A System Administrator creates a ray group and requests an enrollment token (single use, 24 hours).
2. The operator starts the ray container with the data plane URL and the token.
3. The ray generates a key pair and posts a certificate signing request with the token to the data plane, which relays it to the control plane.
4. The control plane validates the token, issues a client certificate from the internal CA (30 days, renewed at two thirds of lifetime) and records the ray.
5. The ray opens its tunnels with the certificate and receives its signed configuration: the applications of its group and the grant verification keys.

## 5. Component specifications

The three runtime components break down into eleven modules; each module below belongs to exactly one workstream in section 10.

### 5.1 Control plane core

- One Go binary (`zeroray-controlplane`) serving the Admin API (REST, port 443), the Edge API (gRPC, served over the edge links it opens to data planes on port 8443) and metrics (port 9090).
- Persists all state in PostgreSQL. Runs as two replicas; both serve requests, and singleton jobs (certificate renewal, audit export, cleanup) use PostgreSQL advisory locks.
- Configuration changes are written in one transaction with their audit entry, then announced with `NOTIFY`; every replica pushes the new configuration snapshot to connected data planes over the `WatchConfig` stream.
- Configuration snapshots are versioned with a monotonically increasing revision; data planes report the revision they run.

### 5.2 Identity and session service

- Implements OpenID Connect authorization code flow with PKCE, `state` and `nonce` for each configured identity provider. Provider types: `entra` and `keycloak` (both generic OIDC with provider-specific group handling).
- Group resolution: Keycloak from a configurable groups claim; Entra ID from the `groups` claim and, on overage, from Microsoft Graph `transitiveMemberOf`.
- Users and groups are stored as shadow records keyed by `(idp_id, subject)` and `(idp_id, external_group_id)` so policies can reference them before and after logins. No passwords are stored.
- Session: 256-bit random opaque ID, stored hashed. Defaults: idle timeout 30 minutes, absolute lifetime 10 hours. Refresh tokens are kept encrypted and used to refresh claims every 15 minutes; a failed refresh ends the session.
- Home realm discovery: optional mapping of email domain to identity provider; otherwise the login page lists the providers.
- Each user record also stores a stable person identifier that is the same for the portal client and the admin client of a provider (priority L, ADR-0069): for Entra ID the tenant and object IDs (`tid`, `oid`), because `sub` is pairwise per app registration; for Keycloak a configurable claim, default `sub`. It is used to stop a person from deciding their own access request under another login. It is written at every login and claim refresh; a missing claim never fails a login, it only leaves the user unable to request or decide access requests. An Entra ID provider must request the `profile` scope.
- Admin login uses the same OIDC machinery with a separate client and an IdP group to role mapping. One local break-glass System Administrator account (Argon2id password plus TOTP) exists for IdP outages and is disabled by default after setup.

### 5.3 Policy engine

- A pure Go library (`policy`) with no I/O: input is a policy document, a subject and a context; output is a decision with a trace. The control plane wraps it as the PDP. Semantics are in section 7.
- Context attributes are collected by the data plane (client IP, User-Agent and Client Hints) and enriched by the control plane (country from a local MaxMind-format database, parsed browser and OS, time in the policy's time zone).
- The webhook rule is served by a webhook worker in the control plane that calls external systems, caches verdicts and receives pushed updates (section 6.8).
- Continuous evaluation: decisions carry a time-to-live; the data plane renews grants before expiry, and the control plane pushes revocations on session end, policy change, group change and webhook verdict change.
- Time-limited access (priority L, ADR-0069): the PDP stores access requests and temporary grants, passes the user's grants for an application to the engine as context of the `temporary_access` rule, and revokes the access grants that depended on a temporary grant when it expires or is revoked.

### 5.4 Data plane edge

- One Go binary (`zeroray-dataplane`), stateless, two or more replicas behind a TCP load balancer. K3s ServiceLB does not speak PROXY protocol, so with ServiceLB the Service uses `externalTrafficPolicy: Local` to keep the client address; PROXY protocol v2 is supported for an external load balancer that sends it.
- A second listener on 8443 accepts the edge link from the control plane only (mutual TLS, control plane identity pinned); the data plane then acts as gRPC client over that link. Listener on 443 with SNI routing: `portal.<base-domain>` serves the portal and remote-session WebSockets, `<app>.<base-domain>` serves HTTP applications, `tunnel.<base-domain>` accepts ray tunnels (mutual TLS required).
- HTTP proxy: HTTP/1.1 and HTTP/2 from the browser, HTTP/1.1 toward targets, WebSocket and SSE pass-through, streaming bodies, configurable request size and timeouts per application. It strips ZeroRay cookies and hop-by-hop headers, sets `X-Forwarded-*`, and can inject identity headers (`X-Zeroray-User`, `X-Zeroray-Groups`) per application.
- Applications are isolated by hostname; cookies are host-only, `Secure`, `HttpOnly`, `SameSite=Lax`. Path-based publishing is not supported.
- Caches sessions and decisions in memory for at most the grant lifetime. If the control plane is unreachable, existing grants are served until expiry and then extended in a degraded mode for up to their `dgr` grace, at most 5 minutes (NFR-HA-02, section 6.5); new logins fail closed.
- Tunnel routing: each replica announces the tunnels it holds to the control plane, which distributes the tunnel map. A replica without a tunnel to the needed ray group relays the stream to a peer replica over mutual TLS on port 8444.

### 5.5 Tunnel and ray

- One Go binary (`zeroray-ray`) in a container image, configured by environment variables; state (key, certificate) in a mounted volume.
- Opens two tunnels by default through the load balancer, reconnects with exponential backoff and jitter, and keeps going on existing configuration when the data plane is unreachable.
- Enforces the target allow-list from its signed configuration and verifies the access grant on every stream (FR-CON-04, NFR-SEC-03).
- Reports health, version, load (open streams) and per-target reachability probes every 10 seconds; the data plane balances new streams to the least-loaded healthy ray in the group. Each replica balances over the rays it holds a tunnel to (section 5.4), so balancing across the whole group needs at least as many tunnels per ray (`ray.tunnels`, default 2, at most 8) as data plane replicas; the operator documentation states this rule (ADR-0080, issue #290).
- Graceful drain on SIGTERM: stops accepting new streams, keeps existing ones up to a configurable period.

### 5.6 Remote access gateway

- Protocol translation uses Apache Guacamole's `guacd` daemon (Apache License 2.0) running in the ray container, listening on loopback only. The ray performs the Guacamole handshake with parameters taken from the signed stream header, never from the browser.
- The browser side is a TypeScript package (`@zeroray/remote-client`) built on `guacamole-common-js`: display, keyboard and mouse, touch, resize, clipboard, file upload and download, on-screen keyboard, reconnect.
- The data plane filters instruction opcodes to enforce clipboard and file-transfer flags, so a modified client cannot enable them.
- Credentials: stored per application (encrypted, injected by the control plane into the grant-bound stream parameters) or prompted in the client. SSH supports password and private key; host keys are pinned per application on first use and changes are blocked.

### 5.7 Portal

- React single-page application served by the data plane: identity provider selection, application launcher with search, remote client shell, session info, logout, access-denied and error pages.
- Time-limited access (priority L, ADR-0069): a request access page for the applications the user may request, and a list of the user's own requests with their status and a cancel action; the launcher shows when temporary access ends.
- Talks only to the Portal API (section 6.6). All texts come from an i18n catalog that ships complete in every shipped language (FR-UI-01); the language follows the browser setting and can be switched by the user.

### 5.8 Admin UI

- React single-page application served by the control plane; uses only the Admin API.
- Areas: dashboard, applications, policies and sub-policies (visual tree editor and dry-run), ray groups and rays, identity providers, certificates, sessions, audit log, SIEM export, system settings, administrators and roles; access requests (pending queue with a badge) and temporary grants (priority L, ADR-0069).
- Every page has a context help panel rendered from Markdown shipped with the product in every shipped language (FR-ADM-01, FR-UI-01).

### 5.9 Administration roles

| Permission area | System Administrator | Policy Administrator | Auditor |
| --- | --- | --- | --- |
| Identity providers, certificates, system settings, SIEM export | write | read | read |
| Ray groups, rays, enrollment tokens | write | read | read |
| Applications (address, protocol, ray group) | write | read | read |
| Policies, sub-policies, policy assignment to applications | read | write | read |
| Active sessions: list and terminate | write | write | read |
| Audit log: read and search | read | read | read |
| Administrator role assignment | write | none | read |
| Access requests and temporary grants: list; approve, reject, revoke (priority L) | read | write | read |

A System Administrator can make an application reachable by a ray but cannot grant anyone access to it; a Policy Administrator can grant access but cannot change where an application points. Role assignment comes from IdP groups or from role-scoped API tokens (below). Session recordings can be searched and replayed by Auditors and System Administrators only, and every replay is audited.

A fourth role, **Access Approver** (priority L, FR-ADM-05, ADR-0069), may list, approve and reject access requests and list and revoke temporary grants, and nothing else. It is assigned like the other roles. Nobody approves or rejects their own request, also under a second login through the admin client: the control plane recognises the requester by user record, by the identity provider's stable person identifier (section 5.2) and, within one identity provider, by normalised email or username. Only a person approves: API tokens may reject and revoke but not approve. The break-glass account is a System Administrator and, like every System Administrator, can only read access requests and temporary grants. Admin users approve and reject only through one identity provider (owner decision 2026-12-03, ADR-0069 amendment for #147): the setting `policy.access_approver_idp_id` names it; when it is unset, the only enabled provider with an admin client is used, and with several such providers decisions fail closed until the setting is saved. This stops a person with accounts in two providers from approving their own request through the second one, except where their requesting account is in another provider than their approver account, which remains an organisational control.

Creating an API token for a role is administrator role assignment: a System Administrator may create a token for any role, the creation is audited with the creator and the token's role, and every change made with the token is audited and attributed to the token (FR-AUD-02). The separation above therefore means that a System Administrator's own credentials cannot write policies; granting the Policy Administrator role, by IdP group mapping or by API token, is a separate, audited act.

### 5.10 Audit and SIEM export

- Append-only `audit_events` table. Each entry stores the SHA-256 hash of the previous entry and its own canonical JSON; a verification job and an API endpoint check the chain. The database role used by the application has no `UPDATE` or `DELETE` on this table.
- Event classes: `access` (allow, deny, session start and end, with decision trace reference; access request and temporary grant events, priority L, ADR-0069), `auth` (login, logout, failure), `admin` (create, update, delete with before and after, secrets redacted), `system` (ray enrollment, certificate events, component state).
- Export: RFC 5424 syslog over TCP with TLS (UDP optional) to one or more destinations, in CEF or structured key-value format, at-least-once with a persistent cursor per destination. Retention is configurable (default 400 days); pruning writes a signed checkpoint so the chain stays verifiable.

### 5.11 Observability, PKI and certificates

- Every binary exposes `/metrics`, `/healthz` and `/readyz` on a separate port, and logs JSON to stdout with a request ID that follows a request across components.
- The dashboard reads aggregated state from the control plane (component registry, session counts, issue list); it does not depend on a Prometheus server being installed.
- Zabbix: a shipped template uses Zabbix HTTP agent items with Prometheus preprocessing against the same endpoints, plus a `/status.json` summary for low-level discovery of rays.
- Internal CA: created at install time, private key generated and used inside the PKCS#11 token (section 5.14). Issues component and ray certificates; rotation is automatic; a planned root rotation needs no re-enrollment for rays that implement signed root rotation, while rays built before ADR-0094 are enrolled again inside the publish window (FR-CRT-05, ADR-0047, ADR-0094).
- Server certificates: sources self-signed, Kubernetes secret, upload, ACME. The public base domain uses Let's Encrypt with DNS-01 and a wildcard certificate (section 5.14); HTTP-01 and TLS-ALPN-01 stay available for other ACME servers. Certificates are stored encrypted in the database and distributed to data planes in the configuration snapshot.

### 5.12 Session recording

- Scope: RDP, VNC, SSH and telnet sessions. HTTP applications are covered by access audit entries, not by recording.
- Capture point: the data plane already relays every display-protocol frame, so it copies the server-to-client stream (and input events) into a recording stream. It encrypts each chunk with a per-session key that the control plane supplies wrapped, and sends the chunks to the control plane over the edge link (`RecordingService`). The data plane keeps nothing on disk.
- Storage: the control plane writes chunks to S3-compatible object storage in the management network (MinIO in the demo profile) and keeps an index row per recording: session, user, application, start, end, size, chunk hashes. The final chunk-hash list is written into the audit chain, so tampering with a recording is detectable.
- Mode `required`: the session starts only after the first chunk is acknowledged; if acknowledgements stop for more than 10 seconds the session ends with a recorded reason.
- Playback: the admin UI replays recordings with the display-protocol player from `guacamole-common-js`, with seek and speed control. Export produces the raw recording file; conversion to video is out of scope for version 1.
- Privacy: the portal shows a notice the user must acknowledge before a recorded session and a persistent indicator during it. Notice text is configurable per language. Retention and deletion are enforced by a control plane job.

### 5.13 Deployment topology

- **Split (reference, used for all release testing):** a management cluster runs the control plane, PostgreSQL, the PKCS#11 token service, the private ACME CA and the recording store; a DMZ cluster runs only data planes. Two Helm charts, `zeroray-controlplane` and `zeroray-dataplane`, install them. A data plane replica is bootstrapped with a data plane join token. Because replicas are stateless and get a new pod name after every reschedule, this token is reusable until it expires (default 30 days, at most 365) or is deleted; every join is audited, a replica name that already holds an unexpired, unrevoked certificate is refused, and deleting the token stops new joins without revoking replicas that already joined (a replica is revoked on its own). The join runs only on connections the control plane dials to configured data plane targets (ADR-0003 decision 3), so a stolen token alone does not admit a rogue replica. Ray enrollment tokens stay single use.
- **Single cluster (development and demo):** an umbrella chart `zeroray` installs both charts into separate namespaces with NetworkPolicies that allow exactly the flows of section 4.1.
- The control plane discovers data plane replicas from a configured DNS name that resolves to all replicas (headless service inside one cluster, operator-managed record or address list across clusters) and keeps one edge link per replica, with reconnect.
- PostgreSQL is a three-instance replicated cluster managed by an operator (CloudNativePG), or an external highly available PostgreSQL supplied by the operator.

### 5.14 Certificate authorities and key protection

Three trust domains exist, and no private CA or signing key leaves a PKCS#11 token.

| Trust domain | Issuer | Used for | Validation |
| --- | --- | --- | --- |
| Public | Let's Encrypt | `portal.<base-domain>`, `*.<base-domain>` application hostnames, `tunnel.<base-domain>` | ACME DNS-01 through Google Cloud DNS for the reference deployment (other providers pluggable); wildcard certificate, renewed by the control plane and pushed to data planes |
| Internal applications | Private ACME CA: step-ca (Smallstep, open source) with a local private root and intermediate | Server certificates of the published internal applications (targets) | ACME against step-ca inside the internal and management networks; rays and the control plane trust the private root for upstream HTTPS (FR-ACC-07) |
| ZeroRay components | Built-in internal CA of the control plane | Mutual TLS identities of control plane, data planes and rays; not web server certificates | Join and enrollment tokens (IF-4) |

- step-ca is deployed and configured by the ZeroRay charts as its own workload in the management cluster, with its issuing keys in the PKCS#11 token (SoftHSM2 in version 1) and its ACME provisioner enabled. It is operated as an unmodified upstream component (ADR-0056). *Changed 2026-11-26 by owner decision: replaces Let's Encrypt Boulder, whose current upstream needs MariaDB, ProxySQL, Redis, Consul, Vitess and CT logs and is not meant for use outside Let's Encrypt.*
- Keys behind PKCS#11: step-ca root and intermediate, the built-in component CA, the master key that wraps data-encryption keys, and the access-grant signing key. SoftHSM2 is the token in version 1; the PKCS#11 module path, slot and PIN source are configuration, so a hardware HSM replaces it without code changes.
- Access grants need Ed25519, which SoftHSM2 supports through PKCS#11 EdDSA; no hardware HSM is planned yet. If a future hardware HSM does not support Ed25519, the grant key is generated in software and stored wrapped by an HSM key; this fallback is selected by configuration and recorded in an ADR.
- The access-grant signing key also signs `SignedMessage` envelopes on the tunnel (IF-3, ADR-0003) and audit checkpoints (IF-8, ADR-0009). Each use has its own context string, so a signature for one use never verifies for another. A retired signing private key is destroyed once its certificate has expired.
- The Let's Encrypt account key and issued public certificates' private keys are generated by the control plane, stored encrypted under the PKCS#11-held master key, and distributed to data planes only in the configuration snapshot.

## 6. Interface contracts

Ten contracts are the only coupling between workstreams; they are written as machine-readable files in `api/` during phase 0 and frozen before parallel work starts. A workstream may depend on a contract, never on another workstream's internals.

| ID | Contract | Between | Format and location | Owner |
| --- | --- | --- | --- | --- |
| IF-1 | Admin API | Admin UI, automation and control plane | OpenAPI 3.1, `api/openapi/admin.yaml` | WS1 |
| IF-2 | Edge API | Data plane and control plane | Protobuf/gRPC, `api/proto/edge/v1` | WS1 |
| IF-3 | Tunnel protocol | Ray and data plane | Protobuf frames over yamux over mTLS, `api/proto/tunnel/v1` | WS5 |
| IF-4 | Enrollment API | Ray and data plane (relayed to control plane) | OpenAPI, `api/openapi/enroll.yaml` | WS11 |
| IF-5 | Access grant | Control plane (issuer), data plane and ray (verifiers) | Signed token spec, `api/spec/access-grant.md` plus test vectors | WS3 |
| IF-6 | Portal API | Portal and data plane | OpenAPI, `api/openapi/portal.yaml` | WS4 |
| IF-7 | Remote session channel | Remote client, data plane, ray | WebSocket subprotocol spec, `api/spec/remote-channel.md` | WS6 |
| IF-8 | Audit event schema | All emitters, audit store, SIEM export | JSON Schema, `api/schema/audit-event.json` plus CEF mapping table | WS9 |
| IF-9 | Policy document and webhook | Admin UI, policy engine, external systems | JSON Schema `api/schema/policy.json`, OpenAPI `api/openapi/webhook.yaml` | WS3 |

IF-10, session recording, was added on 23 Nov 2026: the Edge API RecordingService and the recording format, in api/proto/edge/v1 and api/spec/recording.md, owner WS6, specified in 6.10. Metrics names and health endpoints follow a shared convention (`api/spec/observability.md`, owner WS10). Database tables are owned per workstream as listed in section 7.1.

### 6.1 IF-1 Admin API

- Base path `/api/admin/v1`. JSON, cursor pagination (`?cursor=&limit=`), RFC 9457 problem details for errors, `ETag` and `If-Match` for optimistic concurrency on every mutable resource.
- Authentication: admin session cookie for the UI; API tokens (hashed at rest, role-scoped, expiring) for automation.
- Resources: `identity-providers`, `applications`, `policies`, `ray-groups`, `rays`, `enrollment-tokens`, `certificates`, `sessions`, `audit-events`, `siem-destinations`, `webhook-endpoints`, `settings`, `admin-role-mappings`, `api-tokens`, `dashboard`, `issues`.
- Actions: `POST /policies/{id}:evaluate` (dry-run), `POST /sessions/{id}:terminate`, `POST /rays/{id}:revoke`, `POST /certificates/{id}:renew`, `GET /audit-events:verify`.
- Time-limited access (priority L, ADR-0069): resources `access-requests` and `temporary-grants`, actions `POST /access-requests/{id}:approve`, `POST /access-requests/{id}:reject` and `POST /temporary-grants/{id}:revoke`, and the role `Access Approver`.

### 6.2 IF-2 Edge API

| Service | Methods | Notes |
| --- | --- | --- |
| `AuthService` | `StartLogin`, `CompleteLogin`, `GetSession`, `Logout` | The data plane never sees IdP secrets or tokens. |
| `AccessService` | `ListApplications`, `Authorize`, `RenewGrant`, `WatchRevocations` (server stream) | `Authorize` returns a grant or a deny with a reason category. |
| `ConfigService` | `WatchConfig` (server stream) | Full snapshot, then deltas: applications, routes, ray groups, server certificates, trust bundle, grant keys, tunnel map. |
| `TunnelRegistryService` | `ReportTunnels` (client stream) | Which ray tunnels each replica holds; ray health and load. |
| `EnrollmentService` | `Enroll`, `RenewCertificate` | Relay target for IF-4. |
| `TelemetryService` | `ReportEvents` (client stream) | Audit events and component state from the data plane and, relayed, from rays. |
| `AccessRequestService` | `ListRequestableApplications`, `CreateAccessRequest`, `ListAccessRequests`, `CancelAccessRequest` | Priority L (ADR-0069): the portal's time-limited access requests. |

The control plane opens the edge link to each data plane replica (port 8443, mutual TLS) and serves these gRPC services over it, so the RPC direction is data plane to control plane while the TCP direction is control plane to data plane. Data planes authenticate with a certificate from the internal CA carrying the SPIFFE-style identity `spiffe://zeroray/dataplane/<replica>`.

### 6.3 IF-3 Tunnel protocol

- Transport: TLS 1.3 with mutual authentication to `tunnel.<base-domain>:443`, ALPN `zeroray-tunnel/1`, then yamux multiplexing. The ray is the TLS client; the data plane opens streams.
- Stream 0 is the control stream with length-prefixed Protobuf messages: `Hello` (version, ray ID, capabilities), `ConfigUpdate` (control-plane-signed), `TrustUpdate` (control-plane-signed component CA root rotations, only to rays with the capability `trust.root-rotation`), `Health`, `Ping`/`Pong`, `Drain`, `Revoke` (a ray revocation carries its control-plane-signed form, without which a ray ends only that tunnel).
- A ray's component CA trust anchors change only through signed messages verified against a root it already holds; a relayed renewal never changes them, and enrollment keeps only pinned roots when the ray is given the token's fingerprints, so a compromised data plane alone can neither inject a root nor make a ray stop for good (NFR-SEC-03). While a root is compromised this does not hold, and rays reachable through a compromised data plane are enrolled again after the emergency rotation (contract in [ADR-0094](../adr/0094-signed-ray-trust-pinning-revocation-root-rotation.md); implemented on 1 Jan 2027 by #432, #433 and #444, threat model T12 and T13, finding F15 fixed). Rays built before ADR-0094 do not announce `trust.root-rotation`, still stop for good on an unsigned revocation and are enrolled again inside the publish window of a root rotation.
- Every data stream starts with a `StreamOpen` header: `stream_type` (`tcp` or `remote`), `application_id`, `access_grant`, `request_id`, and for `remote` the signed connection parameters. The ray answers `StreamAccept` or `StreamReject(code)`; after that the stream is raw bytes.
- Keepalive every 15 seconds; a tunnel without a pong for 45 seconds is closed. Flow control is yamux's per-stream window.
- Version negotiation: `Hello` carries supported versions; the data plane must support the current and previous protocol version so rays can be upgraded after the cluster.

### 6.4 IF-4 Enrollment API

- `POST https://tunnel.<base-domain>/enroll/v1/enroll` with `{token, csr_pem, hostname, version}` returns `{ray_id, certificate_pem, ca_bundle_pem, tunnel_endpoints}`. No client certificate is required; the token is single use and rate limited.
- `POST /enroll/v1/renew` with mutual TLS and a new CSR returns a new certificate.
- The Admin API returns with every enrollment token the fingerprints of the component CA roots that may issue its certificate. When the ray is given the token's fingerprints, it pins them and refuses a CA bundle without a pinned root, so its enrollment through a compromised data plane is no longer trust on first use; without them it still is (contract in [ADR-0094](../adr/0094-signed-ray-trust-pinning-revocation-root-rotation.md); implemented on 1 Jan 2027 by #432, #433, #435 and #436, threat model T11, finding F15 fixed).

### 6.5 IF-5 Access grant

- Compact signed token (PASETO v4.public, Ed25519). Claims: `jti`, `sid` (session), `sub` (user), `app` (application ID), `cg` (ray group), `iat`, `exp` (5 minutes), `ctx` (hash of client IP and user agent), `flags` (clipboard, file transfer), optional `dgr` (degraded grace in seconds, 0 to 300, from the control plane setting `grant_degraded_grace`, default 300; ADR-0042).
- The control plane holds the signing key and rotates it every 24 hours. Each key is valid for 48 hours (24 as the current and 24 as the previous key); verifiers receive both public keys through configuration (`api/spec/access-grant.md` section 4).
- `iat` and the revocation time `revoked_at` are ordered across control plane replicas, so the replicas' clocks are kept within 1 second of each other (NTP; `api/spec/access-grant.md` section 3, ADR-0010).
- Verifiers reject on bad signature, expiry (30 seconds skew), application not in the local allow-list, or a `jti` seen in the revocation list.
- Degraded grace (NFR-HA-02, ADR-0042): a grant past `exp + 30 s` is still accepted up to `exp + dgr + 30 s` only by a ray whose newest signed configuration was issued at or before the grant's `exp` (the control plane re-signs every configuration at least every 60 seconds), and by a data plane only while it cannot reach the control plane (`api/spec/access-grant.md` section 2.3).

### 6.6 IF-6 Portal API

- Base path `/api/portal/v1` on the portal host: `GET /login-options`, `GET /auth/start?idp=`, `GET /auth/callback`, `GET /me`, `GET /applications`, `POST /applications/{id}:launch`, `POST /logout`.
- Time-limited access (priority L, ADR-0069): `GET /requestable-applications`, `GET /access-requests`, `POST /access-requests`, `POST /access-requests/{id}:cancel`.
- Application hosts reserve the path prefix `/.zeroray/` for the authentication redirect, logout and error pages. The access-denied page keeps the requested path (`return_to`, same host only), so the waiting page of a pending decision returns to it ([ADR-0094](../adr/0094-signed-ray-trust-pinning-revocation-root-rotation.md)).
- State-changing calls require a CSRF token bound to the session.

### 6.7 IF-7 Remote session channel

- `wss://portal.<base-domain>/remote/v1/connect?application=<id>` with subprotocol `zeroray-remote.v1`. Frames are Guacamole protocol instructions as text.
- The browser may send only display size, input, clipboard and file instructions; connection parameters come from the application definition. The data plane drops instructions disabled by grant flags and closes with code 4403 on revocation, 4408 on idle timeout.

### 6.8 IF-8 Audit event schema

- Common fields: `id` (UUIDv7), `time`, `class`, `action`, `outcome`, `actor` (type, ID, name, IdP), `source` (IP, country, user agent), `target` (type, ID, name), `session_id`, `request_id`, `component`, `details`, `prev_hash`, `hash`.
- CEF mapping: `CEF:0|ZeroRay|ZeroRay|<version>|<class>.<action>|<name>|<severity>|` with `suser`, `src`, `dhost`, `outcome`, `rt`, `cs1..cs6` labels fixed in the mapping table. The structured format is `key="value"` pairs with the same field names as the JSON.

### 6.9 IF-9 Policy document and webhook

- The policy document is JSON (section 7.2). The same schema is used by the Admin API, the UI editor and the engine.
- Outbound webhook call: `POST <endpoint>` with `{decision_id, user, groups, application, context}` and an HMAC-SHA256 signature header; the response may be `200 {verdict, ttl}` or `202` for a later callback.
- Callback and push: `POST /api/webhook/v1/verdicts` on the control plane with `{decision_id | user, verdict, ttl, reason}`, authenticated by HMAC or mutual TLS. A pushed `deny` for a user revokes that user's affected grants.

### 6.10 IF-10 Recording

- `RecordingService` in the Edge API: `OpenRecording(session, application)` returns a recording ID and a wrapped per-session key; `WriteChunks` (bidirectional stream) carries sequence number, AES-256-GCM ciphertext and plaintext SHA-256, and the server acknowledges each sequence number on the same stream; `CloseRecording` carries the reason and the final chunk count.
- Recording format: Guacamole protocol dump with a timestamp instruction per frame group, split into chunks of at most 4 MB or 5 seconds, whichever comes first. The format and two sample recordings live in `api/spec/recording.md`.
- Admin API additions (IF-1): `GET /recordings`, `GET /recordings/{id}`, `POST /recordings/{id}:replay` (audited, returns a replay token), `GET /recordings/{id}/stream` (decrypted, range-capable, for the player, requires the replay token in the `Zeroray-Replay-Token` header; #125), `DELETE /recordings/{id}`, and recording mode and retention fields on applications and settings.
- Edge link establishment and data plane join (`POST /join/v1/join` on the data plane's 8443 listener, authenticated with the data plane join token of section 5.13) are part of IF-2 and IF-4.

## 7. Data model and policy semantics

All state lives in one PostgreSQL database with table ownership split by workstream, and access is decided by a three-valued policy tree where anything that is not an explicit allow is a deny.

### 7.1 Entities and table ownership

| Entity (table) | Key fields | Owner |
| --- | --- | --- |
| `identity_providers` | type, issuer, client ID, encrypted client secret, claim mapping, domains, enabled | WS2 |
| `users`, `groups`, `user_groups` | IdP, subject or external ID, display name, email, last seen | WS2 |
| `sessions` | hashed ID, user, IdP, `amr`, created, last seen, expires, context, encrypted refresh token, ended reason | WS2 |
| `admin_role_mappings`, `api_tokens`, `local_admins` | IdP group to role, hashed token, role, expiry | WS2 |
| `applications` | name, slug (display value used in the hostname), protocol, target host and port, ray group, policy, protocol options, encrypted credentials, flags, enabled | WS1 |
| `ray_groups`, `rays` | group name, ray certificate serial, version, state, last seen | WS1 |
| `enrollment_tokens`, `ca_subjects` | hashed token, kind (ray or data plane), expiry, used at; enrolled ray or replica identity and certificate state | WS11 |
| `policies`, `policy_versions` | name, kind (policy or sub-policy), current version; immutable versioned document | WS3 |
| `webhook_endpoints`, `webhook_verdicts` | URL, encrypted HMAC secret, timeout, default TTL; cached verdict per endpoint, user and digest of the request inputs (ADR-0036 amendment of 2026-12-10) | WS3 |
| `access_grants`, `revocations` | `jti`, session, application, issued, expires; revoked at, reason | WS3 |
| `access_requests`, `temporary_grants` (priority L, ADR-0069) | user, application, status, requested duration, justification, decision deadline, decision; temporary grant window, approver, revocation | WS3 |
| `certificates`, `acme_accounts`, `ca_state` | hostnames, source, chain, encrypted key, not after; issued component certificates | WS11 |
| `audit_events`, `audit_checkpoints`, `siem_destinations`, `siem_cursors` | see IF-8; destination, format, transport, cursor | WS9 |
| `settings`, `config_revisions`, `components`, `issues` | key and value; revision log; registered replicas and rays with state; open issues | WS1 (settings, revisions), WS10 (components, issues) |

Every resource has a server-assigned UUIDv7 ID; names and slugs are display values and are never used as references (ADR-0005, decision 8).

Rules: migrations are forward-only SQL files under `db/migrations/<workstream>/` with a global sequence number recorded in `db/migrations/SEQUENCE.md`. The runner rejects gaps, so a pull request takes the next free number on `main` at merge time; a workstream writes only its own tables and reads others through Go interfaces defined in `internal/contracts`, and there are no foreign keys across workstream tables (a shared UUIDv7 ID, such as `rays.id` and `ca_subjects.id`, is linked through an interface). Secret columns are encrypted with AES-256-GCM under a data key wrapped by a master key held in the PKCS#11 token (NFR-SEC-04, FR-CRT-04). The \`recordings\` table (WS9) indexes session recordings stored in object storage.

### 7.2 Policy document

A policy is a tree. Leaves are rules; inner nodes are the logical links `all` (AND), `any` (OR) and `not`; a `ref` node includes a sub-policy by ID. Identity providers, sub-policies and webhook endpoints are referenced by their UUIDv7 resource IDs; group and user values are the identifiers the identity provider issues. The example below is `api/schema/examples/policy/specification-example.json`, and `api/schema/policy.json` is the normative schema.

```json
{
  "schema": "zeroray.policy/v1",
  "timezone": "Europe/Prague",
  "root": {
    "all": [
      { "rule": "group", "idp": "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7f", "in": ["grp-ops"] },
      { "ref": "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a83", "label": "Managed browser" },
      { "any": [
        { "rule": "ip_range", "in": ["10.20.0.0/16"] },
        { "all": [
          { "rule": "country", "in": ["CZ", "DE"] },
          { "rule": "mfa", "methods": ["otp", "fido", "mfa"] }
        ] }
      ] },
      { "rule": "time_period", "days": ["mon","tue","wed","thu","fri"], "from": "07:00", "to": "19:00" },
      { "rule": "webhook", "endpoint": "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a85", "on_pending": "deny", "on_error": "deny" }
    ]
  }
}
```

### 7.3 Rule types

| Rule | Parameters | Matches when |
| --- | --- | --- |
| `user` | IdP, list of subjects | The session user is in the list. |
| `group` | IdP, list of group IDs | The user is a member of at least one listed group. |
| `browser` | list of families (chrome, firefox, edge, safari) | The parsed browser family is listed. |
| `browser_min_version` | map of family to minimum major version | The browser's major version is at least the minimum for its family. |
| `os` | list of families (windows, macos, linux, ios, android, chromeos) | The parsed OS family is listed. |
| `date_range` | from date, to date (inclusive, policy time zone) | Today is inside the range. Used for temporary access. |
| `time_period` | weekdays, from time, to time (policy time zone; may wrap midnight) | The current time is inside the window on a listed day. |
| `country` | list of ISO 3166-1 alpha-2 codes | The client IP geolocates to a listed country. Unknown location does not match. |
| `ip_range` | list of IPv4 and IPv6 CIDR ranges | The client IP is inside a range. |
| `mfa` | accepted `amr` or `acr` values | The session's authentication carries one of the values. |
| `webhook` | endpoint, `on_pending`, `on_error` | The external system's cached or fresh verdict is allow. |
| `temporary_access` (priority L) | optional `max_hours` (default 8, at most 720) | The user holds an approved, unexpired, unrevoked temporary grant for the application (ADR-0069). The rule also makes the application requestable for users whose identity the rest of the policy admits. |

Browser and OS are derived from User-Agent and Client Hints, which a user can forge; the admin UI labels these rules as hygiene signals, not as proof of device state.

### 7.4 Evaluation

1. Each node evaluates to `true`, `false` or `pending`. `all` is false if any child is false, else pending if any child is pending, else true. `any` is true if any child is true, else pending if any is pending, else false. `not` inverts true and false and keeps pending.
2. The decision is **allow** only if the root is `true`. `false` is deny. `pending` is deny with reason `pending`, and the user sees a waiting page that retries until the webhook answers or times out (default 10 seconds).
3. Evaluation short-circuits, cheap rules first; webhook rules are evaluated last, and only if the result still depends on them.
4. A webhook rule with a cached verdict for the same endpoint, user and request inputs uses it; a verdict with `ttl: 0` answers one decision only (ADR-0036 amendment of 2026-12-10). Without one it starts the call and returns `pending`, or the `on_pending` value if set to `allow`. Errors and timeouts yield `on_error` (default deny).
5. An application with no policy, a disabled policy, a missing sub-policy or a reference cycle is denied. Cycles and depth above 8 are rejected when the policy is saved.
6. Every decision produces a trace (node path and outcome) stored with the audit entry; the same trace powers the dry-run in the admin UI.

### 7.5 Continuous evaluation

- Grants last 5 minutes (less when a grant depends on a temporary grant that ends earlier, priority L, `api/spec/access-grant.md` section 2.3); the data plane never renews a grant before its `renew_after`; `RenewGrant` re-evaluates the full policy with fresh context, so time windows, IP changes and group changes take effect within that interval at the latest.
- Events that revoke immediately through `WatchRevocations` (target under 10 seconds, FR-POL-07): session logout or termination, policy or application change, user or group change detected at token refresh, pushed webhook deny, ray revocation, and the expiry or revocation of a temporary grant (priority L, FR-POL-10).
- A change of client IP or user agent hash within a session forces immediate re-authorization.

## 8. Security model

The design assumes the internet-facing data plane is the component most likely to be compromised, and limits what an attacker gains there: no long-lived secrets, no ability to mint access, no path into the internal network without a control-plane-signed grant.

### 8.1 Trust boundaries

| Component | Trusted for | Holds | If compromised |
| --- | --- | --- | --- |
| Control plane | Identity, decisions, signing | IdP secrets, grant signing key, CA key, target credentials, audit log | Full compromise. Mitigated by management-network isolation, no internet exposure, minimal ingress, role separation, audit chain checkpoints exported to SIEM. |
| Data plane | Enforcing decisions, transporting bytes | Server TLS keys, its own client certificate, short-lived cached sessions and grants | Attacker can read and alter traffic of active sessions and replay live grants until expiry (5 minutes), or, if it also withholds configuration and revocations from the ray, until expiry plus the degraded grace (`exp + dgr + 30 s`, at most 10.5 minutes after issue; ADR-0042). Behind an honest data plane and a running control plane, grace ends within about 60 seconds of `exp`. Cannot mint grants, reach other applications, or read IdP secrets or stored target credentials (sealed to rays, ADR-0003). |
| Ray | Reaching its group's targets | Its client certificate, its credential key for sealed target credentials, the target allow-list | Attacker gains the network position of that ray host. Mitigated by per-application micro-perimeters (small groups), revocation, least-privilege firewalling of the ray host. |
| Browser | Nothing | Session cookie | Session theft. Mitigated by context binding, idle timeout, continuous evaluation, host-only cookies. |

### 8.2 Cryptography and transport

- TLS 1.3 everywhere; TLS 1.2 with AEAD suites only toward legacy targets. Server side uses the Go standard library TLS stack only.
- Component identity: X.509 client certificates from the internal CA, ECDSA P-256, 30 days for rays and 7 days for cluster components, automatic rotation.
- Access grants: Ed25519 signatures, 24-hour key rotation, two keys valid at a time.
- Secrets at rest: AES-256-GCM envelope encryption; the master key, all CA keys and the grant signing key live in a PKCS#11 token (SoftHSM2 first, hardware HSM later; section 5.14). Session recordings are encrypted per session and integrity-anchored in the audit chain.
- Session IDs and API tokens: 256 bits from the OS random source, stored as SHA-256 hashes.

### 8.3 Web security

- Each application has its own origin; ZeroRay cookies are host-only and stripped before requests reach targets, so one published application cannot read another's session.
- Portal and admin UI ship a strict Content Security Policy (no inline script), `X-Frame-Options: DENY`, HSTS with preload-ready settings, and CSRF tokens on every state-changing call.
- OIDC uses authorization code flow with PKCE, `state` and `nonce`; redirect URIs are exact-match. Open redirects are prevented by allowing return URLs only for configured application hostnames.
- Rate limits on login start, callback, enrollment and authorization per client IP and per user; lockout events are audited. Authorization is also limited per session; the per-user limit is shared by all sessions of the user. Limits are kept per replica (control plane and data plane alike), so the effective limit grows with the number of replicas.
- Request smuggling defenses: one HTTP parser (Go standard library) and normalized hop-by-hop headers. The data plane rejects requests with conflicting or malformed `Content-Length` values, any `Transfer-Encoding` other than a single `chunked` on HTTP/1.1 (the parser ignores `Transfer-Encoding` on HTTP/1.0 requests and answers some unsupported codings with `501`), and malformed header field names such as a space before the colon, before any byte reaches a target. A request with both `Transfer-Encoding: chunked` and a valid `Content-Length` is accepted: chunked framing wins and `Content-Length` is discarded. The parser drops that field before the handler runs, so the data plane cannot detect the case and keeps the connection open afterwards, although RFC 9112 section 6.1 says a server that accepts such a message MUST close the connection. Every request reaches the target with one framing newly written by the proxy, never the client's bytes. A proxy in front of the data plane (ADR-0059) must reject or normalize requests that carry both fields (ADR-0088).

### 8.4 Threats and required mitigations

| Threat | Mitigation | Verified by |
| --- | --- | --- |
| Stolen session cookie replayed from another device | Context hash in grants, re-authorization on IP or user agent change, idle timeout | WS13 security test |
| Compromised data plane opens streams to arbitrary targets | Ray verifies grant signature and application binding; allow-list from signed configuration | WS5 unit and e2e test |
| Rogue ray joins a group | Single-use enrollment token, certificate bound to ray ID and group, revocation list | WS11 e2e test |
| Compromised data plane hands a newly enrolling ray a rogue CA bundle | CA fingerprints returned with the enrollment token and pinned by a ray that is given them ([ADR-0094](../adr/0094-signed-ray-trust-pinning-revocation-root-rotation.md)) | WS5 unit test, WS11 test |
| Compromised data plane forces rays to re-enroll with a forged revocation | Ray revocation carried as a control-plane-signed message; an unsigned revocation ends only that data plane's tunnel ([ADR-0094](../adr/0094-signed-ray-trust-pinning-revocation-root-rotation.md)) | WS5 unit test |
| Compromised data plane injects a component CA root into a ray, or a root rotation cuts rays off | Root rotations reach rays only as control-plane-signed messages verified against a root the ray already holds; retirement prunes every root not listed ([ADR-0094](../adr/0094-signed-ray-trust-pinning-revocation-root-rotation.md)) | WS5 unit test, WS11 rotation test |
| Rogue data plane joins with a stolen join token | Join only on connections the control plane dials to configured targets (ADR-0003 decision 3), token expiry and deletion, audit of every join, per-replica revocation; a data plane cannot read stored target credentials | WS11 e2e test |
| Server-side request forgery through application definitions | Targets are dialed only by rays, never by the control or data plane; target changes are audited and limited to System Administrators | WS1 API test |
| Privilege escalation between admin roles | Permission checks in one middleware driven by a declarative role matrix; test for every endpoint and role | WS1 contract test |
| Audit log tampering by a database administrator | Hash chain, periodic checkpoints signed and exported to SIEM, verification endpoint | WS9 test |
| Clipboard or file exfiltration from remote sessions | Flags enforced in the data plane and again in the ray's protocol gateway parameters | WS6 e2e test |
| Policy bypass through webhook outage | `on_error` and `on_pending` default to deny; outage raises a dashboard issue | WS3 test |
| Supply chain | Pinned dependencies, SBOM per image, signed images, distroless base, non-root containers, read-only root filesystem | WS12 CI checks |

WS13 runs a structured threat-model review (STRIDE per contract) at the end of phase 2 and a penetration-style test pass in phase 3.

## 9. Technology stack and repository layout

One monorepo at github.com/zerorayhq/zeroray holds three Go binaries, two React applications, the contracts and the deployment artifacts. The owner confirmed the stack on 23 Nov 2026.

| Concern | Choice | Reason |
| --- | --- | --- |
| Backend language | Go (current stable release) | Static binaries, strong TLS and HTTP standard library, first-class Kubernetes ecosystem, small ray image. |
| Internal RPC | gRPC with Protobuf, linted and generated with `buf` | Typed streaming contracts between planes. |
| REST APIs | OpenAPI 3.1 as source, server stubs with `oapi-codegen`, TypeScript clients with `openapi-typescript` | UI and backend agents work against the same generated types. |
| Database | PostgreSQL 16 or higher; `sqlc` for queries, plain SQL migrations | One state store; `LISTEN/NOTIFY` replaces a separate message bus. |
| Tunnel multiplexing | `hashicorp/yamux` over mutual TLS | Small, proven, lets the server open streams toward the client. |
| Remote protocols | Apache Guacamole `guacd` and `guacamole-common-js` (Apache 2.0) | Mature RDP, VNC, SSH and telnet rendering in the browser without writing protocol stacks. |
| Grant tokens | PASETO v4.public | No algorithm negotiation, fixed modern primitives. |
| ACME | `go-acme/lego` library | Supports Let's Encrypt, self-hosted servers and DNS providers. |
| Frontend | React, TypeScript, Vite, TanStack Query, one shared component package | Common base for admin UI and portal. |
| Packaging | Helm chart for the cluster; OCI image and Compose file for the ray | Matches the K3s and Docker requirements. |
| Tests | Go test, Testcontainers, k3d for end-to-end, Playwright for browsers | Runs locally and in CI without external services. |
| CI | GitHub Actions: lint, unit, contract, e2e on k3d, image build, SBOM, signing | Gate for every merge. |

**Added by owner decisions on 23 Nov 2026**

- **Private ACME CA:** step-ca, unmodified upstream, deployed by the charts in the management cluster with a PKCS#11 key backend (ADR-0056).
- **Key protection:** PKCS#11 through SoftHSM2 at first, hardware HSM later. The control plane binary therefore builds with cgo and a PKCS#11 binding; the data plane and ray stay pure Go.
- **Public certificates:** Let's Encrypt with DNS-01 through the DNS providers of `go-acme/lego`.
- **Recording store:** S3-compatible object storage; MinIO in development and demo.
- **PostgreSQL high availability:** CloudNativePG operator, three instances.
- **Languages:** catalogs in every shipped language (FR-UI-01) for both web applications and the help content; a CI check fails on a key missing in any language.

**Added by owner decision on 4 Dec 2026**

- **OpenTofu provider:** a separate repository, `zerorayhq/terraform-provider-zeroray`, because the OpenTofu and Terraform registries require one repository per provider named `terraform-provider-<name>`. Go with `terraform-plugin-framework` and `terraform-plugin-go` (MPL-2.0, the licence exception of ADR-0070); it talks to ZeroRay only over the Admin API (FR-ADM-06, FR-ADM-07).
- **Monitoring with the Prometheus Operator and Grafana:** optional `ServiceMonitor`, `PodMonitor` and `PrometheusRule` resources and Grafana dashboard ConfigMaps in the charts (FR-MON-04).

**Added by owner decision on 19 Dec 2026**

- **Kubernetes operator and Ingress adapter:** a fourth Go binary, `cmd/operator`, in the main module, built with `sigs.k8s.io/controller-runtime` (Apache-2.0) and the generated Admin API client; it imports no server package and talks to ZeroRay only over the Admin API. Its CRDs (`zeroray.io/v1alpha1`) are generated from `admin.yaml` into `api/crd/` by `internal/contracts/crdgen` (`make generate`), and it ships as its own chart, `deploy/helm/zeroray-operator`, which the `zeroray` chart includes behind `operator.enabled` (off by default, also in the single-node installer) (FR-ADM-08, FR-ADM-09, ADR-0085).

```text
zeroray/
  api/                 contracts: proto/, openapi/, schema/, spec/, crd/ (generated)   (frozen after phase 0)
  cmd/
    controlplane/      main package
    dataplane/
    ray/
    operator/          Kubernetes operator and Ingress adapter (ADR-0085)
  internal/
    contracts/         Go interfaces shared between workstreams; crdgen/ (CRD generator)
    platform/          config, logging, metrics, mTLS, crypto, errors
    controlplane/      core/, identity/, policy/, pki/, audit/, observability/
    dataplane/         edge/, httpproxy/, remote/, tunnelserver/
    ray/         agent/, tunnelclient/, remote/
    policy/            pure evaluation library
    operator/          reconcilers of the operator and the Ingress adapter
  web/
    ui-kit/            shared components and API clients
    admin/
    portal/
    remote-client/
  db/migrations/       per-workstream folders plus SEQUENCE.md
  deploy/
    helm/zeroray/
    helm/zeroray-operator/
    ray/         Dockerfile, compose.yaml
    zabbix/            template
  test/
    e2e/               k3d scenarios, Playwright
    fixtures/          Keycloak realm, sample targets
  docs/                operator guide, admin help (Markdown), ADRs
  .claude/agents/      agent definitions (section 12)
```

**Environments**

| Environment | Runs on | Content |
| --- | --- | --- |
| Local development | Remote Linux VM (Ubuntu 24.04, amd64, Docker) on the owner's private server; a Mac with Apple `container` is an optional alternative | `make dev` starts PostgreSQL, Keycloak with a seeded realm, the three ZeroRay binaries and four sample targets (web application, SSH server, xrdp, VNC server) as plain OCI containers, without Kubernetes. |
| Integration and end-to-end | Ubuntu VMs with K3s on the owner's private server; k3d in CI | Split topology on two K3s clusters (management and DMZ) installed from the real charts, with step-ca, SoftHSM2 and object storage; full end-to-end and failover suites. |
| Demo | Single-node K3s VM | The chart's `demo` profile: ZeroRay, bundled Keycloak with a second factor enforced in the realm (security key by default, TOTP as the alternative), step-ca with SoftHSM2, MinIO, sample targets with certificates from step-ca, and seeded policies. |

All scripts call the container runtime through one variable (`CONTAINER_CLI`, values `container` or `docker`) and use no Compose-only features for local development. The remote VM is the reference development environment: agents and developers work on it over SSH, and it is what the acceptance criteria are measured on. To keep the optional Mac path working, every image is built for `linux/amd64` and `linux/arm64`; amd64 stays the supported production platform for rays.

## 10. Implementation plan: workstreams

The work is split into 14 workstreams. WS0 runs first and alone; WS1 to WS12 then run in parallel against the frozen contracts, each inside its own directories; WS13 runs alongside from the first milestone. Until a dependency is delivered, a workstream builds against the fakes that WS0 generates from the contracts.

| WS | Name | Owns (paths) | Provides | Needs |
| --- | --- | --- | --- | --- |
| WS0 | Foundation and contracts | `api/` (including the generated CRDs in `api/crd/`), `internal/contracts/` (including the CRD generator `internal/contracts/crdgen/`), `internal/platform/`, `Makefile`, CI, `test/fixtures/` | All IF contracts, generated code and fakes, CRDs generated from IF-1, dev environment | none |
| WS1 | Control plane core and Admin API | `cmd/controlplane/`, `internal/controlplane/core/`, `cmd/operator/`, `internal/operator/`; the external repository `zerorayhq/terraform-provider-zeroray` | IF-1, IF-2 server, config distribution, RBAC, OpenTofu provider, Kubernetes operator and Ingress adapter | WS0 |
| WS2 | Identity and sessions | `internal/controlplane/identity/` | `AuthService`, session store, admin login | WS0 |
| WS3 | Policy engine | `internal/policy/`, `internal/controlplane/policy/` | `AccessService`, IF-5, IF-9, webhook worker | WS0 |
| WS4 | Data plane edge and HTTP proxy | `cmd/dataplane/`, `internal/dataplane/edge/`, `httpproxy/` | IF-6 server, PEP, HTTP publishing | WS0 |
| WS5 | Tunnel and ray | `cmd/ray/`, `internal/dataplane/tunnelserver/`, `internal/ray/agent/`, `tunnelclient/` | IF-3 both ends, ray groups, balancing | WS0 |
| WS6 | Remote access gateway | `internal/dataplane/remote/`, `internal/ray/remote/`, `web/remote-client/` | IF-7, RDP/VNC/SSH/telnet | WS0 |
| WS7 | Admin UI | `web/admin/`, `web/ui-kit/` | Admin web application, online help shell | WS0 |
| WS8 | Portal | `web/portal/` | Login, launcher, remote client shell | WS0 |
| WS9 | Audit and SIEM export | `internal/controlplane/audit/` | Audit store, chain verification, syslog export | WS0 |
| WS10 | Observability | `internal/controlplane/observability/`, `internal/platform/metrics/`, `deploy/zabbix/`, `deploy/grafana/` | Metrics, health, dashboard data, Zabbix template, Grafana dashboards and alert rules | WS0 |
| WS11 | PKI and certificates | `internal/controlplane/pki/` | Internal CA, IF-4, server certificates, ACME | WS0 |
| WS12 | Deployment and packaging | `deploy/` (including the operator chart `deploy/helm/zeroray-operator/`) | Helm chart, ray image, HA setup, supply-chain checks, monitoring resources in the chart, operator chart and image | WS0 |
| WS13 | Quality, security and documentation | `test/e2e/`, `docs/` | End-to-end suite, security review, operator and admin guides, release gate checks | WS0 |

Feature tour scenarios are shared: `test/e2e/tour/catalogue/` and `test/e2e/tour/scenarios/` may be changed by any workstream, and the workstream that owns a feature writes its catalogue entry and scenario there. WS13 owns the rest of `test/e2e/tour/` (the framework, the catalogue schema and the `tour-coverage` check) and reviews scenario changes.

The "Needs" column lists hard dependencies only. Integration between parallel workstreams happens at the milestones in section 11.

### WS0 Foundation and contracts

**Scope:** repository scaffold, build and CI, all ten contracts as files, generated servers, clients and fakes, shared platform library (configuration, logging, metrics registry, mTLS helpers, envelope crypto, error model), baseline migrations runner, local dev environment.

**Acceptance criteria**

- `make generate lint test` passes on a clean checkout and in CI.
- Every contract IF-1 to IF-10 exists in `api/`, passes its linter (`buf lint`, OpenAPI and JSON Schema validation) and has at least one example or test vector.
- For every gRPC service and REST API a generated in-memory fake exists that other workstreams can start in tests.
- `make dev` brings up PostgreSQL, Keycloak with a seeded realm (3 users, 3 groups, a second factor required: security key by default, TOTP as the alternative) and four sample targets in under 5 minutes on the remote Linux development VM with Docker.
- Three skeleton binaries start, expose `/healthz` and `/metrics`, and log JSON.
- `CONTRACTS.md` documents the change process from section 12.
- Milestone v1.0 (ADR-0085): `make generate` writes the CRD manifests of `zeroray.io/v1alpha1` to `api/crd/` and their Go types from `admin.yaml` with `internal/contracts/crdgen`, golden tests cover the conversion rules, `make check-generated` fails when they are stale, and the coverage test of `api/crd/coverage.yaml` fails on a mutable Admin API resource that has neither a kind nor an exclusion with a reason (FR-ADM-08).

### WS1 Control plane core and Admin API

**Scope:** Admin API server with all non-identity, non-policy resources (applications, ray groups, settings), RBAC middleware with the declarative role matrix, optimistic concurrency, configuration revisions and the `WatchConfig` stream, component registry endpoints, leader-safe job runner. Hosts the services implemented by WS2, WS3, WS9, WS10 and WS11 through `internal/contracts` interfaces. Also owns the OpenTofu provider in the external repository `zerorayhq/terraform-provider-zeroray` (ADR-0070), which uses only the public Admin API with API tokens and imports no Go package from this repository. Owns the Kubernetes operator and its Ingress adapter (`cmd/operator/`, `internal/operator/`, ADR-0085), which use only Admin API v1 through the generated client and import no server package.

**Acceptance criteria**

- The Admin API conforms to `admin.yaml` (contract test over every operation).
- For each endpoint and each of the three roles, a test proves allow or deny exactly as the role matrix in section 5.9 states.
- A change to an application reaches a connected fake data plane through `WatchConfig` within 2 seconds, with a higher revision.
- Two control plane replicas run concurrently without duplicate job execution (advisory-lock test).
- Every mutating request writes its audit event in the same transaction (FR-AUD-02), verified by a failure-injection test.
- Priority L (ADR-0069, outside gates M1 to M3): the role matrix includes Access Approver with exactly the permissions of section 5.9, the access request and temporary grant areas of WS3 are served, and `AccessRequestService` is registered on the edge link (FR-ADM-05).
- Release v0.1.0 (ADR-0070): the OpenTofu provider has a resource and a data source for every mutable Admin API resource, imports existing objects, sends `If-Match` on every update and delete and fails on `412`, and never reads back or stores a secret value (FR-ADM-06); its acceptance tests pass against a k3d installation of the release candidate, and the release is signed and published to the OpenTofu and Terraform registries (FR-ADM-07). A check in the provider repository fails when `admin.yaml` of the supported ZeroRay version has a mutable resource without a provider resource.
- Milestone v1.0 (ADR-0085): the operator reconciles `Application`, `AccessPolicy`, `ClusterAccessPolicy` and `RayGroup` (with in-cluster rays and automatic enrollment) through Admin API v1 as ADR-0085 decisions 3, 6 and 7 state, tested against the IF-1 fake and envtest; on k3d it creates, corrects drift on and deletes those resources, refuses every ownership guard case, and leaves nothing behind (FR-ADM-08). The Ingress adapter maps an Ingress as ADR-0085 decision 11 states and rejects every guard case with an Event and nothing created (FR-ADM-09).

### WS2 Identity and sessions

**Scope:** OIDC integration for Entra ID and Keycloak, multi-IdP and home realm discovery, group resolution including Entra overage, shadow users and groups, session lifecycle, claim refresh, MFA claim capture, admin login, IdP group to role mapping, API tokens, break-glass account.

**Acceptance criteria**

- Login, refresh and logout pass end to end against Keycloak 26.1 in the dev environment and against a recorded Entra ID fixture; a manual test protocol against a real Entra tenant is documented.
- Two identity providers active at once: users of each can log in, and identical subjects from different IdPs are different users.
- Idle and absolute timeouts end sessions within 30 seconds of the limit; a failed refresh ends the session and emits a revocation.
- A user removed from a group in Keycloak loses group membership in ZeroRay within one refresh interval.
- No IdP secret, token or refresh token appears in logs or in any Edge API response (automated log scan in tests).
- Priority L (ADR-0069, outside gates M1 to M3): IdP group mappings and API tokens can carry the Access Approver role, an admin session principal is identified by its user ID, and every user record carries the person identifier of section 5.2, so that a portal login and an admin login of the same person through Entra ID (pairwise `sub`) or through Keycloak with a pairwise subject mapper and `person_id_claim` set yield the same identifier; a login without the claim succeeds with no identifier, and an Entra ID provider without the `profile` scope cannot be saved (FR-ADM-05).

### WS3 Policy engine

**Scope:** policy schema and validation, pure evaluation library with three-valued logic and traces, all eleven rule types, context enrichment (user agent parsing, GeoIP lookup, time zones), sub-policy resolution, PDP service (`ListApplications`, `Authorize`, `RenewGrant`), grant signing and key rotation, revocation stream, webhook worker and verdict API, dry-run endpoint.

**Acceptance criteria**

- A table-driven test suite of at least 200 cases covers every rule type, every logical operator and the pending semantics of section 7.4; the library has no I/O imports.
- Property test: evaluation result is independent of child order in `all` and `any`.
- Grant test vectors in `api/spec/access-grant.md` verify in Go; expired, wrong-application and wrong-key grants are rejected.
- Policy change revokes affected grants on a fake data plane within 10 seconds (FR-POL-07).
- Webhook: allow, deny, 202 with callback, timeout and pushed deny are each covered against a mock external system; defaults deny on error.
- p95 policy evaluation time under 10 ms for a 50-node policy on the reference machine (NFR-PERF-03).
- Priority L (ADR-0069, outside gates M1 to M3): the engine passes `api/spec/testdata/policy-evaluation-temporary-access.json`; requests, approvals and temporary grants follow ADR-0069, including the self-decision rule by user record, person identifier and same-provider email or username, no requests or decisions for users without a person identifier, decisions refused after the decision deadline, and approval refused for an application that is no longer requestable; dependent access grants are serialised against revocation and expiry so that none escapes revocation, and their expiry (whole seconds) never passes the temporary grant's end, with `renew_after` equal to the expiry when it is capped; a revoked or expired temporary grant ends the dependent streams on a fake data plane within 10 seconds (FR-POL-08 to FR-POL-10, FR-ADM-05, FR-AUD-05).

### WS4 Data plane edge and HTTP proxy

**Scope:** TLS listener with SNI routing and hot certificate reload, PROXY protocol, Portal API, session cookie handling and cross-host authentication redirect, PEP with grant caching and renewal, HTTP reverse proxy with WebSocket and SSE, identity header injection, degraded mode, peer relay between replicas, rate limiting.

**Acceptance criteria**

- Against fake control plane and fake tunnel: an allowed user reaches a sample web application through its hostname; a denied user receives the access-denied page and no byte reaches the tunnel.
- WebSocket, SSE, chunked upload of 1 GB and HTTP/2 from the browser work through the proxy.
- ZeroRay cookies never reach the target; target cookies never leak across application hostnames (test with two applications).
- A revocation closes all streams of the session within 2 seconds of receipt.
- With the control plane stopped, established sessions keep working for 5 minutes (with `grant_degraded_grace` above 0, section 6.5) and new logins fail closed (NFR-HA-02).
- With two replicas and the tunnel on only one, requests arriving at the other succeed through the peer relay.
- Added latency p95 under 20 ms at 500 concurrent sessions in the load test (NFR-PERF-02).
- Priority L (ADR-0069, outside gates M1 to M3): the Portal API access request endpoints conform to `portal.yaml` against the fake Edge API, including the refusal mappings in the documented order and Edge API `FAILED_PRECONDITION` on cancel as 409 `request_not_pending`; the PEP never renews a grant before its `renew_after` (FR-POL-09, FR-POL-10).

### WS5 Tunnel and ray

**Scope:** tunnel server in the data plane and tunnel client in the ray, control stream, stream open with grant verification, target allow-list, ray groups with least-load balancing and failover, health reporting and target probes, reconnect and drain, version negotiation, tunnel registry reporting.

**Acceptance criteria**

- A ray behind NAT with outbound 443 only serves a TCP echo target through the tunnel; no listening socket exists on the ray other than loopback.
- Streams without a grant, with an expired grant or for an application outside the allow-list are rejected by the ray, also when the data plane is replaced by a malicious test double (NFR-SEC-03).
- In a group of three rays, killing one moves new streams to the others within 5 seconds (FR-CON-03); load spreads within 20 percent of even.
- A revoked ray is disconnected within 10 seconds and cannot reconnect (FR-CON-05).
- 1,000 concurrent streams over one tunnel run for 10 minutes without a stall or leak; throughput of a single stream is at least 500 Mbit/s on loopback.
- A ray one protocol version behind still connects.

### WS6 Remote access gateway

**Scope:** `guacd` packaging in the ray image, handshake driven by signed parameters, WebSocket bridge and instruction filter in the data plane, `@zeroray/remote-client` package, credential injection and prompt, SSH host key pinning, clipboard and file-transfer controls, reconnect behavior.

**Acceptance criteria**

- RDP (xrdp and a Windows fixture where available), VNC, SSH and telnet sample targets open in Chrome, Firefox, Edge and WebKit in Playwright, with keyboard input and display verified.
- With clipboard or file transfer disabled, a modified client that sends those instructions gets them dropped, verified at the target.
- The browser cannot influence target host, port or credentials (negative test with a forged handshake).
- Stored credentials never reach the browser or the data plane logs.
- Session ends within 2 seconds of revocation with a clear message in the client. Recording (IF-10): a recorded session of each protocol replays in the player with correct timing; in mode required, blocking the recording path prevents session start and ends a running session within 10 seconds (FR-REC-01).

### WS7 Admin UI

**Scope:** shared UI kit and generated API client, all admin areas from section 5.8, policy tree editor with dry-run and trace display, role-aware navigation, context help panel, audit log search, dashboard views.

**Acceptance criteria**

- Every Admin API resource can be created, read, changed and deleted from the UI; Playwright covers each area against the fake Admin API.
- The policy editor round-trips every example policy in `api/schema` without loss and blocks invalid trees before save.
- Controls a role may not use are absent, and direct navigation to them shows a permission page (tested for all three roles).
- Concurrent edit conflict (`412`) is shown with a reload-and-merge prompt.
- Accessibility: keyboard reachable, WCAG 2.1 AA contrast, automated axe checks pass. Every page has help content in every shipped language, and the build fails on a UI string missing in any language (FR-UI-01). Auditors and System Administrators can search and replay recordings; a Policy Administrator cannot (FR-REC-04).
- Priority L (ADR-0069, outside gates M1 to M3): access requests can be approved, rejected and temporary grants revoked from the UI, with a pending badge; an Access Approver sees only those pages; the policy editor supports the `temporary_access` rule (FR-ADM-05, FR-POL-08).

### WS8 Portal

**Scope:** login page with identity provider selection, callback handling states, application launcher, remote session shell embedding the remote client, session panel, logout, waiting page for pending decisions, error and denied pages, i18n catalog.

**Acceptance criteria**

- Playwright flows against the fake Portal API: login with one and with two identity providers, launch web and remote applications, denied page, pending page that resolves, logout.
- Works in the four supported browsers at 360 px width and above.
- Strict CSP with no inline script passes; no third-party network request is made.
- All visible strings come from the catalog, which is complete in every shipped language (FR-UI-01). A recorded session shows the notice before start and an indicator throughout (FR-REC-02).
- Priority L (ADR-0069, outside gates M1 to M3): users can request access, follow and cancel their requests, and see when temporary access ends (FR-POL-09).

### WS9 Audit and SIEM export

**Scope:** audit store and hash chain, emit library used by all components, checkpointing and retention, verification job and endpoint, query API for the UI, syslog exporter with CEF and structured formats, destination management, delivery cursors and retry.

**Acceptance criteria**

- Every event class in IF-8 validates against the schema; an unknown field fails the build.
- Modifying or deleting any stored event makes verification fail and names the first broken entry; the application database role cannot `UPDATE` or `DELETE` the table.
- CEF output parses with a reference CEF parser; structured output is ingested by a Splunk-compatible syslog fixture with fields extracted.
- With the destination down for 10 minutes, no event is lost and order is kept after recovery.
- 1,000 events per second sustained for 10 minutes without backlog growth. Recording store: chunks are written to object storage encrypted, the chunk-hash list is anchored in the audit chain, a modified chunk is detected on replay, retention deletes expired recordings with an audit entry, and every replay is audited (FR-REC-03, FR-REC-04).
- Priority L (ADR-0069, outside gates M1 to M3): the access request and temporary grant events render in CEF and key-value format as their vectors state (FR-AUD-05).

### WS10 Observability

**Scope:** metrics conventions and registry, health and readiness semantics, request ID propagation, component registry and issue detection (ray down, certificate expiring, webhook failing, SIEM backlog, revision drift), dashboard data API, Zabbix template, Grafana dashboards (overview, security and access) and alert rules.

**Acceptance criteria**

- All three binaries expose the metrics listed in `observability.md`; a test fails on an undocumented or missing metric.
- The Zabbix template imports into Zabbix 7.0 LTS and discovers data planes and rays in the dev environment.
- Each issue type is raised within 60 seconds of its fault being injected and clears after recovery.
- One request ID is visible in the logs of data plane, control plane and ray for a single user request.
- Release v0.1.0: `deploy/grafana/` holds the overview and the security-and-access dashboards and the alert rules; every query uses only metrics documented in `observability.md` (missing metrics are added through a contract change), passes `promtool` checks, and shows data on the k3d installation after one allowed and one denied access (FR-MON-05).

### WS11 PKI and certificates

**Scope:** internal CA lifecycle, component and ray certificate issuance and rotation, enrollment tokens and IF-4, revocation list distribution, server certificate sources (self-signed, Kubernetes secret, upload, ACME), renewal jobs, envelope encryption key management.

**Acceptance criteria**

- Enrollment succeeds once per token; reuse, expiry and wrong group are rejected and audited.
- Ray and component certificates rotate automatically without dropping established streams.
- ACME issuance and renewal pass against Pebble (self-hosted test ACME server) for HTTP-01 and TLS-ALPN-01; an uploaded chain with a mismatched key is rejected.
- A certificate change reaches all data plane replicas and is served on new connections within 30 seconds, without restart.
- Certificates expiring in under 14 days raise a dashboard issue.
- Master key rotation re-wraps data keys without downtime. No CA, master or grant private key exists outside the PKCS#11 token (checked by a test that scans the database, secrets and process memory dumps of a test run); switching the PKCS#11 module by configuration is tested with a second software token. A wildcard certificate for the base domain is obtained and renewed with DNS-01 against Pebble with a mock DNS provider, and a manual protocol covers real Let's Encrypt (FR-CRT-02). Sample targets obtain certificates from step-ca over ACME and rays verify them against the private root (FR-CRT-03). Data plane join works once per token.

### WS12 Deployment and packaging

**Scope:** Helm chart (namespaces, NetworkPolicies, PodDisruptionBudgets, anti-affinity, probes, resource defaults, PostgreSQL either bundled through an operator or external), ray image with `guacd` and Compose file, image hardening, SBOM and signing, upgrade and rollback procedure, backup and restore of database and keys, optional monitoring resources (`ServiceMonitor`, `PodMonitor`, `PrometheusRule`, Grafana dashboard ConfigMaps built from `deploy/grafana/`), the operator chart `deploy/helm/zeroray-operator` and the operator image (ADR-0085).

**Acceptance criteria**

- `helm install` on a fresh 3-node K3s cluster on Ubuntu 22.04 and 24.04 gives a working system with one documented values file.
- NetworkPolicies allow only the flows in section 4.1; a test pod in the data plane namespace cannot reach PostgreSQL.
- Killing one data plane pod under load loses only its own connections; killing the control plane pod does not interrupt running sessions (NFR-HA-01, NFR-HA-02).
- Rolling upgrade from the previous release tag passes with zero failed new requests in the load test.
- All containers run as non-root with read-only root filesystem; images are signed and carry an SBOM; the vulnerability scan has no CRITICAL or HIGH finding with a fix available (ADR-0078).
- Backup and restore drill is scripted and passes in CI. The demo profile installs on a single-node K3s VM with one command and ends with a working MFA login through the bundled Keycloak and one reachable application per protocol. All images are published for amd64 and arm64. The split topology installs on two K3s clusters from the two charts, and a network test proves that no connection can be opened from the DMZ cluster into the management cluster (NFR-OPS-03, NFR-SEC-05). step-ca with SoftHSM2, CloudNativePG with three instances and the object store are installed by the charts; killing the PostgreSQL primary causes no failed login after 30 seconds (NFR-HA-03).
- Release v0.1.0: each monitoring resource of FR-MON-04 has its own switch, off by default, and renders only when enabled; the dashboards and rules in the charts are identical to `deploy/grafana/` (checked by a test). On k3d with the Prometheus Operator and Grafana installed, every component's target is up, the rules are loaded and both dashboards are provisioned without manual steps (FR-MON-04).
- Milestone v1.0 (ADR-0085): the operator chart installs the CRDs (kept on uninstall, `crds.install: false` to skip), RBAC limited to the watched namespaces, two replicas with leader election and, on request, the Ingress class; it fails to render without an instance name and appends the `kube-system` namespace UID by default. The `zeroray` chart includes it behind `operator.enabled` (off by default, and off by default in the single-node installer with a switch to turn it on). The operator image is built, scanned and signed like the other release images, and the k3d job of ADR-0085 decision 12 runs in CI (FR-ADM-08, FR-ADM-09).

### WS13 Quality, security and documentation

**Scope:** end-to-end test harness on k3d, requirement traceability, load tests, fault injection, threat-model review, security test pass, operator guide, administrator guide, admin help content, release checklist.

**Acceptance criteria**

- A traceability report maps every M and V1 requirement ID to at least one passing automated test (NFR-QA-01).
- End-to-end scenarios cover flows A, B and C of section 4 on the real components, in four browsers.
- Load test at the NFR-PERF-01 sizing passes and its report is stored with the release.
- In that load test, measured from the control plane's histograms, the policy evaluation phase stays under 10 ms at p95 (NFR-PERF-03) and the whole policy decision under 50 ms at p95 (NFR-PERF-04).
- Every threat in section 8.4 has a test or a documented manual procedure; all high findings of the security pass are fixed or accepted in writing by the owner.
- Operator guide covers install, upgrade, backup, ray rollout, certificate setup, IdP setup for Entra ID and Keycloak, SIEM and monitoring integration.
- The feature tour (ADR-0061) runs against any installation: WS13 owns its framework, catalogue schema and the `tour-coverage` CI check, and reviews the scenarios that other workstreams add.
- Priority L (ADR-0069, outside gates M1 to M3): the access request tour scenarios are active and an end-to-end flow requests, approves, uses and revokes access on k3d; the threat model has rows for self-approval under a second login, self-approval across two identity providers (mitigated by the single approver identity provider, with the residual case recorded), approver escalation, the revocation race, and a user who edits their email or username to block an approver from deciding their requests.
- Release v0.1.0: the feature tour runs in CI on k3d at level `full` against a profile that provides every capability the catalogue needs, on `main` and in the release workflow, together with the nightly workflow's scoped profiles for the features the k3d install cannot provide (the Prometheus Operator, the single-node installer); a release is blocked unless every feature passes in one of those runs, no feature is `planned` or `quarantined`, and every entry of `catalogue/excluded.yaml` names its reason and where it is tested (NFR-QA-02). The traceability report counts the provider repository's acceptance test results for FR-ADM-06 and FR-ADM-07.
- Milestone v1.0 (ADR-0085): the operator guide covers installing the operator, the custom resources and the Ingress adapter with examples, the ownership marker and hand-over, the manual escape, and the residual risks of ADR-0085 (token custody, shared enrollment Secret, network access to the Admin API); the feature tour area `kubernetes` has an active feature for each of FR-ADM-08 and FR-ADM-09, each added to the catalogue when its phase lands rather than as a `status: planned` placeholder, so that the NFR-QA-02 release gate does not block releases made before v1.0 (section 3.9).

## 11. Phases, milestones and integration

Delivery runs in four phases, each closed by a gate that is a set of automated checks, so an orchestrating agent can decide on its own whether the next phase may start. No calendar dates are set; the owner has not given a deadline.

| Phase | Who works | Content | Gate (all must pass) |
| --- | --- | --- | --- |
| 0. Contracts | WS0 only, serial | Repository, CI, all contracts, fakes, dev environment | **G0:** WS0 acceptance criteria; owner approves the contracts and section 13 decisions |
| 1. Walking skeleton | WS1, WS2, WS3, WS4, WS5, WS8, WS11, WS12, WS13 in parallel | The thinnest slice of flow A and flow C on real components: Keycloak login, user and group rules, one HTTP application through one ray, token enrollment, Helm install on k3d, audit of access events | **M1:** end-to-end test of flows A and C passes on k3d; all requirements marked M have a passing test |
| 2. Feature complete | All of WS1 to WS13 in parallel | Remaining rule types and webhook, multi-IdP and Entra ID, remote protocols, admin UI, audit chain and SIEM, certificates and ACME, observability, ray groups, role separation | **M2:** every workstream's acceptance criteria pass; all V1 requirements have a passing test; threat-model review done |
| 3. Hardening and release | WS12 and WS13 lead; others fix findings | HA and upgrade drills, load test, security test pass, documentation, release packaging | **M3:** load and failover tests pass; no open high security finding; guides complete; milestone v1.0 criteria below pass; release 1.0 tagged |

**Release gate v0.1.0** (owner decision of 4 Dec 2026, #155). Release v0.1.0 is the first stable release. It is tagged only when all of the following pass; WS13 checks the gate and the release workflow enforces the automated parts. It does not replace gate M3, which still tags release 1.0.

1. The feature tour runs in CI on k3d at level `full`, with the nightly workflow's scoped profiles, and passes 100%, with no feature `planned` or `quarantined` and every exclusion documented in `catalogue/excluded.yaml` (NFR-QA-02).
2. Everything an administrator can do is possible through the Admin API with API tokens (FR-ADM-03): the admin UI uses only operations of `admin.yaml`, and an installation is bootstrapped and configured end to end without the UI (break-glass account, then an API token).
3. The OpenTofu provider manages ZeroRay through the Admin API, its acceptance tests pass against the release candidate on k3d, and a compatible provider release is published (FR-ADM-06, FR-ADM-07).
4. Prometheus metrics, alert rules and the Grafana dashboards work out of the box with the Helm charts (FR-MON-04, FR-MON-05).
5. CI and the k3d end-to-end workflow are green on `main` for the release commit; no test is skipped or quarantined because it is flaky.
6. The release images pass the vulnerability scan (owner decision of 5 Dec 2026, ADR-0078): no image the release publishes, for linux/amd64 or linux/arm64, has a known vulnerability of severity CRITICAL or HIGH with a fix available that a reviewed, unexpired exception does not cover (HIGH since the ADR-0078 amendment of 2026-12-10); the scan report is attached to the release.

**Milestone v1.0** (owner decision of 19 Dec 2026, #272, ADR-0085). Release 1.0 is tagged only when gate M3 and all of the following pass; WS13 checks them with the gate:

1. FR-ADM-08 and FR-ADM-09 pass in the operator k3d job of ADR-0085 decision 12, in CI on the release commit.
2. The feature tour area `kubernetes` has active features for FR-ADM-08 and FR-ADM-09, and they pass in the release run of the feature tour (NFR-QA-02).

**Integration rules**

- Trunk-based: each workstream works on short-lived branches named `ws<N>/<topic>` and merges to `main` through a pull request that must pass CI. A pull request changes files only under the workstream's owned paths (checked in review).
- From M1 on, the end-to-end suite runs on every merge to `main`; a red `main` blocks all merges until the owning workstream fixes or reverts.
- Fakes are replaced by real implementations one contract at a time; all contracts now run on real implementations.
- Work inside phase 2 can be ordered freely, with three sequencing hints: WS6 needs WS5 stream handling in `main` for real end-to-end tests; WS7 policy editor needs the final IF-9 schema; WS9 chain verification should land before WS1 marks FR-AUD-02 done.

### 11.1 Development and test environments

- **Development:** any Linux or macOS machine with Go, Node.js and Docker. `make dev` starts PostgreSQL, Keycloak with a seeded realm, the three binaries and the sample targets (web, SSH, xrdp, VNC, telnet).
- **Integration and end-to-end:** k3d clusters started by `deploy/ci/k3d-install.sh`, locally or in CI, with the live flows of `test/e2e`.
- **Reference topology:** two K3s clusters (management and DMZ) plus an internal network for rays and targets, with firewall rules that follow section 4.1 and explicit egress denies from the DMZ to the management and internal networks, so the network itself proves NFR-SEC-02 and NFR-SEC-05.
- **Secrets** (kubeconfigs, DNS-01 credentials, signing keys) never go into the repository, the issue tracker or logs.

## 12. Agent definitions and working conventions

Sixteen agent roles implement the plan: one per workstream plus an orchestrator and an independent reviewer. All agents write code, comments, commits, pull requests, documentation and messages to each other in English. Agents write to the maintainer in the maintainer's language.

| Agent | Workstream | Specialization |
| --- | --- | --- |
| `orchestrator` | all | The coordinator: creates and assigns all issues, starts workstream agents per phase, checks gates, escalates decisions to the owner. Writes no product code. |
| `contracts-architect` | WS0 | API design, Protobuf, OpenAPI, build tooling; sole editor of `api/` and `internal/contracts/` in every phase. |
| `controlplane-engineer` | WS1 | Go services, PostgreSQL, REST, RBAC. |
| `identity-engineer` | WS2 | OIDC, Entra ID, Keycloak, session security. |
| `policy-engineer` | WS3 | Rule evaluation, token signing, webhook integration. |
| `edge-engineer` | WS4 | TLS, HTTP reverse proxying, cookie and origin security. |
| `tunnel-engineer` | WS5 | Network programming, multiplexing, ray agent. |
| `remote-access-engineer` | WS6 | Guacamole protocol, RDP/VNC/SSH, browser client. |
| `admin-ui-engineer` | WS7 | React, TypeScript, forms and editors, accessibility. |
| `portal-ui-engineer` | WS8 | React, TypeScript, login and launcher flows. |
| `audit-engineer` | WS9 | Append-only storage, CEF and syslog. |
| `observability-engineer` | WS10 | Prometheus, Zabbix, health modeling. |
| `pki-engineer` | WS11 | X.509, ACME, key management. |
| `platform-engineer` | WS12 | Helm, K3s, container hardening, supply chain. |
| `qa-security-engineer` | WS13 | End-to-end and load testing, threat modeling, technical writing. |
| `reviewer` | all | Reviews every pull request against this specification and the contracts; has no write access to product code. |

**Each agent definition (`.claude/agents/<name>.md`) contains**

1. Its workstream section from this document: scope, owned paths, acceptance criteria.
2. The contracts it implements and the contracts it consumes, by ID.
3. The requirement IDs it is responsible for.
4. The conventions below.

**Conventions**

- **Work comes from GitHub issues.** All agent work is managed in the issues of `zerorayhq/zeroray` on GitHub. Only the coordinator (agent role `orchestrator`) creates issues, and it assigns each one to exactly one agent role through a label `agent:<name>` plus a workstream label `ws<N>`. An agent works only on issues assigned to it and never starts unassigned work.
- **Issue content.** Every issue states the goal, the specification sections and requirement IDs it covers, the acceptance criteria to meet, the contracts involved, and its dependencies as links to other issues. Phase and gate are tracked with milestones `G0`, `M1`, `M2`, `M3`; release gates such as v0.1.0 (section 11) have a milestone of their own.
- **Issue lifecycle.** The agent comments when it starts, opens a pull request that references the issue (`Closes #<n>`), and reports blockers as comments on the issue. The issue closes when the pull request merges. The coordinator reads the comments and reacts.
- **Needs outside your paths.** An agent that needs a change in another workstream, a contract change, or a decision writes that as a comment on its own issue addressed to the coordinator. The coordinator creates and assigns the follow-up issue; agents do not create issues for each other.
- **Ownership.** An agent edits only its owned paths.
- **Contract changes.** Contracts are frozen after G0. A change needs a coordinator-created issue labeled `contract-change` that names the affected workstreams; `contracts-architect` implements it, additive changes are preferred, and breaking changes need the coordinator's approval and a note on the issues of all consumers.
- **Definition of done.** Code, tests that name the requirement IDs they cover, updated documentation, passing CI, reviewer approval, the issue's acceptance criteria checked off in the pull request. A pull request that adds or changes a user-visible feature also adds or extends its feature tour scenario: the catalogue entry in `test/e2e/tour/catalogue/<area>.yaml` and its spec in `test/e2e/tour/scenarios/<area>/` (ADR-0061). User-visible means anything a person can see or do in the admin UI, the portal, the remote client, the Admin API, or the outputs an operator consumes (audit, recordings, SIEM, metrics). A feature that the available test installations cannot exercise yet gets a catalogue entry with `status: planned` and a note saying why. The tour-coverage guard (`make test`) checks that requirements, Admin API operations, admin pages and portal routes are covered; the reviewer checks that a changed feature has an updated scenario.
- **Tests first at the boundary.** Each workstream starts by writing contract tests against the fakes, then makes them pass with the real implementation.
- **Decisions.** A design decision that is not in this document is recorded as an ADR in `docs/adr/` before the code that depends on it merges.
- **Security.** No secrets in the repository, logs, issues or test fixtures; new dependencies need a license (permissive only) and maintenance check noted in the pull request. Two exceptions are recorded: the MPL-2.0 HashiCorp plugin libraries in the separately distributed OpenTofu provider (ADR-0070), and weak-copyleft (MPL-2.0) development and test tools that are never shipped in a binary, image or bundle, currently `@axe-core/playwright` with `axe-core` (accessibility tests) and `lightningcss` (CSS tool that Vite installs) in `web/admin` and `web/portal`; such a tool stays unmodified and is named with its licence in the README of the package that uses it.
- **Commits.** Conventional Commits with the workstream as scope, for example `feat(ws5): reject streams with expired grant (FR-CON-04) (#42)`.
- **CI and merge.** `ci/README.md` defines which GitHub Actions workflows run when and what a pull request needs before merge: reviewer approval and green checks on the head commit, including the end-to-end suite on k3d for changes that are not documentation only.

## 13. Open questions and assumptions

The owner answered every open question on 23 Nov 2026, so nothing in this section blocks gate G0. New questions go to the owner through the coordinator.

**Decided**

- **Release v0.1.0 (#155).** Decided on 4 Dec 2026: the exit criteria of section 11; an OpenTofu provider over the Admin API in a separate repository, owned by WS1, licensed MPL-2.0, with the Admin API description in `api/openapi/` also licensed Apache-2.0 (ADR-0070); opt-in Prometheus Operator and Grafana resources in the charts (WS12); the feature tour as release gate (WS13). Requirements FR-ADM-06, FR-ADM-07, FR-MON-04, FR-MON-05 and NFR-QA-02. The security-and-access dashboard of FR-MON-05 (WS10) was proposed by the release lead in #159. Application IDs and names stay out of metric labels: the recent denials per application are on the admin UI dashboard (IF-1 `dashboard`), and allows, denials and sessions per application are in the audit log (filter by target) (release lead decision on #189, ADR-0077).
- **Tour features outside the k3d install (#155, #158).** Decided on 5 Dec 2026 (owner): the tour features the k3d install cannot provide run in nightly CI jobs with scoped profiles (Prometheus Operator, single-node installer; ADR-0061 amendment), which the release workflow runs as well; ray target restriction (FR-CON-04) is excluded from the tour because only a crafted IF-3 stream can exercise it (WS5 component tests in `internal/ray/agent`).
- **Kubernetes operator and Ingress adapter (#272, #308).** Decided on 19 Dec 2026 (owner, ADR-0085 accepted): one operator over Admin API v1 for `Application`, `AccessPolicy`, `ClusterAccessPolicy` and `RayGroup` with an Ingress adapter, for milestone v1.0 (FR-ADM-08, FR-ADM-09, priority R); API group `zeroray.io`; a required operator instance name with the `kube-system` namespace UID appended by default; custom hostnames out of scope for 1.0; sub-policies referenced by ID; operator off by default in the single-node installer. The admin UI warns and asks for confirmation before it changes a managed resource, and the Admin API never blocks such writes (decided on 18 Dec 2026). A Gateway API adapter is a later decision.
- **Time-limited access with approval (#54).** Decided on 3 Dec 2026: built after release 1.0 as priority L requirements FR-POL-08 to FR-POL-10, FR-ADM-05 and FR-AUD-05; design, contract changes and the open follow-up questions in ADR-0069.
- **Technology stack.** Go backends, React and TypeScript frontends, PostgreSQL, as in section 9.
- **Repository.** Monorepo at [github.com/zerorayhq/zeroray](https://github.com/zerorayhq/zeroray). The OpenTofu provider is the one exception: it lives in `zerorayhq/terraform-provider-zeroray` (decided on 4 Dec 2026, ADR-0070).
- **MFA and identity provider.** Keycloak is the identity provider and performs MFA; ZeroRay verifies it through claims and builds no second factor of its own. Keycloak with MFA is part of the test and demo deployment. Entra ID support stays a version 1 requirement, tested against fixtures.
- **Application addressing.** One hostname per application under a base domain; the owner supplies wildcard DNS when needed.
- **Product name.** The software is called ZeroRay.

* **Sizing.** Confirmed as in NFR-PERF-01.
* **Session recording.** Required in version 1 (FR-REC-01 to FR-REC-04, section 5.12).
* **Deployment topology.** Built for maximum quality from day one: split management and DMZ clusters as the reference, no connection from the DMZ into the management network, replicated PostgreSQL (section 5.13).
* **UI languages.** English, German, Italian, Russian, Bulgarian, Czech and Romanian (Moldova, `ro-MD`); English is the fallback (owner decision of 2026-11-27, ADR-0057, superseding English and German only).
* **Certificates.** Published internal applications get certificates from a private step-ca CA with PKCS#11 signing (SoftHSM2 now, hardware HSM later); the public domain uses Let's Encrypt with DNS-01 (section 5.14).
* **Agent management.** Through GitHub issues created and assigned by the coordinator (section 12).

**Answered in the second round**

- **Public base domain and DNS-01.** Example installations use `example.com` with application hostnames `*.example.com`; the operator supplies wildcard DNS and, for Let's Encrypt, DNS-01 credentials for one of the providers of `go-acme/lego`.
- **Scope of the private CA.** Confirmed: the private ACME CA (step-ca since the owner decision of 2026-11-26, previously Boulder) issues server certificates for the published internal applications; component mutual-TLS identities come from the built-in CA whose key sits in the same PKCS#11 token.
- **Hardware HSM.** None planned. SoftHSM2 is the token for version 1; the PKCS#11 abstraction and the Ed25519 fallback keep a later hardware HSM possible.
- **Recording retention.** Configurable, default 90 days.

**Further assumptions that do not block the start**

- Country rules use an operator-supplied GeoIP database file in MaxMind format; no online lookups.
- Rays are supported in production on amd64 only, as in the source requirements; arm64 images exist for development.
- The Windows RDP end-to-end fixture depends on an available Windows image; xrdp is the default fixture.
- The product name and all UI assets are original.
