# Threat-model review (gate M2)

Structured review of the threat model required by section 8.4 of the specification: STRIDE per interface
contract (IF-1 to IF-10) and, for every threat of the section 8.4 table, the automated test or documented
manual procedure that verifies its mitigation. Owner: WS13. The penetration-style test pass of phase 3 builds on
this review. The operator-facing summary of the boundaries in section 5 is the
[trust model and limits](trust-model.md).

- **Reviewed revision:** `main` at 904f0f4 (25 November 2026); finding status refreshed at daeddec (26 November 2026), plus the open merge requests named where a
  mitigation depends on them. Finding status and the section 1 and 2 evidence refreshed again for release
  v0.1.0 at `main` 696997e (5 December 2026), with live evidence from the "End-to-end on k3d" run of `main`
  8ee7bab (live flows, `test/e2e/security_test.go` and the feature tour at level full in Chromium).
- **Time-limited access (section 7):** reviewed at `main` 4fa4097 (3 December 2026), after the WS3, WS1, WS2, WS4,
  WS7 and WS8 pull requests of #54 merged (priority L, ADR-0069). Rows TA3 and TA9 refreshed for the approver
  identity provider rule (ADR-0069 decision 5, amendment #147) at `main` d30a8a4 (3 December 2026), with the WS3
  backend (#150) and WS7 admin UI (#149) pull requests still open.
- **Method:** for each contract, the trust boundary it crosses (section 8.1), then spoofing, tampering,
  repudiation, information disclosure, denial of service and elevation of privilege. Each entry names the
  mitigation in the specification and the evidence on `main`: a test (package path and test name) or a manual
  procedure. "Gap" means the mitigation is specified but not yet delivered or not yet verified.
- **Evidence rules:** as for the traceability report (ADR-0012): unit and integration tests count where they
  exercise the real component; end-to-end evidence counts only from a live run (`zeroray-e2e-target=live`).
- **Severity of findings:** high (a specified mitigation is missing on a path an attacker controls), medium
  (mitigation partial or only verified below end-to-end level), low (hardening or observability). The rating
  applies whether or not the missing work is already scheduled; the findings table says when it is. Every high
  finding must be fixed or accepted in writing by the owner before gate M3 (section 10 WS13).

## 1. Section 8.4 threats and their verification

| # | Threat | Verified by (specification) | Evidence on `main` | Status |
| --- | --- | --- | --- | --- |
| T1 | Stolen session cookie replayed from another device | WS13 security test | `test/e2e/security_test.go` `TestSecurity_StolenSessionCookie` (cookies copied into a browser with another user agent are re-authorized against the policy and denied; the deny is audited against the victim's session; the victim keeps access). Context hash: `internal/policy/grant` `TestContextHashVectors`; re-authorization on change: `internal/dataplane/edge/pep.go`; idle timeout: `internal/controlplane/identity` `TestTimeouts`, `internal/dataplane/remote` `TestIdleTimeout_FR_IDN_06` | verified, live in the "End-to-end on k3d" run of `main` 8ee7bab |
| T2 | Compromised data plane opens streams to arbitrary targets | WS5 unit and e2e test | `internal/ray/agent` `TestMaliciousDataPlane_NFR_SEC_03`, `TestGrantVectors_FR_CON_04`, `TestGrantShape_NFR_SEC_03`, `TestRemoteStreamRejected_NFR_SEC_03`, `TestRemoteStreamWithoutGateway_NFR_SEC_03`, `TestDegradedGrace_NFR_HA_02`; `internal/ray/remote` `TestPrepareRejectsForgedParameters_FR_ACC_06`; live flow A (`application of a group without ray is not served through another group`) | verified |
| T3 | Rogue ray joins a group | WS11 e2e test | `internal/controlplane/pki` `TestEnrollOncePerToken`, `TestEnrollConcurrentOnce`, `TestEnrollRateLimit`, `TestTokenRevokeAndLifetime`, `TestRevokedRay`; `internal/controlplane/core/adminapi` `TestRayRevocationRevokesCertificates`, `TestDeleteRayLeavesNoValidCertificate`; `internal/dataplane/tunnelserver` `TestRayRevocation_FR_CON_05`; live flow C (`FR-CON-02 token is single use`) | verified |
| T4 | Rogue data plane joins with a stolen join token | WS11 e2e test | `internal/controlplane/pki` `TestDataPlaneJoin` (`replica_revoked`, `token_revoked`), `TestJoinConcurrentSameToken`, `TestJoinConcurrentReplica`; `internal/controlplane/core/edgelink` `TestJoinDoesNotBypassEdgeLinkVerification`; `cmd/controlplane` `TestDataPlaneJoinOverEdgeLink`; `internal/dataplane/edge` `TestEdgeLinkPinsControlPlane`; per-replica revocation `POST /dataplanes/{id}:revoke` (ADR-0049): `internal/controlplane/pki` `TestDataPlanesAdminArea`, `TestDataPlanesAuditInTransaction`, `cmd/controlplane` `TestAdminRevokeClosesEdgeLinkAtOnce`, `TestRevokedDataPlaneLosesEdgeLink`, `TestRevocationRevisionClosesLinkWithin10s`, `internal/dataplane/edge` `TestPeerRelayRevokedSerials`; tour `connectivity.data-plane-revocation` (k3d, active since #195); recovery runbook [data-plane-join-tokens.md](../operations/data-plane-join-tokens.md) | verified at integration level (finding F1 fixed); the live revocation scenario has its first run with #195, and no live scenario joins a replica with a stolen token |
| T5 | Server-side request forgery through application definitions | WS1 API test | targets are dialed only by rays (`test/e2e/harness/sim` `TestRequestsReachTheTargetOnlyThroughTheRay`; the control and data plane have no target dialer); role check on target changes: `internal/controlplane/core/rbac` `TestMatrixMatchesSection59`, `TestMiddlewareEnforcesMatrix`; audit and credential clearing on target change: `internal/controlplane/core/adminapi` `TestTargetChangeClearsCredentials`, `TestAuditInSameTransaction` | verified |
| T6 | Privilege escalation between admin roles | WS1 contract test | `internal/controlplane/core/rbac` `TestMatrixMatchesSection59` (every endpoint and role of section 5.9), `TestMiddlewareEnforcesMatrix`, `TestMiddlewareStoresContractPrincipal`; admin UI role checks in the WS7 Playwright suite (`web/admin/e2e`); admin login and role mappings: `internal/controlplane/identity` `TestAdminOIDCLogin`, `TestAdminRoleMappings`, `TestBreakGlassAccount`, live tour `admin-roles.role-mappings` and `login.break-glass` | verified for API tokens, admin login with role mappings and the break-glass account (finding F5 fixed) |
| T7 | Audit log tampering by a database administrator | WS9 test | `internal/controlplane/audit` `TestChainVectors`, `TestStore` ("verify detects tampering"), `TestCheckpoints` ("tampering detected"), `TestCheckpointSignatureVectors_FR_AUD_03`, `TestCheckpointIndexAppendOnly_FR_AUD_03`; checkpoint export: `internal/controlplane/audit/siem` `TestCheckpointsExported_FR_AUD_03` (signed checkpoints reach every SIEM destination, whatever its class filter, and verify from the message alone), `TestSIEMExport`; live SIEM delivery: tour `siem.cef-delivery`, `siem.kv-delivery` | verified: the control plane signs checkpoints and runs the verification job (`cmd/controlplane` `TestAuditAndRecordingsWired`, PKCS#11 suite) and exports them to SIEM (finding F4 fixed); the live tour checks event delivery, not checkpoint lines |
| T8 | Clipboard or file exfiltration from remote sessions | WS6 e2e test | `internal/dataplane/remote` `TestBrowserFilterDropsDisabledTransfers_FR_ACC_05`, `TestServerFilterDropsDisabledTransfers_FR_ACC_05`, `TestClipboardDisabledEndToEnd_FR_ACC_05`, `TestForgedHandshakeCannotChangeTarget_FR_ACC_06`; `internal/ray/remote` `TestHandshakeEnablesAllowedTransfers_FR_ACC_05`, `TestHandshakeFromSignedParametersOnly_FR_ACC_06`; tour `remote-sessions.clipboard-and-files` (k3d, active since #195) | partial: verified at component level against guacd; remote sessions run live on k3d (tour `remote-sessions.draws` for SSH, Telnet, VNC and RDP), and the live clipboard and file transfer scenario has its first run with #195 (finding F3) |
| T9 | Policy bypass through webhook outage | WS3 test | `internal/policy` `TestWS3Table` (`verdict/error default deny`, `pending/on_pending deny`, default `on_pending` is pending and denies), `TestParseRejects`; outage issue: WS10 issue detection (`internal/controlplane/observability`, "webhook failing"); wiring: `cmd/controlplane` `TestWebhookWiring` | verified: webhook endpoints, worker and verdict API are wired into the control plane since WS1 !188 (ADR-0041) |
| T10 | Supply chain | WS12 CI checks | pinned Go and npm dependencies (`go.sum`, `package-lock.json`); every base image pinned by tag and digest (`cmd/*/Dockerfile`, `deploy/ray/Dockerfile`, `deploy/acme-ca/Dockerfile`; chart images: `deploy` `TestImagesPinnedByDigest_SupplyChain`); SBOM per image and platform and the third-party notice from the release workflow (ADR-0048, `ci/scripts/supply-chain.sh`; `supply-chain.tar.gz` of v0.1.0-rc.1 and rc.2); non-root and read-only root filesystem: `deploy` `TestZeroRayContainersHardened_NFR_OPS_01` and the k3d install check; network policies: `deploy` `TestNetworkPolicies_NFR_SEC_05`; vulnerability scan of every release image for linux/amd64 and linux/arm64 in the release and nightly workflows, which refuses a CRITICAL or HIGH vulnerability with a fix (HIGH since the ADR-0078 amendment of 2026-12-10, issue #275), or an end-of-life base, that no reviewed, expiring exception covers (ADR-0078, `deploy/supply-chain/vuln-scan.sh`) | gap: rc.1 and rc.2 shipped unsigned; the release workflow signs the images, the chart and the SBOMs keylessly since v0.1.0-rc.3 and `SHA256SUMS` since rc.4 (Sigstore bundles; ADR-0079; signing closed), and the single-node `get.sh` and installer verify that signature (#257); the control plane image is distroless with glibc (`gcr.io/distroless/cc-debian13`, SoftHSM2 module copied in and checked at build time, no shell; ADR-0086, #255) and the ray release image keeps a minimal Alpine base for guacd without a package manager (ADR-0035 amendment of 2026-12-23); `deploy` `TestDistrolessImages_NFR_OPS_01` (finding F2: distroless part fixed, residual the ray image's busybox shell); F13 (fixed by #256): guacd is built from the Apache source release on a supported Alpine base pinned by digest, so the ray image no longer needs an end-of-life exception (residual: FreeRDP 2, see F13) |

## 2. Security requirements (NFR-SEC)

| Requirement | Evidence on `main` | Status |
| --- | --- | --- |
| NFR-SEC-01 TLS 1.3 everywhere, TLS 1.2 only toward legacy targets | `cmd/dataplane` `TestPublicListenerTLS13`; `internal/platform/mtls` `TestServerConfigTLS13Only`, `TestMutualTLS13`, `TestLegacyTargetClientConfig`; `internal/platform/app` `TestServerTLS`, `TestObservabilityListenerTLS`; the e2e harness itself refuses anything below TLS 1.3 (`test/e2e/harness` `Transport`) | verified |
| NFR-SEC-02 no component in the internal network accepts inbound connections from the DMZ or the internet | rays dial out only (IF-3); the control plane dials the data planes (`cmd/controlplane` `TestDataPlaneJoinOverEdgeLink`, `deploy` `TestControlPlaneEdgeLinkTargets_NFR_HA_01`); network policies: `deploy` `TestNetworkPolicies_NFR_SEC_05` and the k3d install check that a data plane pod cannot reach PostgreSQL, the control plane or Keycloak | verified on the single-cluster profile; for the DMZ-to-management direction also, since 2026-12-22 on `main`, every night on the split topology (NFR-OPS-03, ADR-0051; nightly job `split-topology`, `deploy/ci/k3d-split.sh`, issue #263) on two k3d clusters that share one container network, so no zone firewall is part of the test; the internal network and internet paths are not tested across clusters |
| NFR-SEC-03 a compromised data plane cannot reach targets without a control-plane-signed grant | T2 | verified |
| NFR-SEC-04 secrets encrypted at rest with a key held outside the database | `internal/controlplane/core/adminapi` `TestStoredCredentialsSealed`; `internal/platform/envelope` `TestMasterKeyRotation`; `internal/controlplane/core/store` `TestMasterKeyMarker`; `cmd/controlplane` `TestPINRejectedInConfigFile`; the PKCS#11 suite against SoftHSM2 (`make test-pkcs11`) | verified |
| NFR-SEC-05 no connection from the DMZ into the management network | edge link dialed by the control plane (`internal/controlplane/core/edgelink` `TestJoinConnection`, `TestJoinDoesNotBypassEdgeLinkVerification`); `deploy` `TestNetworkPolicies_NFR_SEC_05`, `TestKeycloakLoadBalancerPath_NFR_SEC_05`; nightly job `split-topology` (`deploy/ci/k3d-split.sh`): a pod in the DMZ data plane namespace reaches no management node on the Kubernetes API, kubelet, Keycloak, Admin API and PostgreSQL ports | verified on the single-cluster profile and on the split topology on two k3d clusters (one shared container network, so no zone firewall is part of the test). Residual: K3s's embedded NetworkPolicy controller adds a new pod's rules shortly after the pod starts, so the first connections of a new pod are not filtered by the policy (seen in the first CI run, issue #263); the explicit egress denies of the reference topology (specification section 11) and a CNI that enforces policies before the pod runs close this window |

## 3. STRIDE per contract

### IF-1 Admin API (administrators and automation to control plane; management network)

| STRIDE | Threat | Mitigation and evidence | Finding |
| --- | --- | --- | --- |
| S | Stolen or guessed API token | 256-bit tokens stored as SHA-256, role-scoped, expiring; rate limit on bearer failures: `internal/controlplane/identity` `TestAPITokens`, `TestSessionTokenHashLookups`, `TestBearerRateLimit` | |
| T | Lost update by concurrent administrators | `ETag`/`If-Match` on every mutable resource: `internal/controlplane/core/adminapi` `TestOptimisticConcurrency` | |
| R | Administrator denies a change | Every change is audited in the same transaction: `TestAuditInSameTransaction`, `TestAuditReachesAuditStore` | |
| I | Target credentials or IdP secrets read back | Write-only fields, envelope encryption under the PKCS#11 master key: `TestStoredCredentialsSealed`, `internal/platform/envelope` `TestMasterKeyRotation` | |
| D | Expensive list queries | Cursor pagination with a limit (contract) | low: the NFR-PERF-01 load test (`test/e2e/cmd/loadtest`) exists but no CI job runs it |
| E | Policy Administrator changes targets, Auditor writes | Declarative role matrix: `internal/controlplane/core/rbac` `TestMatrixMatchesSection59`, `TestMiddlewareEnforcesMatrix`; admin login with role mappings: `TestAdminOIDCLogin`, `TestAdminRoleMappings` | F5 (fixed) |

### IF-2 Edge API (data plane to control plane over the control-plane-dialed edge link; DMZ to management)

| STRIDE | Threat | Mitigation and evidence | Finding |
| --- | --- | --- | --- |
| S | A host impersonates a data plane replica, or the data plane talks to a fake control plane | Mutual TLS 1.3 with internal CA identities; the control plane dials configured targets only; the data plane pins the control plane: `internal/platform/mtls` `TestMutualTLS13`, `TestRejections`, `TestControlPlaneReplicaIdentity`; `internal/dataplane/edge` `TestEdgeLinkPinsControlPlane`, `TestEdgeLinkRequiresALPN` | |
| T | A compromised data plane forges audit events for other components | Telemetry from the data plane is restricted to its own event classes: `internal/controlplane/core/edgeapi` `TestTelemetryRejectsForgedAudit` | |
| R | Access decisions without a trace | Decisions are audited by the control plane, not the data plane; audit failure fails closed: `internal/controlplane/policy` `TestAuditFailureFailsClosed` | |
| I | The data plane learns IdP tokens or secrets | `CompleteLogin` keeps the code exchange in the control plane: `internal/controlplane/identity` `TestAuthServiceContract`, `TestLoginRefreshLogout` | |
| D | A data plane floods `Authorize` or `ReportEvents` | Rate limits per client IP and user (section 8.3): `TestLoginRateLimit`, `internal/controlplane/pki` `TestEnrollRateLimit` | low: no rate limit test for `Authorize` itself |
| E | The data plane mints grants | Grants are signed in the control plane with the PKCS#11 key; the data plane holds only public keys: `internal/controlplane/policy` `TestGrantVerifies`, `TestGrantSignerFailure` | |

### IF-3 Tunnel protocol (ray to data plane; internal network to DMZ, outbound only)

| STRIDE | Threat | Mitigation and evidence | Finding |
| --- | --- | --- | --- |
| S | A rogue ray or a rogue tunnel endpoint | Mutual TLS with ray certificates bound to ray ID and group; the ray verifies the tunnel server certificate: `internal/dataplane/tunnelserver` `TestIdentityAndVersion_NFR_OPS_01`, `TestRayRevocation_FR_CON_05` | |
| T | Altered configuration or stream header | `ConfigUpdate` is control-plane-signed; every stream carries a grant: `internal/ray/agent` `TestTunnelRayContract_FR_CON_04`, `TestMaliciousDataPlane_NFR_SEC_03`; `internal/controlplane/core/configdist` `TestRayConfigResigned` | |
| R | Ray actions without attribution | Stream accept and reject events are relayed to the audit store: `internal/dataplane/tunnelserver` `TestEventRelay_FR_AUD_01` | |
| I | Traffic of one group reaches another group's ray | Tunnel map per group; live flow A orphan-group scenario | |
| D | A stalled tunnel delays revocation | `TestStalledTunnelDoesNotDelayRevocation_FR_CON_05`, `TestSlowConfigUpdateKeepsTunnel_FR_CON_04` | |
| E | A compromised data plane reaches targets outside the allow-list | See T2 | |

### IF-4 Enrollment API (ray to data plane, relayed to control plane; unauthenticated first call)

| STRIDE | Threat | Mitigation and evidence | Finding |
| --- | --- | --- | --- |
| S | Enrollment with a stolen or guessed token | Single use, 24 hours, rate limited per client IP: `internal/controlplane/pki` `TestEnrollOncePerToken`, `TestEnrollConcurrentOnce`, `TestEnrollRateLimit`, `TestEnrollRequiresClientIP`; live flow C | |
| T | The relay swaps the CSR | The certificate binds the key of the CSR; proof digest: `TestProofDigestVector`, `TestEnrollValidatesRequest` | |
| R | Unattributed enrollment | Enrollment and join are audited (`TestDataPlaneJoin` checks the audit reasons) | |
| I | Token in logs | Secret redaction: `internal/platform/logging` `TestSecretRedaction`, `internal/platform/config` `TestLogValueRedactsSecrets` | |
| D | Enrollment flood | Rate limit (above) | |
| E | A join token used to enroll a ray, or the reverse | Separate token kinds: `TestTokenRevokeAndLifetime`, `TestDataPlaneJoin`; a revoked replica name cannot join again (`replica_revoked`, ADR-0049) | F1 (fixed) |

### IF-5 Access grant (control plane issues; data plane and ray verify)

| STRIDE | Threat | Mitigation and evidence | Finding |
| --- | --- | --- | --- |
| S | Forged grant | PASETO v4.public with Ed25519, two keys, 24-hour rotation: `internal/ray/agent` `TestGrantVectors_FR_CON_04`, `internal/controlplane/pki` `TestSignerRotation` | |
| T | Grant used for another application or group | `app` and `cg` claims checked against the signed allow-list: `TestGrantShape_NFR_SEC_03` | |
| R | Grant use without a decision record | Every grant follows an audited decision (`TestAuditFailureFailsClosed`) | |
| I | Grant replay after logout or revocation | `jti` revocation list, retained past the grace: `internal/controlplane/policy` `TestRevocationsReachDataPlane`, `TestRevocationRetentionCoversGrace`; `internal/dataplane/tunnelserver` `TestRevocationForwarding_FR_CON_04` | |
| D | Grace extended indefinitely by withholding configuration | Grace only while the ray holds no configuration issued after `exp`; configuration re-signed every minute: `TestDegradedGrace_NFR_HA_02`, `internal/controlplane/policy` `TestGrantDegradedGrace` | residual risk accepted by the owner (degraded grace decision, ADR-0042): `exp + dgr + 30 s` behind a compromised data plane |
| E | Grant from a stolen browser context | `ctx` claim and re-authorization on change (T1) | |

### IF-6 Portal API (browser to data plane; internet to DMZ)

| STRIDE | Threat | Mitigation and evidence | Finding |
| --- | --- | --- | --- |
| S | Login CSRF, mix-up or code injection | PKCE, `state`, `nonce`, exact redirect URIs: `internal/controlplane/identity` `TestLoginRejections`, `cmd/controlplane` `TestIdentityAuthCSRF`; handoff ticket single use: `internal/dataplane/edge` `TestHandoffTicketSingleUse`; ticket bound to the launching browser (ADR-0043): `TestHandoffBindingOtherBrowser`, `TestHandoffBindingForeignCookie`, `TestHandoffBindingMismatchPage` | F10 (fixed) |
| T | Cross-site state changes | CSRF token on every state-changing call: `TestCSRFRequired` | |
| R | User denies a logout or launch | Login, launch decisions and logout are audited (live flow A) | |
| I | One application reads another's session | Host-only cookies, reserved cookies stripped before the target: `TestCookieIsolation`, `internal/dataplane/httpproxy` `TestStripReservedCookies`, `TestRewriteSetCookies`; security headers: `web/portal` `TestHandlerSecurityHeaders` | |
| D | Login and callback floods | Rate limits per client IP behind trusted proxies: `TestLoginRateLimit`, `TestProxyProtocolRateLimitPerClient`, `TestProxyProtocolTrustOnly` | |
| E | Open redirect to a phishing host | Return URLs only for configured hosts: `TestOpenRedirectRefused` | low: IF-6 does not define the error page codes (F8) |

### IF-7 Remote session channel (browser to data plane to ray)

| STRIDE | Threat | Mitigation and evidence | Finding |
| --- | --- | --- | --- |
| S | The browser selects another target or credentials | Parameters only from signed configuration: `TestForgedHandshakeCannotChangeTarget_FR_ACC_06`, `TestHandshakeFromSignedParametersOnly_FR_ACC_06` | |
| T | Disabled instructions smuggled through | Filters in the data plane and again in the ray (T8) | |
| R | Remote activity without a record | Recording modes, `required` ends the session when recording fails: `TestRecordingRequiredBlocksStart_FR_REC_01`, `TestRecordingRequiredEndsRunningSession_FR_REC_01`, `TestStalledRecordingEndsRequiredSession_FR_REC_01` | |
| I | Target credentials reach the browser or logs | `TestNoSecretsInLogsOrBrowser_FR_ACC_06` | |
| D | Session survives revocation | Closed within 2 s: `TestRevocationEndsSessionWithin2s_FR_ACC_03`, `internal/ray/remote` `TestHandshakeStopsOnRevocation_FR_CON_05` | |
| E | — | Same as S | F3 (live clipboard and file transfer scenario pending its first run) |

### IF-8 Audit event schema (all emitters to the audit store and SIEM)

| STRIDE | Threat | Mitigation and evidence | Finding |
| --- | --- | --- | --- |
| S | An emitter sets chain fields | `TestEmitterMustNotSetChainFields` | |
| T | Rows changed or deleted in PostgreSQL | Hash chain and signed checkpoints exported to SIEM (T7) | F4 (fixed) |
| R | Missing events after a crash | Outbox with at-least-once delivery: `internal/controlplane/core/adminapi` `TestForwarderDeliversAtLeastOnce`, `internal/controlplane/identity` `TestOutboxRetries` | |
| I | Secrets in audit details | Schema validation of every event: `TestEventMembersMatchSchema`, `TestInvalidExamplesRejected`; log redaction (IF-4) | |
| D | Audit store unavailable | Decisions fail closed (`TestAuditFailureFailsClosed`) | |
| E | — | Audit read requires Auditor or System Administrator (role matrix) | low: no replica attribution in access events (F9) |

### IF-9 Policy document and webhook (admin UI and external systems to control plane)

| STRIDE | Threat | Mitigation and evidence | Finding |
| --- | --- | --- | --- |
| S | Forged verdict callback | HMAC or mutual TLS on `/api/webhook/v1/verdicts` | |
| T | Malformed or oversized policy | Schema validation, node limit: `internal/policy` `TestParseRejects`, `TestCompileRejects`, `TestNodeLimit`; `internal/controlplane/policy` `TestSaveValidation` | |
| R | Policy change without a record | Policy changes are audited and revoke affected grants in one transaction: `TestPolicyChangeCommitsWithRevocation` | |
| I | User data sent to webhook endpoints | Only the fields of IF-9; endpoint CA bundle (IF-1) | |
| D | Webhook outage or slowness | Default deny on error and pending (T9); decision latency bound: `TestDecisionLatency` | |
| E | Policy with an MFA requirement bypassed | `amr`/`acr` from the ID token: `test/e2e/security_test.go` `TestSecurity_MFAPerPolicy` (live in the run of `main` 8ee7bab) | F7 (fixed) |

### IF-10 Recording (data plane to control plane recording store)

The control plane serves the recording store and the recordings endpoints since WS1 !197 (`cmd/controlplane`
`TestAuditAndRecordingsWired`); the Edge API recording service test is WS1 !208.

| STRIDE | Threat | Mitigation and evidence | Finding |
| --- | --- | --- | --- |
| S | A data plane writes into another session's recording | Recording bound to session and application at `OpenRecording`: `internal/controlplane/audit/recordings` `TestRecordingStore` | |
| T | Chunks altered or dropped in storage | AES-256-GCM per chunk with plaintext SHA-256, integrity anchored in the audit chain: `TestChunkCryptoVectors_FR_REC_03`, `TestRecordingStore` | |
| R | Replay or export without a record | Every replay and export audited: audited replay start with a recording-bound, hashed replay token (#125, merged with WS0 3d3eebe, WS9 6c96dcd, WS7 c55f66f); `internal/controlplane/audit/recordings` `TestRecordingStore` (replay start audited, stream needs a live replay token), `web/admin/e2e/recordings.spec.ts` | |
| I | Recordings readable in object storage | Encrypted per session with a wrapped key; the store is outside the DMZ: `TestS3Objects_FR_REC_03` | |
| D | Recording stalls and silently stops | `required` mode ends the session within 10 s (IF-7 R) | |
| E | Policy Administrator replays recordings | Replay only for Auditor and System Administrator (role matrix; WS1 !168) | |

## 4. Findings

| ID | Severity | Finding | Owner and tracking | Status |
| --- | --- | --- | --- | --- |
| F1 | high | Section 8.4 requires per-replica revocation of data planes, but IF-1 had no operation for it. An attacker who compromises a DMZ replica, or joins one with a stolen join token, kept a valid cluster certificate until it expired (at most 7 days). | ADR-0049 (#128): `POST /dataplanes/{id}:revoke` and `DELETE /dataplanes/{id}` in IF-1 (WS0), implemented by WS11 and WS1; evidence in T4; recovery runbook [data-plane-join-tokens.md](../operations/data-plane-join-tokens.md) updated | fixed; the live tour scenario `connectivity.data-plane-revocation` has its first run with #195 |
| F2 | high | Section 8.4 requires an SBOM per image and signed images. SBOMs per image and platform and the third-party notice are produced by the release workflow, and every base image is pinned by digest (ADR-0048), but no image was signed: the key pair of ADR-0048 was never created, and the releases v0.1.0-rc.1 and rc.2 shipped "unsigned". ADR-0079 replaces it with keyless signing in the release workflow (GitHub Actions OIDC, Sigstore, public Rekor log) of exactly the scanned image digests and the chart, with blob signatures (Sigstore bundles) of the SBOMs; a failure to sign fails the release. Release prerequisite: a tag ruleset restricting `v*` tags (ADR-0079). The data plane and the plain ray image were distroless; the control plane image (`debian:trixie-slim`, needed for cgo and PKCS#11) and the ray release image with guacd (ADR-0035) were not. | WS12, #124, #162; ADR-0079 (`deploy/supply-chain/sign.sh`, `verify.sh`, `sign_plan.py`, `ci/scripts/supply-chain.sh`); #255: ADR-0086 (control plane on `gcr.io/distroless/cc-debian13:nonroot` pinned by digest, Debian's SoftHSM2 module copied in with its package database entry and loaded in the final file tree at build time, chart init containers, backup and restore pods and CI probes on `deploy/cmd/zeroray-tools` instead of a shell), ADR-0035 amendment of 2026-12-23 (ray release image: Alpine without apk-tools); `deploy` `TestDistrolessImages_NFR_OPS_01`, `TestZeroRayContainersHardened_NFR_OPS_01`, `deploy/cmd/zeroray-tools` tests; the k3d end-to-end run with the feature tour, the backup and restore drill and the release vulnerability scan exercise the built images | signing: fixed by ADR-0079, signed since v0.1.0-rc.3; distroless: fixed for the control plane by #255. Narrowed residual (accepted in ADR-0035's amendment): the ray release image is minimal Alpine, not distroless, because guacd needs musl and some forty Alpine library packages; it keeps busybox for its supervisor entry point but has no package manager, runs as UID 65532 with a read-only root filesystem and no capabilities |
| F3 | medium | Clipboard and file-transfer enforcement and the forged-handshake defense are verified against guacd at component level only. The blocker (#137, signed remote connection parameters) is resolved: remote sessions run live on k3d for SSH, Telnet, VNC and RDP (tour `remote-sessions.draws`). | WS13; tour `remote-sessions.clipboard-and-files` (both switch rows) active since #195; flow B in four browsers | partly fixed: live, the scenario passes on every end-to-end run on k3d (Chromium) and passed in the `browsers` job in Firefox, WebKit and Edge (run 51048082733 on #331, 2026-12-22): with the switches on, clipboard and upload work; with them off, neither control is offered. Still verified at component level only: that the data plane drops transfers a modified client sends anyway (`TestBrowserFilterDropsDisabledTransfers_FR_ACC_05`), the ray-side filter, and the forged-handshake defense (signed connection parameters, #137). Open until a live check sends a disabled transfer |
| F4 | high | Section 8.4 requires signed audit checkpoints exported to a SIEM. Without the export, tampering by a database administrator who also controls the checkpoint table was detected only by the hash chain and an offline copy. | WS9 SIEM export (FR-AUD-04, ADR-0037) with checkpoints: `internal/controlplane/audit/siem` `TestCheckpointsExported_FR_AUD_03`; live SIEM delivery in the tour (T7) | fixed |
| F5 | medium | Admin login with role mappings and the break-glass account were not on `main`; role separation was verified for API tokens only. | WS2 (FR-ADM-02): `internal/controlplane/identity` `TestAdminOIDCLogin`, `TestAdminRoleMappings`, `TestBreakGlassAccount`; live tour `admin-roles.role-mappings`, `login.break-glass` | fixed |
| F6 | low | Webhook endpoints, worker and verdict callback were merged but not wired into the control plane. | WS1 !188 | fixed |
| F7 | medium | MFA per policy (FR-IDN-04) depends on the identity provider sending `amr` or `acr`. The bundled Keycloak realm sends `amr` since WS0 !173 and WS12 !174. | WS0 !173, WS12 !174, then WS13 | fixed: `TestSecurity_MFAPerPolicy` passed live in the "End-to-end on k3d" run of `main` 8ee7bab |
| F8 | low | IF-6 did not define the data plane error page statuses and codes (`/.zeroray/error` takes any `code` matching a pattern; only some codes, such as `handoff_binding_mismatch` and `prompt_invalid`, were named in operation descriptions). | WS0/WS4; raised on #39; IF-6 `appHostError` lists every code, its status and meaning (additive contract change #342) | fixed |
| F9 | low | IF-8 access events do not record the data plane replica, which limits forensic review after a replica compromise. | orchestrator (phase 2 contract-change candidate); decision on #39 | deferred |
| F10 | medium | The cross-host handoff ticket was single use but not bound to the launching browser, so the login CSRF accepted in ADR-0022 remained. | WS4 #53 (ADR-0043): `internal/dataplane/edge` `TestHandoffBindingOtherBrowser`, `TestHandoffBindingForeignCookie`, `TestHandoffBindingSurvivesLogin`, `TestHandoffBindingMismatchPage` | fixed |
| F11 | medium | Session recording was not wired into the control plane (no Edge API recording service, recordings endpoints answered 501). | WS1 !197 (test of the Edge API service in !208) | fixed |
| F12 | medium | The ray enforced a pinned SSH host key when its stream parameters carried one, but no key was ever reported or stored, so an attacker on the network path between the ray and an SSH target could impersonate the target and receive stored credentials. | ADR-0050 (#138), WS5, WS4, WS1, WS3, WS6, WS9: `internal/ray/agent` `TestSSHHostKeyFirstUse_FR_ACC_03`, `TestSSHHostKeyMismatch_NFR_SEC_03`, `TestSSHHostKeyFailsClosed_NFR_SEC_03`, `TestSSHHostKeyReportConfigRevision_FR_ACC_03`; `internal/dataplane/tunnelserver` `TestSSHHostKeyReportRelay_FR_ACC_03`; `internal/controlplane/core/edgeapi` `TestTelemetryHandsHostKeyReports`; `internal/controlplane/core/adminapi` `TestSSHHostKeyPatchAndResets`; `cmd/controlplane` `TestHostKeyHandlerWired`; `internal/ray/remote` `TestRunRefusesSSHWithoutHostKey_FR_ACC_03` | fixed (component and integration level; no live scenario presents a changed host key) |
| F13 | medium | The ray release image with guacd (ADR-0035) is built on the guacd 1.6.0 base image, which is Alpine 3.18 (end of life) with libssl1.1 (end of life). Security fixes for the TLS library and the base system no longer arrive, and guacd handles untrusted protocol data from targets. | WS12 with WS6, #256 (ADR-0035 amendment of 2026-12-11): guacd 1.6.0 and libtelnet built from verified source releases on Alpine 3.24 pinned by digest; `deploy` `TestRayImageGuacd`; the end-of-life exception for `ray` is removed from `deploy/supply-chain/vuln-exceptions.json`, so the release scan fails again if the base reaches its end of life; the k3d job checks the built image's guacd with SSH host key pins (`deploy/ci/guacd-hostkey-check.sh`) and the remote protocols in the feature tour. Residual: RDP uses Alpine's FreeRDP 2 package; FreeRDP develops only 3.x, so fixes for 2.x depend on the distribution (follow-up #298: build against FreeRDP 3) | fixed (residual FreeRDP 2) |
| F14 | medium | The k3d install registered its identity provider without an `admin_client`, so `TestAccessRequest_ApproveUseRevoke` (section 7: approval, self-decision, use, revocation, expiry) skipped there; only `TestAccessRequest_RequestRejectCancel` ran live. | WS12 #145 (admin client `zeroray-admin` in the bundled realm, `ZERORAY_E2E_APPROVER_*` in the e2e environment file); raised on #54, follow-up #146 | fixed by #145: the `full-e2e` run of #145 passed both `TestAccessRequest_*` tests (the Go expiry step is opt-in; expiry runs live in every k3d run through tour feature `access-requests.expiry`) |

Open findings at `main` 696997e: one high (F2), two medium (F3, F13) and one low (F8); F9 is deferred. F13 was fixed afterwards by #256,
F8 was fixed and F3 partly fixed by #254 (2026-12-22); the distroless part of F2 was fixed for the control plane
by #255 (ADR-0086), leaving the ray release image's minimal Alpine base as a narrowed residual that ADR-0035's
amendment of 2026-12-23 decides and the owner accepts or rejects in the review of #255. Every high finding of
the phase 3 security test pass must be fixed or accepted in writing by the owner before gate M3 (section 10 WS13).

## 5. Residual risks accepted by design

The residual risks of the approval workflow (the residual case of cross-provider self-approval, email or username
collisions, collusion between approvers, decisions blocked by an approver identity provider misconfiguration) are
listed with their rows in section 7.

- **Replay from the same device context.** A stolen cookie replayed from the same client address and user agent
  (for example behind the same NAT with a copied user agent string) is not distinguishable from the victim; the
  idle timeout, the absolute lifetime and continuous evaluation limit the window (section 8.1, browser row).
- **Compromised control plane.** Full compromise: it holds the IdP secrets, the grant signing key, the CA keys,
  the target credentials and the audit log (section 8.1). Mitigations: management-network isolation with no
  internet exposure and minimal ingress (NFR-SEC-02, NFR-SEC-05), keys in a PKCS#11 token (NFR-SEC-04), role
  separation (T6), and audit checkpoints exported to a SIEM so that tampering after the fact is detectable (T7).
- **Compromised data plane.** It can read and alter traffic of active sessions and replay live grants until
  `exp`, or `exp + dgr + 30 s` if it also withholds configuration (section 8.1, ADR-0042).
- **Ray host.** A compromised ray gains its network position; small ray groups and
  revocation limit the reach (section 8.1).
- **Register residue of the in-process software token (ADR-0071).** SoftHSM2 runs inside the control
  plane process. Key values it computes with (the CA scalar, the Ed25519 signer keys, the master key's AES round
  keys) can stay in CPU registers after a PKCS#11 call. A later signal then saves them in a signal frame in Go
  heap memory. Anyone who can read that memory already holds the token PIN and can read the token files, so the
  added risk is low. Mitigations: core dumps are disabled and the process is not dumpable, so processes of the
  same user cannot ptrace it or read its memory (`pki.HardenProcessMemory`). The key material scan exempts only
  register slots of validated signal frames (FR-CRT-04). The residue disappears with a hardware HSM.

## 6. Manual procedures

- **Compromised data plane replica:** [operations/data-plane-join-tokens.md](../operations/data-plane-join-tokens.md).
- **Audit chain verification after a suspected database compromise:** run `GET /api/admin/v1/audit-events:verify`
  for the suspected period as an Auditor and compare the latest checkpoint with the copy held outside the
  database (the `system.checkpoint` events at the SIEM).
- **Supply chain:** before installing a release, verify the signatures of the image digests and the chart
  listed in its release notes against the release workflow identity
  ([install.md](../operations/install.md#verify-the-release-signatures), ADR-0079). For v0.1.0-rc.1 and rc.2,
  which are unsigned, compare the digests with `images.txt` in the release's `supply-chain.tar.gz` instead.

## 7. Time-limited access with an approval workflow (ADR-0069)

Priority L (FR-POL-08 to FR-POL-10, FR-ADM-05, FR-AUD-05), designed in
[ADR-0069](../adr/0069-time-limited-access-requests.md). A user asks for access to an application for a limited
time, a person with the Policy Administrator or Access Approver role approves or rejects, and the temporary grant
ends on its own or by revocation. A grant only sets `temporary_access` rules true: it never widens what the policy
allows and never bypasses the other rules of the tree (ADR-0069 decision 2). The owner decided: no approval by API
tokens, one global Access Approver role, eligibility ignores context rules while every use enforces them, no
extension or early end by the user, no scheduled start, in-app notifications only, and no request button on the
denied page.

Test locations: `internal/controlplane/policy` (`temporary_access_pg_test.go`, against PostgreSQL),
`internal/controlplane/identity` (`person_test.go`), `internal/controlplane/core/rbac` (`rbac_test.go`),
`internal/policy` (`temporary_access_test.go`), the WS7 and WS8 Playwright suites
(`web/admin/e2e/access-requests.spec.ts`, `web/portal/e2e/access-requests.spec.ts`), the live end-to-end scenario
`test/e2e` `TestAccessRequest_RequestRejectCancel` (no approver needed, runs on k3d) and
`TestAccessRequest_ApproveUseRevoke` (skips without an identity provider `admin_client`; runs on k3d since #145), and the feature tour area
`access-requests` (`test/e2e/tour/catalogue/access-requests.yaml`; active on the k3d profile since #146, so every
`full-e2e` and `main` run of the end-to-end workflow runs it against the live installation, including the
15-minute expiry).

| # | Threat | Mitigation | Evidence | Status |
| --- | --- | --- | --- | --- |
| TA1 | **Self-approval under the same account.** A Policy Administrator or Access Approver who is also a portal user approves their own request. | Approve and reject refuse with 403 `self_decision_forbidden` when the decider and the requester have the same `users.id`; `allowed_actions` is empty and the admin UI shows no buttons on one's own request. | `internal/controlplane/policy` `TestSelfDecisionRule` ("same users.id"); `web/admin/e2e/access-requests.spec.ts` ("the buttons are absent on the caller's own request"); live: `TestAccessRequest_ApproveUseRevoke` "FR-ADM-05 nobody decides their own request"; tour: `access-requests.no-self-approval` | verified, live in the `full-e2e` run of #145 (finding F14 fixed) |
| TA2 | **Self-approval through a second login with a pairwise subject.** Admin and portal log in through separate OIDC clients; Entra ID issues a pairwise `sub` per app registration and Keycloak can do the same with a pairwise subject mapper, so one person has two `users` records. | A stable `person_key` per user record: Entra ID `<tid>/<oid>`, Keycloak the claim `IdentityProvider.person_id_claim` (default `sub`). The rule also matches the same identity provider and `person_key`, and, as defence in depth, the same identity provider and normalised email or username. Fail closed at the feature: a NULL `person_key` makes nothing requestable and refuses approve and reject with 403 `person_key_missing`; WS2 refuses an Entra ID provider without the `profile` scope, so `oid` is in the ID token. Changing `person_id_claim` clears every key of the provider. | `internal/controlplane/identity` `TestPersonKeyEntraPortalAndAdminLogin`, `TestPersonKeyKeycloakPairwise`, `TestPersonKeyMissingClaimThenRefresh`, `TestPersonKeyEntraUserinfoRefresh`, `TestPersonIDClaimAdmin`, `TestSamePerson`, `TestNormalizeIdentifier`; `internal/controlplane/policy` `TestSelfDecisionRule` ("same IdP and person_key", "same IdP and email", "same IdP and username", "no person_key") | verified at component level; operators must set `person_id_claim` for Keycloak with pairwise subjects ([admin guide](../manuals/admin-guide.md#22-time-limited-access-requests)) |
| TA3 | **Self-approval across two identity providers.** One person with accounts in two providers (for example a cloud and an on-premises directory) approves their own request: there is no identifier shared across providers, so the self-decision rule of TA1 and TA2 cannot match them. | **Approver identity provider rule** (ADR-0069 decision 5, amendment #147): admin users approve and reject only when they logged in through one identity provider, `Settings.policy.access_approver_idp_id` or, while it is unset, the only enabled provider with an `admin_client`; any other provider is refused with 403 `approver_idp_mismatch`, so a second provider (for example a partner or less protected directory) cannot produce an approver. The rule reads every page of identity providers (`contracts.AllIdentityProviders`), applies to `allowed_actions` and `decisions_blocked_reason`, and comes before the self-decision checks. Email is still not matched across providers, because any provider that asserts an email could then block decisions for another provider's users. **Residual case:** a person whose approver account is in the approver provider and who files the request through a portal account in another provider is still not recognised. It is auditable, not automatically detectable: `access.request_approve` names the approver and the request carries `user.idp_id`, but a requester in another provider than the approver is normal (for example contractors), so a differing provider is no alarm by itself. It stays an organisational control: approvers hold no portal account in another provider, and an Auditor reviews approvals (procedure 7.1). | `internal/contracts` `TestEffectiveApproverIdp_FR_ADM_05`, `TestApproverIdpRefusal_FR_ADM_05`, `TestAllIdentityProviders_FR_ADM_05`; `api` `TestSettingsUpdateAccessApproverIdpTriState_FR_ADM_05`, `TestApproverIdpProblemCodesDocumented_FR_ADM_05`; WS3 (#150): `internal/controlplane/policy` `TestApproverIdPUnset_FR_ADM_05`, `TestApproverIdPConfigured_FR_ADM_05`, `TestApproverIdPAllPages_FR_ADM_05`, `TestApproverIdPCheckOrder_FR_ADM_05`, `TestApproverIdPTokensAndRevoke_FR_ADM_05`, `TestApproverIdPAllowedActions_FR_ADM_05`; `internal/controlplane/identity` `TestDeleteApproverIdentityProvider`; `internal/controlplane/core/adminapi` `TestSettingsAccessApproverIdP`; `internal/controlplane/policy` `TestSelfDecisionRule` ("The same email at another identity provider is another person"); WS7 (#149): `web/admin/e2e/approver-idp.spec.ts`; live: `TestAccessRequest_ApproveUseRevoke` "FR-ADM-05 decisions fail closed while the approver identity provider cannot approve" (runs on k3d since #150 merged); tour: `access-requests.approver-idp`, `access-requests.approver-idp-ambiguous` (two providers allow admin login and the setting is unset); residual case: manual procedure 7.1 | mitigated by the approver identity provider rule, the owner's decision of 2026-12-03 (#147, ADR-0069 open question 9); component evidence merged with #150, live on k3d in every end-to-end run (`TestAccessRequest_ApproveUseRevoke`, `access-requests.approver-idp`, `access-requests.approver-idp-ambiguous`); the residual case is an organisational control with manual procedure 7.1; the owner accepted that residual risk in writing on 2026-12-10 (#146) |
| TA4 | **A user blocks an approver by copying their email or username.** In a realm where users can edit their own email or username, a user sets the value of an approver, who then cannot decide that user's requests. | Denial of a decision only, never a grant: other approvers can still decide, and the user's request expires after the pending timeout. Realms should not let users edit their email or username (Keycloak: "Edit username" off, email verification on). | `internal/controlplane/policy` `TestSelfDecisionRule` (email and username matching within one provider) | residual risk accepted by design (ADR-0069 decision 5) |
| TA5 | **Privilege of the Access Approver role.** An approver grants access to any requestable application (the role is global), escalates to other admin functions, or two approvers approve each other's requests. | The role reads and decides access requests and revokes grants, and nothing else (403 everywhere else, admin UI shows two pages). Approval can only satisfy `temporary_access` rules the Policy Administrator wrote: `user`, `group`, second-factor, network, time and webhook rules still apply at every use, and the maximum duration comes from the policy (hard limit 30 days). Only a person approves: a token of a deciding role gets 403 `approval_requires_user`, any other token the role table's 403; tokens of a deciding role may reject and revoke. The role is assigned by IdP group mapping, which System Administrators control and audit. Collusion between two approvers is not prevented; every decision is audited with both identities. | `internal/controlplane/core/rbac` `TestMatrixMatchesSection59`, `TestMiddlewareEnforcesMatrix` (Access Approver column); `internal/controlplane/identity` `TestAccessApproverAPIToken`; `internal/controlplane/policy` `TestSelfDecisionRule` ("api token"), `TestNotRequestableAtApproval`, `TestApprovalMaxDurationNow`; `internal/policy` `TestTemporaryAccessSuite`, `TestTemporaryAccessNoEffectWithoutRule`; `web/admin/e2e/access-requests.spec.ts` ("an Access Approver sees only access requests and temporary grants"); live: `TestAccessRequest_RequestRejectCancel` "FR-POL-09 the request is queued and a Policy Administrator token cannot approve it"; tour: `access-requests.approver-role` | verified; per-application approver scoping is out of scope (owner decision); collusion is a residual risk |
| TA6 | **Race between revocation or expiry and new decisions.** An `Authorize` or `RenewGrant` that read the grant as active commits a dependent IF-5 grant after revocation collected the `jti` values, or an approval lands after the decision deadline or next to another active grant. | The PDP locks the `temporary_grants` row `FOR SHARE` and re-reads `revoked_at` and `not_after` in the transaction that inserts the dependent `access_grants` row; revocation and the expiry job lock it `FOR UPDATE` before collecting the `jti` values. Dependent IF-5 grants are capped (`exp <= not_after`, `exp + dgr <= not_after`, `renew_after = exp`), so a lost revocation message is bounded by `not_after`. Approve, reject and cancel check `now() < decision_deadline` after locking the request row; one active grant per user and application through a row lock plus `pg_advisory_xact_lock`. The expiry jobs are leader-safe. | `internal/controlplane/policy` `TestRevokeRacesAuthorize`, `TestExpiryJobsMultiInstance`, `TestDependentGrantCaps`, `TestDecisionDeadline`, `TestRevocationReachesDataPlane`, `TestAccessRequestLifecycle`; live: `TestAccessRequest_ApproveUseRevoke` "FR-POL-10 FR-AUD-05 revocation ends the user's access within 10 seconds" and, with `ZERORAY_E2E_ACCESS_EXPIRY=1`, "a grant expires on its own"; tour: `access-requests.revoke-ends-session`, `access-requests.expiry` | verified; live revocation in the `full-e2e` run of #145 (access ended 3 ms after the revocation); live expiry through the tour feature `access-requests.expiry`, which runs in every end-to-end run on k3d (run 47518837510 on `main`, 5 Dec 2026: access ended 203 ms after `not_after`, grant `expired`, `grant_expire` audited); the opt-in Go step (`ZERORAY_E2E_ACCESS_EXPIRY=1`) duplicates it and is not run in CI |
| TA7 | **Notification spoofing and content injection.** Notifications are in-app only (pending badge in the admin UI, request status in the portal), so no email or chat message can be forged in the product's name. The remaining channel is text a requester or approver controls: the justification reaches approvers and the SIEM, the approver's comment reaches the user. A crafted justification could try script injection, a phishing link ("approve here: ...") or log injection into the SIEM. | No outbound notification channel exists (owner decision); users and approvers learn the state only from the authenticated UI. The justification allows no control characters except line feed (1 to 1000 characters) and is rendered as plain text in the admin UI and the portal; comments are at most 500 characters and also plain text. The SIEM formatter escapes CEF and key-value fields. The portal tells users not to enter secrets. Operators should tell approvers that links in a justification are user input. | `internal/controlplane/policy` `TestAccessRequestLifecycle` (justification validation); `web/admin/e2e/access-requests.spec.ts` ("the justification is shown as plain text", comment limits); `web/portal/e2e/access-requests.spec.ts` (secrets hint, comment shown); SIEM escaping: the CEF vectors 14 to 23 of `api/spec/testdata/audit-export/` (WS9 #143) | verified; email, chat or webhook notifications are a follow-up and need their own review |
| TA8 | **Repudiation of a request or decision.** | Eight IF-8 actions (`access.request_create`, `request_approve`, `request_reject`, `request_cancel`, `request_expire`, `grant_revoke`, `grant_expire`, `grant_use`) written in the same transaction as the change, in the hash chain and exported to SIEM. | `internal/controlplane/policy` `TestAccessRequestLifecycle`; live: the `FindAudit` checks of both `TestAccessRequest_*` tests; tour: the audit expectations of the `access-requests` features; SIEM mapping: WS9 #143 | verified at component level |
| TA9 | **Decisions blocked by an approver identity provider misconfiguration.** The rule fails closed: while the setting is unset and a second provider gains an `admin_client`, or the chosen provider is disabled, loses its `admin_client` or no longer exists (including a save and a delete that race), every approval and rejection by an admin user is refused with 403 `approver_idp_not_configured`. A System Administrator, or an attacker who can change identity providers or settings, can so stop all decisions; pending requests then expire after the pending timeout. A change of the provider set can also move approvals silently while the setting is unset. | Denial of decisions only, never a grant: revocation of temporary grants, rejection by API tokens of a deciding role, reads and standing access are not affected, and the setting is never changed implicitly (disabling the chosen provider keeps it and fails closed; deleting it is refused with 409 `in_use`). The admin UI warns under the setting and shows a notice above the queue (`decisions_blocked_reason`) with the reason, so approvers and System Administrators see the cause at once. Changes of the setting (`admin.update` of the settings) and of identity providers (`admin.create`, `admin.update`, `admin.delete`) are audited with before and after, and only System Administrators can make them. Operators set the approver identity provider whenever more than one provider is configured, so that it does not follow whichever single provider allows admin login ([admin guide](../manuals/admin-guide.md#22-time-limited-access-requests)). | `internal/contracts` `TestEffectiveApproverIdp_FR_ADM_05` (disabled, deleted, admin-client-less and ambiguous cases); WS3 (#150): `internal/controlplane/policy` `TestApproverIdPUnset_FR_ADM_05`, `TestApproverIdPConfigured_FR_ADM_05`, `TestApproverIdPTokensAndRevoke_FR_ADM_05` (revocation and token rejection still allowed); `internal/controlplane/identity` `TestDeleteApproverIdentityProvider` (409 `in_use`, disabling allowed); WS7 (#149): `web/admin/e2e/approver-idp.spec.ts` (warning and queue notice); live: `TestAccessRequest_ApproveUseRevoke` "FR-ADM-05 decisions fail closed while the approver identity provider cannot approve"; tour: `access-requests.approver-idp`, `access-requests.approver-idp-ambiguous` (two providers allow admin login and the setting is unset) | accepted by design (ADR-0069 decision 5, amendment #147): fail closed is preferred to approvals through a provider nobody chose; component evidence merged with #150, live on k3d in every end-to-end run (configured-but-disabled and ambiguous cases) |

**Finding F14 (medium), fixed.** The k3d install of CI registered its identity provider without an `admin_client`,
so the live scenario skipped the steps that need an approver. WS12 added the admin client and the
`ZERORAY_E2E_APPROVER_*` values in #145, whose `full-e2e` run passed `TestAccessRequest_ApproveUseRevoke`
(self-decision refused, approval, use through the ray, revocation). The expiry runs live in the tour feature
`access-requests.expiry` of every end-to-end run on k3d (#146); the opt-in Go step duplicates it.

### 7.1 Manual procedure: reviewing approvals for self-approval across providers

The approver identity provider rule (row TA3) keeps a second provider from producing an approver, but it cannot
recognise an approver who files a request through a portal account in another provider. An Auditor checks
periodically, or the SIEM reports for review, `access.request_approve` events whose requester's identity provider
(`user.idp_id` of the request) differs from the approver identity provider, and compares the approver (`actor`)
with the requester (`details.user_id`, resolved to the user's display name and email) for the same person. A
differing provider alone is normal (for example contractors) and no finding. A match is revoked at once
(`POST /temporary-grants/{id}:revoke` or Temporary grants in the admin UI) and the approver's role mapping is
reviewed.
