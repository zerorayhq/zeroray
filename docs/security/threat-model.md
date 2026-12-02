# Threat-model review (gate M2)

Structured review of the threat model required by section 8.4 of the specification: STRIDE per interface
contract (IF-1 to IF-10) and, for every threat of the section 8.4 table, the automated test or documented
manual procedure that verifies its mitigation. Owner: WS13. The penetration-style test pass of phase 3 builds on
this review.

- **Reviewed revision:** `main` at 904f0f4 (25 November 2026); finding status refreshed at daeddec (26 November 2026), plus the open merge requests named where a
  mitigation depends on them.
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
| T1 | Stolen session cookie replayed from another device | WS13 security test | `test/e2e/security_test.go` `TestSecurity_StolenSessionCookie` (cookies copied into a browser with another user agent are re-authorized against the policy and denied; the deny is audited against the victim's session; the victim keeps access). Context hash: `internal/policy/grant` `TestContextHashVectors`; re-authorization on change: `internal/dataplane/edge/pep.go`; idle timeout: `internal/controlplane/identity` `TestTimeouts`, `internal/dataplane/remote` `TestIdleTimeout_FR_IDN_06` | verified (simulated run passes; counts once the live run in "Helm install on k3d" passes) |
| T2 | Compromised data plane opens streams to arbitrary targets | WS5 unit and e2e test | `internal/ray/agent` `TestMaliciousDataPlane_NFR_SEC_03`, `TestGrantVectors_FR_CON_04`, `TestGrantShape_NFR_SEC_03`, `TestRemoteStreamRejected_NFR_SEC_03`, `TestRemoteStreamWithoutGateway_NFR_SEC_03`, `TestDegradedGrace_NFR_HA_02`; `internal/ray/remote` `TestPrepareRejectsForgedParameters_FR_ACC_06`; live flow A (`application of a group without ray is not served through another group`) | verified |
| T3 | Rogue ray joins a group | WS11 e2e test | `internal/controlplane/pki` `TestEnrollOncePerToken`, `TestEnrollConcurrentOnce`, `TestEnrollRateLimit`, `TestTokenRevokeAndLifetime`, `TestRevokedRay`; `internal/controlplane/core/adminapi` `TestRayRevocationRevokesCertificates`, `TestDeleteRayLeavesNoValidCertificate`; `internal/dataplane/tunnelserver` `TestRayRevocation_FR_CON_05`; live flow C (`FR-CON-02 token is single use`) | verified |
| T4 | Rogue data plane joins with a stolen join token | WS11 e2e test | `internal/controlplane/pki` `TestDataPlaneJoin` (`replica_revoked`, `token_revoked`), `TestJoinConcurrentSameToken`, `TestJoinConcurrentReplica`; `internal/controlplane/core/edgelink` `TestJoinDoesNotBypassEdgeLinkVerification`; `cmd/controlplane` `TestDataPlaneJoinOverEdgeLink`; `internal/dataplane/edge` `TestEdgeLinkPinsControlPlane`; recovery runbook [data-plane-join-tokens.md](../operations/data-plane-join-tokens.md) | gap: IF-1 has no per-replica revocation operation, and there is no live e2e scenario yet (finding F1, high) |
| T5 | Server-side request forgery through application definitions | WS1 API test | targets are dialed only by rays (`test/e2e/harness/sim` `TestRequestsReachTheTargetOnlyThroughTheRay`; the control and data plane have no target dialer); role check on target changes: `internal/controlplane/core/rbac` `TestMatrixMatchesSection59`, `TestMiddlewareEnforcesMatrix`; audit and credential clearing on target change: `internal/controlplane/core/adminapi` `TestTargetChangeClearsCredentials`, `TestAuditInSameTransaction` | verified |
| T6 | Privilege escalation between admin roles | WS1 contract test | `internal/controlplane/core/rbac` `TestMatrixMatchesSection59` (every endpoint and role of section 5.9), `TestMiddlewareEnforcesMatrix`, `TestMiddlewareStoresContractPrincipal`; admin UI role checks in the WS7 Playwright suite (`web/admin/e2e`) | verified for API tokens; admin login with role mappings is open (WS2 !134, finding F5) |
| T7 | Audit log tampering by a database administrator | WS9 test | `internal/controlplane/audit` `TestChainVectors`, `TestStore` ("verify detects tampering"), `TestCheckpoints` ("tampering detected"), `TestCheckpointSignatureVectors_FR_AUD_03`, `TestCheckpointIndexAppendOnly_FR_AUD_03` | partial: the control plane signs checkpoints and runs the verification job since WS1 !197 (`cmd/controlplane` `TestAuditAndRecordingsWired`, PKCS#11 suite); export to SIEM waits for WS9 !126 (finding F4, high) |
| T8 | Clipboard or file exfiltration from remote sessions | WS6 e2e test | `internal/dataplane/remote` `TestBrowserFilterDropsDisabledTransfers_FR_ACC_05`, `TestServerFilterDropsDisabledTransfers_FR_ACC_05`, `TestClipboardDisabledEndToEnd_FR_ACC_05`, `TestForgedHandshakeCannotChangeTarget_FR_ACC_06`; `internal/ray/remote` `TestHandshakeEnablesAllowedTransfers_FR_ACC_05`, `TestHandshakeFromSignedParametersOnly_FR_ACC_06` | partial: verified at component level against guacd; the channel is mounted on the portal host (WS4 !120), and the live flow B scenario (!189) has not run yet (finding F3) |
| T9 | Policy bypass through webhook outage | WS3 test | `internal/policy` `TestWS3Table` (`verdict/error default deny`, `pending/on_pending deny`, default `on_pending` is pending and denies), `TestParseRejects`; outage issue: WS10 issue detection (`internal/controlplane/observability`, "webhook failing"); wiring: `cmd/controlplane` `TestWebhookWiring` | verified: webhook endpoints, worker and verdict API are wired into the control plane since WS1 !188 (ADR-0041) |
| T10 | Supply chain | WS12 CI checks | pinned Go and npm dependencies (`go.sum`, `package-lock.json`); the guacd base of the ray release image pinned by digest, the base images of `cmd/*/Dockerfile` by tag only; non-root and read-only root filesystem: `deploy` `TestZeroRayContainersHardened_NFR_OPS_01` and the k3d install check; network policies: `deploy` `TestNetworkPolicies_NFR_SEC_05` | gap: no SBOM and no image signing yet; the `cmd/*/Dockerfile` base images not pinned by digest; the control plane image is `debian:trixie-slim` (cgo and PKCS#11) and the ray release image is based on guacd (ADR-0035), so neither is distroless (finding F2, high); F13: the guacd base image (Alpine 3.18, libssl1.1) is end of life |

## 2. Security requirements (NFR-SEC)

| Requirement | Evidence on `main` | Status |
| --- | --- | --- |
| NFR-SEC-01 TLS 1.3 everywhere, TLS 1.2 only toward legacy targets | `cmd/dataplane` `TestPublicListenerTLS13`; `internal/platform/mtls` `TestServerConfigTLS13Only`, `TestMutualTLS13`, `TestLegacyTargetClientConfig`; `internal/platform/app` `TestServerTLS`, `TestObservabilityListenerTLS`; the e2e harness itself refuses anything below TLS 1.3 (`test/e2e/harness` `Transport`) | verified |
| NFR-SEC-02 no component in the internal network accepts inbound connections from the DMZ or the internet | rays dial out only (IF-3); the control plane dials the data planes (`cmd/controlplane` `TestDataPlaneJoinOverEdgeLink`, `deploy` `TestControlPlaneEdgeLinkTargets_NFR_HA_01`); network policies: `deploy` `TestNetworkPolicies_NFR_SEC_05` and the k3d install check that a data plane pod cannot reach PostgreSQL, the control plane or Keycloak | verified on the single-cluster profile; the split topology (NFR-OPS-03) is not delivered yet |
| NFR-SEC-03 a compromised data plane cannot reach targets without a control-plane-signed grant | T2 | verified |
| NFR-SEC-04 secrets encrypted at rest with a key held outside the database | `internal/controlplane/core/adminapi` `TestStoredCredentialsSealed`; `internal/platform/envelope` `TestMasterKeyRotation`; `internal/controlplane/core/store` `TestMasterKeyMarker`; `cmd/controlplane` `TestPINRejectedInConfigFile`; the PKCS#11 suite against SoftHSM2 (`make test-pkcs11`) | verified |
| NFR-SEC-05 no connection from the DMZ into the management network | edge link dialed by the control plane (`internal/controlplane/core/edgelink` `TestJoinConnection`, `TestJoinDoesNotBypassEdgeLinkVerification`); `deploy` `TestNetworkPolicies_NFR_SEC_05`, `TestKeycloakLoadBalancerPath_NFR_SEC_05` | verified on the single-cluster profile |

## 3. STRIDE per contract

### IF-1 Admin API (administrators and automation to control plane; management network)

| STRIDE | Threat | Mitigation and evidence | Finding |
| --- | --- | --- | --- |
| S | Stolen or guessed API token | 256-bit tokens stored as SHA-256, role-scoped, expiring; rate limit on bearer failures: `internal/controlplane/identity` `TestAPITokens`, `TestSessionTokenHashLookups`, `TestBearerRateLimit` | |
| T | Lost update by concurrent administrators | `ETag`/`If-Match` on every mutable resource: `internal/controlplane/core/adminapi` `TestOptimisticConcurrency` | |
| R | Administrator denies a change | Every change is audited in the same transaction: `TestAuditInSameTransaction`, `TestAuditReachesAuditStore` | |
| I | Target credentials or IdP secrets read back | Write-only fields, envelope encryption under the PKCS#11 master key: `TestStoredCredentialsSealed`, `internal/platform/envelope` `TestMasterKeyRotation` | |
| D | Expensive list queries | Cursor pagination with a limit (contract) | low: no load test yet (NFR-PERF-01 harness is a WS13 phase 2 item) |
| E | Policy Administrator changes targets, Auditor writes | Declarative role matrix: `internal/controlplane/core/rbac` `TestMatrixMatchesSection59`, `TestMiddlewareEnforcesMatrix` | F5 (admin login) |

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
| E | A join token used to enroll a ray, or the reverse | Separate token kinds: `TestTokenRevokeAndLifetime`, `TestDataPlaneJoin` | F1 |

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
| S | Login CSRF, mix-up or code injection | PKCE, `state`, `nonce`, exact redirect URIs: `internal/controlplane/identity` `TestLoginRejections`, `cmd/controlplane` `TestIdentityAuthCSRF`; handoff ticket single use: `internal/dataplane/edge` `TestHandoffTicketSingleUse` | F10: the ticket is not yet bound to the launching browser (ADR-0043 is contract only), so the login CSRF accepted in ADR-0022 remains |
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
| E | — | Same as S | F3 (no live flow B yet) |

### IF-8 Audit event schema (all emitters to the audit store and SIEM)

| STRIDE | Threat | Mitigation and evidence | Finding |
| --- | --- | --- | --- |
| S | An emitter sets chain fields | `TestEmitterMustNotSetChainFields` | |
| T | Rows changed or deleted in PostgreSQL | Hash chain and signed checkpoints (T7) | F4 |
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
| E | Policy with an MFA requirement bypassed | `amr`/`acr` from the ID token: `test/e2e/security_test.go` `TestSecurity_MFAPerPolicy` | F7 |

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
| F1 | high | Section 8.4 requires per-replica revocation of data planes, but IF-1 has no operation for it. An attacker who compromises a DMZ replica, or joins one with a stolen join token, keeps a valid cluster certificate until it expires (at most 7 days); the stopgap in [data-plane-join-tokens.md](../operations/data-plane-join-tokens.md) (remove the replica from the dialed targets, delete its pod) does not invalidate it. No live scenario for "rogue data plane joins with a stolen join token" either. | contract change in IF-1 (WS0), implementation WS1 and WS11, then the WS13 live scenario; raised on #39, tracked in #128 | open |
| F2 | high | Section 8.4 requires an SBOM per image and signed images; neither exists. The base images of `cmd/*/Dockerfile` are pinned by tag only (guacd is pinned by digest). The data plane and the plain ray image are distroless; the control plane image (`debian:trixie-slim`, needed for cgo and PKCS#11) and the ray release image with guacd (ADR-0035) are not. | WS12, #124 | open, scheduled for gate M3 |
| F3 | medium | Clipboard and file-transfer enforcement and the forged-handshake defense are verified against guacd at component level only. Live flow B (!189) cannot pass yet: the control plane does not send the signed remote connection parameters in `Authorize` and `RenewGrant` (#137). | WS3 #137, then WS13 (flow B in four browsers) | open |
| F4 | high | Section 8.4 requires signed audit checkpoints exported to a SIEM. Since WS1 !197 the control plane signs checkpoints and runs the verification job, but nothing is exported, so tampering by a database administrator who also controls the checkpoint table is detected only by the hash chain and an offline copy. | WS9 !126 and its checkpoint export follow-up (FR-AUD-04) | open, scheduled for gate M2 |
| F5 | medium | Admin login with role mappings and the break-glass account are not on `main`; role separation is verified for API tokens only. | WS2 !134 (FR-ADM-02) | open |
| F6 | low | Webhook endpoints, worker and verdict callback were merged but not wired into the control plane. | WS1 !188 | fixed |
| F7 | medium | MFA per policy (FR-IDN-04) depends on the identity provider sending `amr` or `acr`. The bundled Keycloak realm sends `amr` since WS0 !173 and WS12 !174; `TestSecurity_MFAPerPolicy` gives live evidence once the next "Helm install on k3d" run passes it. | WS0 !173, WS12 !174, then WS13 | fixed in the realm, live evidence pending |
| F8 | low | IF-6 does not define the data plane error page statuses and codes. | WS0/WS4; raised on #39 | open |
| F9 | low | IF-8 access events do not record the data plane replica, which limits forensic review after a replica compromise. | orchestrator (phase 2 contract-change candidate); decision on #39 | deferred |
| F10 | medium | The cross-host handoff ticket is single use but not yet bound to the launching browser (ADR-0043 is contract only), so the login CSRF accepted in ADR-0022 remains. | WS4 #53, implemented in WS4 !210 (approved, not merged) | open, closes when !210 merges |
| F11 | medium | Session recording was not wired into the control plane (no Edge API recording service, recordings endpoints answered 501). | WS1 !197 (test of the Edge API service in !208) | fixed |
| F12 | medium | The ray enforces a pinned SSH host key when its stream parameters carry one (`internal/ray/remote/params.go`, guacd `host-key`), but no key is ever reported or stored: nothing pins a key on first use and nothing sends one, so an attacker on the network path between the ray and an SSH target can impersonate the target and receive stored credentials. | contract change #138 (IF-3, IF-1), then WS5, WS1, WS3 and WS6 | open |
| F13 | medium | The ray release image with guacd (ADR-0035) is built on the guacd 1.6.0 base image, which is Alpine 3.18 (end of life) with libssl1.1 (end of life). Security fixes for the TLS library and the base system no longer arrive, and guacd handles untrusted protocol data from targets. | WS12 for the image (raised by WS12 in !224; no dedicated issue yet); WS6 for guacd compatibility with a supported base | open |

Three high findings are open: F1, F2 and F4. Each must be fixed or accepted in writing by the owner before gate
M3 (section 10 WS13), as must every high finding of the phase 3 security test pass.

## 5. Residual risks accepted by design

- **Replay from the same device context.** A stolen cookie replayed from the same client address and user agent
  (for example behind the same NAT with a copied user agent string) is not distinguishable from the victim; the
  idle timeout, the absolute lifetime and continuous evaluation limit the window (section 8.1, browser row).
- **Compromised control plane.** Full compromise: it holds the IdP secrets, the grant signing key, the CA keys,
  the target credentials and the audit log (section 8.1). Mitigations: management-network isolation with no
  internet exposure and minimal ingress (NFR-SEC-02, NFR-SEC-05), keys in a PKCS#11 token (NFR-SEC-04), role
  separation (T6), and audit checkpoints exported to a SIEM so that tampering after the fact is detectable (T7;
  not delivered yet, finding F4).
- **Compromised data plane.** It can read and alter traffic of active sessions and replay live grants until
  `exp`, or `exp + dgr + 30 s` if it also withholds configuration (section 8.1, ADR-0042).
- **Ray host.** A compromised ray gains its network position; small ray groups and
  revocation limit the reach (section 8.1).

## 6. Manual procedures

- **Compromised data plane replica:** [operations/data-plane-join-tokens.md](../operations/data-plane-join-tokens.md).
- **Audit chain verification after a suspected database compromise:** run `GET /api/admin/v1/audit-events:verify`
  for the suspected period as an Auditor and compare the latest checkpoint with the copy held outside the
  database (SIEM once FR-AUD-04 is delivered).
- **Supply chain (until F2 is fixed):** before a release, check that the chart's image references point to
  images the project's pipeline built from `main` in its private registry.
