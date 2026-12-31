# internal/contracts

Go interfaces between workstreams, generated-code helpers and the test support every workstream uses until
its dependencies land (specification sections 7.1, 10 and 12; [ADR-0007](../../docs/adr/0007-generated-code-and-fakes.md)).
Owned by WS0 (`contracts-architect`); changes after gate G0 follow [CONTRACTS.md](../../CONTRACTS.md).

| Package | Content |
| --- | --- |
| `contracts` | Hosted service interfaces (`EdgeImplementations`, `VerdictAPI`, `AuditSink`, `ComponentStateSink`, `RevisionNotifier`, `GrantRevoker`, `GrantLookup`, `IssuedCertificateLookup`, `SessionTerminator`, `DataPlaneLinkCloser`, `AdminAuditAppender` for admin audit events written in the caller's transaction), read interfaces for other workstreams' tables (including `UserReader` with `PersonIdentity` and the pure self-decision helpers `SamePerson` and `NormalizeIdentifier` of ADR-0069 decision 5, and the approver identity provider rule `EffectiveApproverIdp`, `AllIdentityProviders` and `ApproverIdpRefusal` of its amendment for issue #147), providers of secret-bearing configuration data (`ServerCertificateSource`, `TrustBundleSource`, `GrantKeySource`, `ConfigSigner`, `CheckpointSigner`, `ApplicationCredentialSource`, `RayKeySource`), the master key rotation hook `SealedRewrapper`, and the generated Admin API split (`AdminHandlers`, one `*Handlers` interface per resource area). |
| `fakes` | In-memory fakes of every API: `StartEdgeAPI`, `StartTunnelDataPlane`, `StartTunnelRay`, `StartAdminAPI`, `StartEnrollAPI`, `StartPortalAPI`, `StartWebhookAPI`; `AdminAudit`, an in-memory `contracts.AdminAuditAppender` that records accepted events. `UserReader`, an in-memory `contracts.UserReader` (`Add`, `Calls`, `Err`) that returns normalised identities. `NewComponentCA`, a fake component CA root with a signer that builds signed `RayRevocation` and `RootRotation` messages (`RootRotationWith` sets signer and trusted set), endorsement signer certificates and ray certificates (ADR-0094). |
| `contracttest` | Conformance suites: `RunREST`, `RunEdge`, `RunTunnelDataPlane`, `RunTunnelRay`, `RunRayTrust`. |
| `protocheck` | Convention checks for Protobuf messages and access to `api/proto/examples`. |
| `oas` | The embedded OpenAPI documents: operations, examples, validation. |
| `tunnelframe` | IF-3 frame reading and writing with the size limits. |
| `apicompat` | Breaking-change check of the public OpenAPI contracts against the last release (ADR-0083), run by `make lint`. |
| `crdgen` | Generator of the operator's CRDs in `api/crd/` and their Go types in `api/gen/go/crd/v1alpha1` from `admin.yaml` and `api/crd/coverage.yaml` (ADR-0085 decisions 4 and 5), run by `make generate`; its tests run the API server's CRD validation, the coverage check and the golden tests of the conversion rules. |
| `raytrust` | A ray's component CA trust anchors (ADR-0094): enrollment CA fingerprints (`ParseFingerprints`, `PinRoots`, `Fingerprint`), the enrollment response (`VerifyEnrollment`), signed ray revocation (`VerifyRayRevocation`), signed root rotation (`Anchors.ApplyRootRotation`, and `Anchors.ApplyRootRotations` for a list in `issued_at` order), the SignedMessage signing input and the `trust.root-rotation` capability. |
| `hostkey` | SSH host key format, fingerprint and report signing input of ADR-0050 (`Parse`, `Fingerprint`, `SigningInput`, `Verify`). |

Generated code from the contracts is in [`api/gen/`](../../api/gen): Go packages `edgev1`, `tunnelv1`, `commonv1`
(Protobuf), `adminapi`, `enrollapi`, `portalapi`, `webhookapi` (OpenAPI) and `v1alpha1` (custom resources of the operator, `api/gen/go/crd/v1alpha1`), and the TypeScript package
`@zeroray/api` in `api/gen/ts`. Regenerate everything with `make generate`.

## Fakes

Every fake starts with one call, stops when the test ends, answers from the contract examples until you
program it, records every call and validates every message against the contract. A request that violates the
contract is refused (REST: 400, or 401 without the documented credentials; gRPC: `InvalidArgument`) and
recorded with its violations. A response you program that violates the contract fails your test.

### Edge API (IF-2, IF-10)

```go
edge := fakes.StartEdgeAPI(t)
edge.Handle(edgev1.AccessService_Authorize_FullMethodName, fakes.Unary(
    func(ctx context.Context, r *edgev1.AuthorizeRequest) (*edgev1.AuthorizeResponse, error) {
        // A policy deny is a decision, not an error status (section 6.2).
        return &edgev1.AuthorizeResponse{Decision: &edgev1.Decision{Outcome: &edgev1.Decision_Denial{
            Denial: &edgev1.Denial{Reason: edgev1.DenyReason_DENY_REASON_POLICY_DENIED}}}}, nil
    }))
client := edgev1.NewAccessServiceClient(edge.Conn())
// ... code under test uses client ...
calls := edge.CallsTo(edgev1.AccessService_Authorize_FullMethodName)
```

Handler builders: `Unary`, `ServerStream`, `ClientStream`, `BidiStream`. `Handle` fails the test when the
builder's message types or streaming kind do not match the method. Without a handler: unary methods return the
first example response; server streams send all example responses and stay open (watch semantics); client
streams read to the end and return the first example; `WriteChunks` acknowledges each chunk's sequence number.
Errors may be gRPC status errors or `problem` errors, which are mapped to status codes.

### Tunnel (IF-3)

Testing a ray (WS5 `tunnelclient`):

```go
dp := fakes.StartTunnelDataPlane(t)
startRay(t, dp.Dial)                 // your ray, dialing through dp.Dial
tun := dp.WaitTunnel(5 * time.Second)       // handshake done; tun.Hello is the ray's Hello
tun.Send(&tunnelv1.ControlMessage{...})     // ConfigUpdate, Revoke, Drain, ...
res, stream, err := tun.OpenStream(ctx, &tunnelv1.StreamOpen{...})
```

Testing the data plane tunnel server (WS5 `tunnelserver`):

```go
c := fakes.StartTunnelRay(t, dialYourServer, nil) // nil sends the example Hello
c.OnStreamOpen(func(o *tunnelv1.StreamOpen) (*tunnelv1.StreamOpenResult, func(net.Conn)) { ... })
c.WaitFor(5*time.Second, func(m *tunnelv1.ControlMessage) bool { return m.GetConfigUpdate() != nil })
```

The tunnel fakes run on in-memory connections without TLS; wrap the connection in `tls.Client` or
`tls.Server` with ALPN `zeroray-tunnel/1` when a test needs it. They answer `Ping` but send none.

Signed ray trust messages (ADR-0094) come from `fakes.NewComponentCA`:

```go
a, b := fakes.NewComponentCA(t, "A"), fakes.NewComponentCA(t, "B")
dp.SetRootRotations([]*commonv1.SignedMessage{a.RootRotation(b, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED, now)})
tun.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Revoke{Revoke: &tunnelv1.Revoke{
	RayRevoked: true, RayRevocation: a.RayRevocation(rayID, now)}}})
```

The fake data plane sends the TrustUpdate after `HelloAck` only to a ray whose `Hello` announces
`trust.root-rotation`. `tun.CloseWith(&tunnelv1.Close{...})` closes with a given `Close` (for example
`CLOSE_CODE_REVOKED` with a signed `ray_revocation`), and `dp.Tunnels()` lists every tunnel, open or closed.

### REST APIs (IF-1, IF-4, IF-6, IF-9)

```go
portal := fakes.StartPortalAPI(t)
portal.Respond("getMe", http.StatusOK, me)       // or portal.On("getMe", func(r *fakes.RESTRequest) fakes.RESTResponse {...})
client, _ := portalapi.NewClientWithResponses(portal.URL+"/api/portal/v1", portalapi.WithHTTPClient(portal.Client))
```

Operations are named by `operationId`. Paths work with or without the server base path. `StartWebhookAPI` also
accepts the outbound `verdictRequest` webhook as `POST /`, so WS3's webhook worker can call it as the external
endpoint.

## Contract test suites

Each suite takes a target, so the same suite that the fake passes in `make test` runs against the real
implementation in its workstream:

| Suite | Real implementation | Workstream |
| --- | --- | --- |
| `RunREST(t, RESTTarget{Contract: oas.Admin, ...})` | Admin API server | WS1 |
| `RunREST(t, RESTTarget{Contract: oas.Portal, ...})` | Portal API in the data plane | WS4 |
| `RunREST(t, RESTTarget{Contract: oas.Enroll, ...})` | Enrollment API and join | WS11 (relay: WS4) |
| `RunREST(t, RESTTarget{Contract: oas.Webhook, ...})` | Verdict API | WS3 |
| `RunEdge(t, EdgeTarget{Conn: ...})` | Edge API server | WS1 with WS2, WS3, WS9, WS11 |
| `RunTunnelDataPlane(t, TunnelDataPlaneTarget{Dial: ...})` | Tunnel server | WS5 |
| `RunTunnelRay(t, start)` | Ray tunnel client | WS5 |
| `RunTunnelDataPlane(t, TunnelDataPlaneTarget{Dial: ..., RootRotations: ...})` | TrustUpdate relay of the tunnel server | WS5 |
| `RunRayTrust(t, RayTrustTarget{...})` (or `ReferenceRayTrust()`) | Ray trust anchors: pin, signed revocation, signed root rotation | WS5 |
| `RunTunnelRay(t, start, WithRayTrust(TunnelRayTrust{...}))` | Ray tunnel behaviour of ADR-0094: capability, unsigned and signed `Revoke` and `Close`, `TrustUpdate` with a bad entry (off until WS5 implements ADR-0094; `start` then launches a fresh ray per call) | WS5 |

`RESTTarget.Authenticate` adds real credentials; `contracttest.DummyCredentials` is enough for fakes. Use
`Skip` for operations that cannot run in your test setup, and say why next to it.

A refusal with a documented status (for example 404 for an example ID your store does not hold) passes by
default, so seed data and list the operations it covers in `RESTTarget.RequireSuccess` (at least the list and
create operations), or `EdgeTarget.RequireOK` for gRPC methods. Otherwise an implementation that refuses every
request would pass. Server streams that stay open without a message for `EdgeTarget.StreamWait` pass unless
they are in `RequireOK`.

## Admin API split

`admin_handlers.gen.go` is generated from the tags in `api/openapi/admin.yaml`. WS1 assembles the server:

```go
handlers := contracts.AdminHandlers{
    PoliciesHandlers:          policyAdmin,   // WS3
    IdentityProvidersHandlers: identityAdmin, // WS2
    // ... every area must be set ...
}
adminapi.HandlerFromMux(adminapi.NewStrictHandler(handlers, middlewares), router)
```

## Request context

WS1's Admin API middleware stores the client context with `contracts.WithRequestSource` before authentication and
the authenticated caller with `contracts.WithPrincipal` after it. Handlers of every workstream read them with
`contracts.RequestSourceFromContext` and `contracts.PrincipalFromContext` for `created_by`/`updated_by` values and for
the actor and source of IF-8 audit events. `ClientIP` is canonical IP text without a port; `UserAgent` is truncated to
1024 characters.
