# internal/dataplane/remote (WS6)

Data plane side of the remote access gateway: the IF-7 remote session channel
(`api/spec/remote-channel.md`) and the IF-10 recorder (`api/spec/recording.md`).

| File | Content |
| --- | --- |
| `guac/` | Guacamole instruction codec shared with the ray (ADR-0029 decision 3) |
| `channel.go`, `relay.go` | WebSocket endpoint, lifecycle (size, authorize, notice, recording, stream, relay, close) |
| `filter.go` | Instruction filter of IF-7 sections 3.1 and 3.2 (FR-ACC-05, FR-ACC-06) |
| `recorder.go` | Recording file, chunking, AES-256-GCM per chunk, `WriteChunks` acknowledgements (FR-REC-01) |
| `metrics.go` | `zeroray_dataplane_remote_*`, `grant_renewals_total`, `recording_chunks_total` |

## Wiring (WS4, cmd/dataplane)

```go
h := remote.NewHandler(remote.Deps{
    PortalOrigin:   func() string { return "https://" + cfg.PortalHost() },
    SessionToken:   portalSessionCookie,          // value of the portal session cookie
    RequestContext: requestContextFromRequest,    // client IP from PROXY protocol, UA, request ID
    Application:    configStore.Application,      // current edge configuration
    Auth:           edgev1.NewAuthServiceClient(link),
    Access:         edgev1.NewAccessServiceClient(link),
    Recording:      edgev1.NewRecordingServiceClient(link),
    OpenStream:     tunnelServer.OpenStream,
    Allow:          rateLimiter.allow,
    Audit:          telemetry.Emit,
    Metrics:        remote.NewMetrics(registry),
    Logger:         logger,
})
// Portal host: route "/remote/v1/" to h.
// WatchRevocations: also call h.ApplyRevocations(batch).
// Shutdown or drain: call h.Shutdown() (channels close with 1001).
```

The ray enforces revocation too and can close the stream a moment before the data plane applies the same
revocation; IF-3 carries no reason for that close. A stream that ends without guacd's `disconnect` or an
`error` therefore waits up to 1 second for a revocation or grant expiry before the channel ends as a target
close, so the browser sees 4403 (access revoked) whichever side applied the revocation first. A clean target
end is not delayed, and a revocation that arrives during the wait ends the channel at once.

The handler owns the whole IF-7 lifecycle, including grant renewal for the channel, so the HTTP PEP's grant
cache is not involved. Tests: `go test -race ./internal/dataplane/remote/...` (contract tests against the
Edge API fakes; a recorded session takes about 10 seconds because of the `required` timeout case).

With stored credentials the filter drops a guacd `required` (IF-7 section 3.2). guacd then waits for an answer
and the session draws nothing while the channel stays open, so the first dropped `required` of a channel is
logged at warning level with the parameter names only (`remote: target asked for credentials, prompt
dropped ...`). It points to stored credentials that lack a value guacd needs, typically the password.
