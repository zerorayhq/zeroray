# internal/ray/remote (WS6)

Ray side of the remote access gateway (specification section 5.6, IF-7 section 3 steps 6 and 7,
ADR-0029). `Gateway.Prepare` verifies the control-plane-signed `RemoteConnectionParameters` against the grant
and opens the HPKE-sealed stored credentials; `Session.Run` reads the initial size, performs the guacd
handshake from the signed parameters only and relays the session, replacing guacd error texts with status
names.

## Wiring (WS5, internal/ray/agent and cmd/ray)

```go
gw := remote.New(remote.Options{
    GuacdAddr:     "127.0.0.1:4822",
    RayID:   func() string { return state.Identity().RayID },
    CredentialKey: state.CredentialKey,
    Verify: func(m *commonv1.SignedMessage, t string) ([]byte, error) {
        return agent.VerifySigned(m, t, state.CAPool())
    },
    Logger: logger,
})

// In HandleStream, for STREAM_TYPE_REMOTE after the grant checks:
sess, code, msg := gw.Prepare(open.GetRemoteParameters(),
    remote.Binding{JTI: claims.JTI, AppID: claims.AppID, ExpiresAt: claims.ExpiresAt,
        Clipboard: claims.Clipboard, FileTransfer: claims.FileTransfer},
    remote.Target{Protocol: app.GetProtocol(), Host: app.GetTargetHost(), Port: app.GetTargetPort()})
// code != UNSPECIFIED: reject with code and msg.
// Otherwise register the stream, write StreamAccept, then sess.Run(ctx, conn);
// cancelling ctx (revocation) ends the session.
```

Prepare accepts parameters up to 30 seconds after their expiry, matching the IF-5 clock skew, plus
`Binding.Grace`. Grace is the degraded-mode extension (ADR-0042, NFR-HA-02) that the agent's `VerifyGrant`
applied to this grant: the grant's `dgr` claim when the configuration `issued_at <= exp` rule holds. The agent
sets it only when `VerifyGrant` applied it; Prepare never decides grace itself, clamps it to 0..300 s, and
still requires the parameters to match the grant's jti, application and expiry. It relies on
the agent's `VerifyGrant` having checked the grant (signature, expiry, revocation, group) first; it must not be
called for a stream whose grant was not verified.

SSH host keys (ADR-0050): `Session.PinnedHostKey` returns the signed `ssh_host_key` (checked with
`hostkey.Parse` in Prepare, else PARAMETERS_INVALID) for the agent's own key exchange, and
`Session.UseHostKey(key) error` hands it the verified or learned key; it refuses a malformed key and, when a key
is pinned, any other key (`ErrHostKeyMismatch`). `Run` refuses an SSH session that has no host key, because guacd
would connect without verifying the target. guacd reads `host-key` with
`libssh2_knownhost_readline` and checks it against `hostname`, so the contract form `<algorithm> <base64>` is
sent as the known_hosts line `<host> <algorithm> <base64>` (a plain host entry matches any port). guacd sets
no host key algorithm preference, so libssh2 1.11 negotiates in its default order: ECDSA (nistp256, 384,
521), then Ed25519, then RSA (rsa-sha2-512, rsa-sha2-256, ssh-rsa). The key handed to guacd must be of the
type it will negotiate, otherwise guacd refuses the session as a mismatch.

The ray announces `stream.remote` in `Hello` once this is wired. guacd must listen on the ray's
loopback (WS12 image or pod sidecar).
