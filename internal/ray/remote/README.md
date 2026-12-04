# internal/ray/remote (WS6)

Ray side of the remote access gateway (specification section 5.6, IF-7 section 3 steps 6 and 7,
ADR-0029). `Gateway.Prepare` verifies the control-plane-signed `RemoteConnectionParameters` against the grant
and opens the HPKE-sealed stored credentials; `Session.Run` reads the initial size, performs the guacd
handshake from the signed parameters only and relays the session, replacing guacd error texts with status
names.

Until guacd's first `sync` the relay holds back browser input that guacd 1.6 cannot take before it has connected
to the target (ADR-0074, issue #154): it keeps the latest `size` and sends it right after that `sync`, and drops
`mouse` and `touch`. guacd's VNC plugin otherwise dies with SIGSEGV on a resize or pointer event that arrives
during the RFB handshake. Until then the ray also sends guacd a `nop` every second, so a connection process
of guacd that died is noticed, and a session that guacd closes before its first frame without an `error` (and
without a `disconnect` from either side) ends with `error` 512 (`Server error`) and the log line
`remote: guacd ended the session before the first frame`.
`remote: first frame from guacd` logs the time from `ready` to the first frame.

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
sent as the known_hosts line `<host> <algorithm> <base64>` (a plain host entry matches any port). guacd 1.6
sets no host key algorithm preference, so its libssh2 1.11 alone negotiates in its default order: ECDSA
(nistp256, 384, 521), then Ed25519, then RSA (rsa-sha2-512, rsa-sha2-256, ssh-rsa), and refuses as a mismatch
any `host-key` of another type. The ray image therefore preloads `deploy/ray/hostkey-pref` into guacd, which
limits the host key algorithms of guacd's SSH connection to the type of the `host-key` line (ADR-0050
decision 11, issue #71), so a pin of any accepted type works on a target that has several keys. A guacd
without that library (for example a separately run `guacamole/guacd`) still refuses a pin of a type it
does not prefer; it never accepts another key.

The ray announces `stream.remote` in `Hello` once this is wired. guacd must listen on the ray's
loopback (WS12 image or pod sidecar).

## Testing against a real guacd

`TestRealGuacdFirstSync_FR_ACC_03_FR_ACC_06` runs `Prepare` and `Run` with stored credentials against a real
guacd and a sample target of `deploy/targets`, and waits for guacd's first `sync` (the check of the browser
flow B). Like the browser, it sends a resize and pointer motion right behind the initial size, the input that
crashed guacd's VNC plugin before ADR-0074 (issue #154). It fails on `error` and on `required`: the data plane
drops a `required` when the application stores credentials (IF-7 section 3.2), so guacd would wait and the
session would show nothing. It is skipped unless
the variables below are set:

```sh
docker network create zr-remote
docker build -f deploy/targets/Dockerfile --target vnc -t zeroray/target-vnc:ci deploy/targets
docker run -d --name target-vnc --network zr-remote -e TARGET_PASSWORD=<at least 12 characters> zeroray/target-vnc:ci
docker run -d --name guacd --network zr-remote -p 127.0.0.1:4822:4822 docker.io/guacamole/guacd:1.6.0
ZERORAY_TEST_GUACD_ADDR=127.0.0.1:4822 ZERORAY_TEST_TARGET=vnc=target-vnc:5900 \
  ZERORAY_TEST_TARGET_PASSWORD=<the same password> go test -run TestRealGuacd ./internal/ray/remote/
```

`ZERORAY_TEST_TARGET` is `protocol=host:port` as guacd resolves it (rdp, vnc, ssh or telnet; user `demo`).
For SSH, `ZERORAY_TEST_HOST_KEY` is the pinned target key (for example
`docker exec target-ssh cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub`); without it `Run` refuses the session.
A plain `guacamole/guacd` negotiates only the target's ECDSA key, so pinning the Ed25519 or RSA key needs
guacd with the host key preference library of the ray image (ADR-0050 decision 11): either the ray image's
guacd, or the plain image with the library built from `deploy/ray/hostkey-pref/hostkey_pref.c` mounted and
`-e LD_PRELOAD=<path of the library>`. With it, Ed25519, ECDSA and RSA pins of the sample target pass and a
wrong Ed25519 key is refused; without it only the ECDSA pin passes (issue #71).
