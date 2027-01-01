# ZeroRay ray

The ray runs in the internal network next to the targets. It dials out to the data plane on TCP 443
only, enrolls with a one-time token, verifies the access grant and the target allow-list of every stream,
and then connects to the target (specification sections 4.5 and 5.5, FR-CON-01 to FR-CON-05). It has no
listener except the observability endpoints on `127.0.0.1:9090`.

## Configuration

Environment variables (a YAML file named with `-config` or `ZERORAY_CONFIG` works too, ADR-0006). The names
match the Compose file in `deploy/ray/` (agreed with WS12 on #38):

| Variable | Default | Meaning |
| --- | --- | --- |
| `ZERORAY_ENROLLMENT_DATAPLANE_URL` | required | Tunnel host, `https://tunnel.<base-domain>`. |
| `ZERORAY_ENROLLMENT_TOKEN` | | One-time token; needed only for the first start. Environment or `_FILE` only. |
| `ZERORAY_ENROLLMENT_CA_FINGERPRINTS` | | The token's CA fingerprints (`ca_fingerprints` of the enrollment token in the Admin API): one or two lower-case hex SHA-256 values of component CA roots, separated by commas or spaces. When set, the ray pins them at enrollment (see Lifecycle, step 1). Public, not secret; read only at enrollment. |
| `ZERORAY_STATE_DIR` | `/var/lib/zeroray/ray` | Key, certificate, trust anchors and configuration, and the per-grant RDP drives in `drive/` (removed at session end and at start, ADR-0064). Mount a volume; the image creates it owned by UID 65532. |
| `ZERORAY_RAY_SERVER_CA_FILE` | | Extra CA certificates for the tunnel host certificate (development installations without a public certificate). |
| `ZERORAY_RAY_TUNNELS` | `2` | Tunnels kept open. The ray spreads them over the data plane replicas: a tunnel that reaches a replica another tunnel of the ray already holds is redialed (ADR-0080). |
| `ZERORAY_RAY_DRAIN_TIMEOUT` | `30s` | Drain period on SIGTERM when the configuration sets none. |
| `ZERORAY_RAY_HOSTNAME` | host name | Name shown to administrators. |
| `ZERORAY_RAY_GUACD_ADDR` | `127.0.0.1:4822` | guacd for RDP, VNC, SSH and telnet sessions. A literal loopback IP and port (not a host name), because guacd receives target credentials; the release image runs guacd next to the ray (ADR-0035). |
| `ZERORAY_RAY_REMOTE_DISABLED` | `false` | Turn remote sessions off on a ray without guacd: `stream.remote` is not announced and remote streams are rejected as unsupported. |

## Lifecycle

1. First start: the ray generates an ECDSA P-256 key and a credential key, posts the CSR with the
   token to `/enroll/v1/enroll`, and stores the certificate (30 days) in the state directory. It also stores its
   **trust anchors**, the component CA roots it verifies signed configurations, remote parameters, ray
   revocations and root rotations against (`anchors.json`, with a PEM copy in `ca.pem`; ADR-0094). The data plane
   relays the enrollment response, so:
   - With `ZERORAY_ENROLLMENT_CA_FINGERPRINTS` the ray keeps only the roots of the returned CA bundle whose
     fingerprint is pinned, applies the signed root rotations of the response (`root_rotations`) against them,
     and accepts the issued certificate only if it chains to the result. A response without a pinned root, or
     with a certificate from another root, is refused for good (`enrollment refused`): the control plane
     consumed the token when it issued the certificate, so the ray cannot retry with it; create a new token.
     After an emergency CA rotation an older data plane does not relay `root_rotations`, so a pinned ray whose
     token predates the switch refuses the response and its token is used up. Upgrade the data plane, then
     create a new token (it lists the current roots) and enroll again with its fingerprints.
   - Without it the ray trusts every root of the bundle on first use, as rays built before ADR-0094 do.
   A state written by an older ray has only `ca.pem`; its certificates become the trust anchors.
2. It opens its tunnels to the endpoints returned at enrollment, receives its signed configuration and the
   revocation list, and reports health and target probes every 10 seconds. It announces the capability
   `trust.root-rotation`, so the data plane first sends a `TrustUpdate` with the control-plane-signed root
   rotations of the component CA, if any. The ray applies each one that verifies against a root it already
   holds (a new root is added on publish or switch, dropped on withdrawal, and old roots are pruned at
   retirement), writes the anchors to the state directory before it uses them, and logs and skips the others.
   A ray that was offline during a CA rotation's publish window catches up this way at its next connect,
   without a new enrollment (ADR-0094 decision 3). A tunnel whose HelloAck names
   a replica that another tunnel of the ray already holds is closed and redialed, up to 4 times in a
   row; after that it is kept and moved later, make-before-break, once another replica answers
   (checked every 30 seconds, doubling up to 10 minutes; ADR-0080).
3. From two thirds of the certificate lifetime it renews through `/enroll/v1/renew`; established streams
   continue on the old certificate. The renewed certificate must chain to the current trust anchors; a relayed
   renewal never changes them. After a root switch that leaves its certificate on another root (a signed
   rotation applied for the first time as `SWITCHED` or `RETIRED`, emergency or planned) it renews early, after
   a random delay of up to 5 minutes, instead of waiting for two thirds of the lifetime; the switch and its due
   time are kept in `root-switch.json` in the state directory until a renewal succeeds, so a restart neither
   loses nor postpones it, and early renewals are at least 15 minutes apart (FR-CRT-05, ADR-0095). The log line
   `root switch leaves the certificate on another root; renewing early` names the roots. Before any renewal the
   ray waits, for at most one minute, until a tunnel has delivered the data plane's trust state, so a ray that
   was offline during a switch applies it first. A renewed certificate from a root the ray does not hold yet is
   kept in `renewal-pending.json` (the control plane has superseded the old certificate, so discarding it would
   strand the ray) and adopted without another renewal once a signed rotation adds its root; the log lines are
   `... keeping it until a signed root rotation adds that root` and `pending renewed certificate adopted after a
   root rotation added its root`. An unreadable `root-switch.json` or `renewal-pending.json` is logged at start,
   removed and does not stop the ray. After a
   renewal the tunnels are rotated make-before-break: each slot opens a tunnel with the new certificate, then
   the old tunnel gets `Drain` and closes once its last stream ended (at the latest at the old certificate's
   expiry). A stream counts as ended when its handler returns, not at a half-close. A tunnel whose handshake
   overlapped the renewal is rotated as soon as it registers. If the data plane refuses the replacement, the
   old tunnel keeps serving until a replacement is accepted. Signed reports (`SshHostKeyReport`) are not sent
   on a tunnel that still carries a superseded certificate; each skip is logged at Info, at most once a
   minute, with the number of skips held back since the last line.
4. Remote streams (`STREAM_TYPE_REMOTE`, RDP, VNC, SSH and telnet applications) pass the same grant and
   allow-list checks; then WS6's gateway (`internal/ray/remote`) verifies the signed connection
   parameters, opens stored credentials and runs the guacd session. Revoking the session or the ray,
   or removing the application from the group, ends the session (ADR-0029).
   For SSH applications the ray first runs its own SSH key exchange with the target (ADR-0050), so it learns
   the key guacd will check:
   - With a pinned key in the signed parameters, the ray offers only host key algorithms of the pinned type,
     and the image's guacd negotiates the same type, because a preloaded library limits its libssh2 to the
     type of the `host-key` parameter (ADR-0050 decision 11, `deploy/ray/hostkey-pref`). A pin of any
     accepted type therefore works on a target that has several keys, such as an Ed25519 pin on a default
     OpenSSH host. A different key of that type, or no key of that type, is refused with
     `STREAM_REJECT_CODE_HOST_KEY_MISMATCH` and audited as `system.host_key_mismatch`
     (`detected_by: ray_refusal`).
   - Without a pinned key (first use), the ray offers host key algorithms in libssh2's default order (ECDSA,
     Ed25519, RSA), the learned key goes to guacd as `host-key`, and after `StreamAccept`
     the ray sends one `SshHostKeyReport` on that tunnel, signed with the key of the client certificate the
     tunnel presented. The report carries `config_revision`, the revision of the signed configuration the
     stream's application entry (and so the dialed target) was taken from when the stream was checked, and is
     signed over it (signing input v2, ADR-0050 decision 12). The data plane relays it only for a remote stream
     it opened on that tunnel for the same application and grant; the control plane pins the first valid report
     and drops one whose `config_revision` is older than the application's last pin reset, so a ray that has
     not yet applied a target change cannot pin the old target's key.
5. Degraded grace (ADR-0042, NFR-HA-02): a grant past its expiry is still accepted for its signed `dgr`
   seconds only while the newest signed configuration the ray holds was issued at or before the
   grant's expiry, that is while the control plane has not been heard from since. The control plane re-signs
   the configuration every 60 seconds, so behind a healthy control plane this is off. Every stream accepted
   this way is logged with its grant `jti`. Remote sessions get the same grace (the gateway accepts the
   signed parameters for the same extra time).
6. On SIGTERM it drains: no new streams, running ones until the drain timeout.
7. A revoked ray stops and does not reconnect; start it with a new token to enroll it again. The ray stops for
   good only on a control-plane-signed ray revocation that verifies against its trust anchors (in `Revoke` or in
   the `CLOSE_CODE_REVOKED` close of a refused handshake); then it writes the `revoked` marker in the state
   directory. A `ray_revoked` or `CLOSE_CODE_REVOKED` without a verified signature is a claim of that data plane
   only: the ray ends that tunnel, keeps its other tunnels and its identity, and reconnects with backoff. A data
   plane that really refuses the ray keeps refusing it, so it serves no traffic either way (ADR-0094 decision 2).

## Run

```sh
docker run -d --name zeroray-ray \
  -e ZERORAY_ENROLLMENT_DATAPLANE_URL=https://tunnel.access.example.com \
  -e ZERORAY_ENROLLMENT_TOKEN=<token> \
  -v zeroray-ray:/var/lib/zeroray/ray \
  <ray image>
```

Design notes: ADR-0003, ADR-0010, ADR-0015 and ADR-0094.
