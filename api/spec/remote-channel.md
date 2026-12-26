# IF-7 Remote session channel

- **Contract:** IF-7 (specification section 6.7)
- **Parties:** remote client in the browser (WS6 `web/remote-client`, embedded by WS8), data plane bridge
  (WS6 `internal/dataplane/remote`), ray protocol gateway (WS6 `internal/ray/remote`)
- **Requirements:** FR-ACC-03, FR-ACC-05, FR-ACC-06, FR-REC-01, FR-REC-02, FR-POL-04, FR-IDN-06, section 4.4,
  section 8.4
- **Related contracts:** IF-3 (`StreamOpen` of type `remote`), IF-5 (grant flags), IF-6 (launch), IF-10
  (recording)

The remote session channel is a WebSocket between the browser and the data plane that carries Guacamole
protocol instructions as text. The data plane relays the instructions to a `remote` stream in a ray
tunnel, where the ray's protocol gateway (`guacd`) speaks RDP, VNC, SSH or telnet to the target. The
browser never chooses a target, a port or connection parameters.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Endpoint

```text
wss://portal.<base-domain>/remote/v1/connect?application=<application-id>
Sec-WebSocket-Protocol: zeroray-remote.v1
```

- `application` is the application UUID. No other query parameter is defined; the data plane ignores
  unknown ones.
- Authentication is the portal session cookie. The data plane MUST check that the `Origin` header equals
  `https://portal.<base-domain>` exactly; this is the cross-site WebSocket hijacking defense in place of a
  CSRF token, which a browser cannot attach to a WebSocket handshake.
- The data plane answers with an HTTP error and no upgrade only in these cases:

  | Condition | Response |
  | --- | --- |
  | `Origin` missing or not the portal origin | `403` |
  | `zeroray-remote.v1` not offered in `Sec-WebSocket-Protocol` | `400` |
  | Not a valid WebSocket upgrade request | `400` |
  | Rate limit exceeded (section 8.3) | `429` |

  Every other failure happens after the upgrade, with a close code from section 5, so that the client can
  show a message (browsers do not expose the HTTP status of a failed upgrade).
- The server selects the subprotocol `zeroray-remote.v1`. A future incompatible version gets a new
  subprotocol name and a new path segment (`/remote/v2/`).

## 2. Framing

- Every WebSocket message is a **text** message containing one or more complete Guacamole instructions. An
  instruction never spans two messages. Binary messages are a protocol violation.
- Instruction syntax: elements separated by `,`, terminated by `;`. Each element is
  `<length>.<value>`, where `<length>` is the decimal number of Unicode code points in `<value>`. The first
  element is the opcode. Example: `4.size,4.1280,3.720;`
- The data plane parses every instruction in both directions, to filter, to record (IF-10) and to re-pack
  messages. It does not interpret drawing instructions.
- Limits for browser-to-server traffic: one instruction at most 8192 bytes encoded; one WebSocket message at
  most 65536 bytes. Exceeding either closes the channel with `4400`. Server-to-browser messages are at most
  1 MiB; the data plane splits larger batches at instruction boundaries.

### 2.1 Channel-internal instructions

The empty opcode (`0.`) is reserved for the channel itself and is never forwarded to the ray, recorded
or counted as user activity.

| Direction | Instruction | Meaning |
| --- | --- | --- |
| server to browser | `0.,36.<channel-id>;` | First message after the upgrade. `channel-id` is a UUID that names this channel in logs and audit details. |
| browser to server | `0.,4.ping,<n>.<timestamp>;` | Keepalive; the data plane answers with the identical instruction. |
| server to browser | `0.,4.ping,<n>.<timestamp>;` | The data plane MAY send its own keepalive; the browser answers with the identical instruction. |

The browser sends a keepalive at least every 5 seconds while the channel is open. A channel that receives no
message from the browser for 20 seconds is closed with code `4504` (section 5).

### 2.2 ZeroRay control instructions

Opcodes that start with `zeroray-` are defined by this contract. They travel only between the browser and
the data plane and are never forwarded to the ray.

| Direction | Instruction | Meaning |
| --- | --- | --- |
| server to browser | `zeroray-recording,<mode>,<state>;` | Recording notice and indicator, section 4. `mode` is `on` or `required`. `state` is `notice`, `active` or `interrupted`. |
| browser to server | `zeroray-recording-ack,<mode>;` | The user acknowledged the recording notice. `mode` repeats the mode of the notice. |
| server to browser | `zeroray-status,<state>;` | Connection progress for the client UI: `authorizing`, `waiting` (decision pending, section 3), `connecting`, `connected`. |

A browser that receives an unknown `zeroray-` opcode ignores it. The data plane drops unknown
`zeroray-` opcodes from the browser.

## 3. Channel lifecycle

```text
browser                        data plane                         ray / guacd
   | -- upgrade --------------------> |
   | <-- 0.,36.<channel-id>; -------- |
   | -- size,<w>,<h>,<dpi>; --------> |   (first instruction, within 10 s)
   | <-- zeroray-status,authorizing |
   |                                  | -- Authorize (IF-2) --> control plane
   | <-- zeroray-recording,<m>,notice;   (only if recording is on or required)
   | -- zeroray-recording-ack,<m>; |   (within 120 s)
   |                                  | -- OpenRecording, first chunk acknowledged (IF-10)
   | <-- zeroray-status,connecting |
   |                                  | -- StreamOpen(remote, grant, signed params, size) --> |
   |                                  | <-------------------------- StreamAccept ------------- |
   |                                  |                            handshake with guacd, connect to target
   | <-- zeroray-recording,<m>,active;  (only if recorded)
   | <-- zeroray-status,connected  |
   | <== Guacamole instructions =====> | <======== Guacamole instructions =================> |
```

1. **Open.** After the upgrade the data plane sends the channel ID.
2. **Initial size.** The first instruction from the browser MUST be `size,<width>,<height>,<dpi>` (handshake
   form, three arguments). Bounds: width and height 64 to 8192 pixels, DPI 48 to 480. Missing within 10
   seconds, out of bounds, or any other instruction first closes with `4400`.
3. **Authorization.** The data plane resolves the session from the cookie (none or expired: close `4401`),
   checks that the application is a remote application (`rdp`, `vnc`, `ssh`, `telnet`), and calls
   `Authorize`. An unknown application, a non-remote application and a deny all close with `4403`, so a user
   cannot tell a hidden application from a missing one (FR-POL-01). A `pending` decision sends
   `zeroray-status,waiting` and waits up to the webhook timeout (default 10 seconds); still pending
   closes with `4409`, and the client MAY reconnect.
4. **Recording notice** (FR-REC-02), only when the application's recording mode is `on` or `required`: see
   section 4. Without an acknowledgement within 120 seconds the channel closes with `4408`.
5. **Recording start** (FR-REC-01): the data plane opens the recording (IF-10). In mode `required` it waits
   for the acknowledgement of the first chunk; failure or 10 seconds without it closes with `4412`. In mode
   `on` a failure to open the recording does not block the session; the indicator shows `interrupted`.
6. **Stream.** The data plane opens an IF-3 stream of type `remote` with the grant, the control-plane-signed
   connection parameters from the `Authorize` result and the initial size. `StreamReject`, no healthy
   ray or a failed target connection closes with `4502`.
7. **Handshake.** The ray performs the Guacamole handshake with `guacd` from the signed parameters
   only (protocol, host, port, credentials, security options, `disable-copy`/`disable-paste`, drive and
   SFTP switches derived from the grant flags) and the initial size. The ray consumes the handshake,
   including guacd's `ready` instruction; after `StreamAccept` the stream carries only instructions of the
   running session. Browser input cannot reach the handshake.
8. **Relay.** The data plane relays instructions in both directions under the filter of section 3.1 and
   copies them into the recording when recorded.
9. **End.** Section 5.

### 3.1 Instructions the browser may send

After step 2, the data plane forwards a browser instruction to the ray only if it appears in this
table and its condition holds. Everything else is dropped silently (and counted in the metric
`zeroray_dataplane_remote_instructions_dropped_total`, see `observability.md`), except where the table
says to answer.

| Opcode | Arguments | Condition | Category |
| --- | --- | --- | --- |
| `size` | width, height (2 arguments) | Bounds as in step 2 | Display size |
| `mouse` | x, y, button mask | none | Input |
| `touch` | id, x, y, radius x, radius y, angle, force | none | Input |
| `key` | keysym, pressed (`0` or `1`) | none | Input |
| `sync` | timestamp | none | Flow control (acknowledges a server frame) |
| `nop` | none | none | Keepalive |
| `disconnect` | none | none | The data plane ends the session (close `1000`) |
| `clipboard` | stream, mimetype | Grant flag `clipboard` | Clipboard (opens a browser stream) |
| `file` | stream, mimetype, filename | Grant flag `file_transfer` | File upload (opens a browser stream) |
| `put` | object, stream, mimetype, name | Grant flag `file_transfer` and the object index was announced by the server in an allowed `filesystem` instruction | File upload into a shared drive (opens a browser stream) |
| `get` | object, name | Same as `put` | Directory listing or download request |
| `blob` | stream, base64 data | The stream was opened by an allowed browser `clipboard`, `file` or `put` and is not ended | Stream data |
| `end` | stream | Same as `blob` | Stream end |
| `ack` | stream, message, status | The stream was opened by a server instruction that was forwarded to the browser | Acknowledgement of server stream data |
| `argv` | stream, mimetype, name | Only after the server sent `required` naming the parameter, only for `username`, `password` and `domain`, and only when the application's credential mode is `prompt` (FR-ACC-06) | Credential prompt answer (opens a browser stream) |
| `zeroray-recording-ack` | mode | Only during the notice step | Control (not forwarded) |

- **Dropped stream openers.** When the data plane drops a browser `clipboard`, `file`, `put` or `argv`
  because its condition fails, it answers the browser with `ack,<stream>,<message>,771;` (status 0x0303,
  forbidden), so the client does not wait. Later `blob` and `end` for that stream index are dropped.
- **Stream tracking.** The data plane keeps the set of open stream indices per direction and the object
  indices announced by `filesystem`, so `blob`, `end`, `ack`, `put` and `get` can be checked. A stream index
  is free again after `end` (browser streams) or after the final `ack` or `end` (server streams).
- **Never forwarded** from the browser, among others: `select`, `connect`, `audio`, `video`, `image`,
  `timezone`, `name` (handshake), `pipe`, `args`, `required`, `error`, and every
  drawing instruction. `argv` outside the condition above is dropped, because it would let the browser
  change connection parameters.

### 3.2 Filtering server instructions

The data plane forwards server instructions unchanged, with these exceptions driven by the grant flags:

| Server instruction | Condition to forward | When the condition fails |
| --- | --- | --- |
| `clipboard` (and its `blob`, `end`) | Grant flag `clipboard` | Dropped; the data plane answers the ray with `ack,<stream>,<message>,771;` |
| `file` (and its `blob`, `end`) | Grant flag `file_transfer` | Same |
| `filesystem`, `body` (and their `blob`, `end`) | Grant flag `file_transfer` | Same; dropped `filesystem` objects are never announced to the browser |
| `required` | Application credential mode `prompt` and only parameters `username`, `password`, `domain` | Dropped; the session continues without the prompt |

The ray enforces the same flags a second time through the `guacd` parameters it derives from the
grant (section 8.4: defense in depth). A flag change takes effect with the next grant: the data plane applies
the flags of the grant it currently holds, so a renewal with fewer flags restricts a running session.

## 4. Recording notice and indicator (FR-REC-02)

- The portal learns the recording mode and the notice text in the user's language when it launches the
  application (IF-6 `POST /applications/{id}:launch`). It shows the notice and lets the user decide before it
  opens the channel.
- The data plane enforces the acknowledgement: when the application's recording mode is `on` or
  `required`, it sends `zeroray-recording,<mode>,notice;` after authorization and opens no stream until
  the browser answers `zeroray-recording-ack,<mode>;` with the same mode. A client that never sends the
  acknowledgement never gets a session.
- After the recording has started, the data plane sends `zeroray-recording,<mode>,active;`. The client
  MUST show a recording indicator from then until the channel closes.
- In mode `on`, if recording fails during the session (chunk acknowledgements stop for more than 10
  seconds), the data plane sends `zeroray-recording,on,interrupted;`; the session continues and the
  client shows that recording stopped. If recording later resumes in a new recording, it sends `active`
  again.
- In mode `required`, a recording failure closes the channel with `4412` (FR-REC-01).
- When the mode is `off`, no `zeroray-recording` instruction is sent.

## 5. Closing the channel

The data plane closes the WebSocket with one of these codes. The close reason is a short English text of at
most 123 bytes for logs; clients choose their own localized message from the code. Before closing, the data
plane closes the IF-3 stream, ends the recording (`CloseRecording` with the matching reason) and writes the
`access.session_end` audit event.

| Code | Name | Sent when | Audit `session_end` reason |
| --- | --- | --- | --- |
| `1000` | Normal | The target or the user ended the session (`disconnect`, guacd closed after logout on the target) | `user_disconnect` or `target_closed` |
| `1001` | Going away | The data plane replica is shutting down or draining | `error` |
| `4400` | Protocol violation | Bad instruction syntax, binary message, size limits, wrong first instruction | `error` |
| `4401` | Not authenticated | No session, session expired (absolute lifetime) | `logout` |
| `4403` | Forbidden or revoked | Deny at connect time, unknown or non-remote application, revocation pushed through `WatchRevocations`, failed `RenewGrant`, logout or administrative termination of the session | `revoked`, `policy_denied` or `logout` |
| `4408` | Idle timeout | No user input for the session idle timeout (FR-IDN-06), or no notice acknowledgement within 120 seconds | `idle_timeout` |
| `4409` | Decision pending | The decision stayed `pending` past the webhook timeout; the client may reconnect | none (the deny is audited as `access.deny`) |
| `4412` | Recording required | Mode `required` and the recording could not start or failed during the session | `recording_failed` |
| `4429` | Too many requests | The per-user decision limit (specification section 8.3) refused `Authorize` after the upgrade; the client may reconnect after a few seconds | none (the start of the user's lockout is audited as `auth.lockout` with `details.scope` `user`) |
| `4500` | Internal error | Unexpected data plane failure | `error` |
| `4502` | Target unavailable | No healthy ray, `StreamReject`, target unreachable, tunnel lost during the session, stored credentials unavailable after the retry of section 6.1, SSH host key mismatch (`STREAM_REJECT_CODE_HOST_KEY_MISMATCH`, close reason `SSH host key mismatch`) | `ray_lost` or `target_closed`; `error` for unavailable stored credentials and for a host key mismatch |
| `4504` | Browser unresponsive | No message from the browser for 20 seconds (keepalive missing) | `error` |

- **Idle.** User input means the instructions `key`, `mouse`, `touch`, `size`, `clipboard`, `file`, `put`,
  `get`, `blob` and `argv`. Keepalives, `sync`, `nop` and `ack` do not count. Each user input instruction
  also counts as activity for the user's session idle timer.
- **Revocation timing.** The data plane closes the channel within 2 seconds of receiving a revocation that
  covers the session or grant.
- **guacd errors.** A Guacamole `error` instruction from the server is forwarded to the browser before the
  close, so the client can show the protocol-level reason. Error messages from `guacd` MUST NOT contain
  credentials; the ray replaces any message text with the status code name if in doubt.
- The browser closes with `1000` when the user leaves the session view.
- **SSH host keys.** An SSH application's host key is pinned on first use (section 5.6, ADR-0050). The
  ray learns the key with its own key exchange before `guacd` starts, passes it to `guacd` as the
  `host-key` parameter, and refuses the stream with `STREAM_REJECT_CODE_HOST_KEY_MISMATCH` when the signed
  parameters carry another key (audited as `system.host_key_mismatch`). When the parameters carry no key it
  sends a signed IF-3 `SshHostKeyReport` after `StreamAccept`, which the data plane relays to the control plane
  (IF-2 `TelemetryEvent.ssh_host_key_report`); the pinning rules are on that message. The report carries
  `config_revision`, the revision of the ray configuration whose application entry the ray dialed, inside
  the signature; the control plane drops a report from a revision older than the application's last pin
  reset, so a ray that still runs the configuration from before a target change cannot pin the old target's
  key (ADR-0050 decision 12). A report with `config_revision` 0, from a ray built before the field, is checked
  without this rule. The browser sees a mismatch as close code `4502`.

## 6. Security requirements

- Credentials stored for an application (FR-ACC-06) travel inside the signed connection parameters only
  as `SealedCredentials` (section 6.1). They are decrypted only in a ray, never reach the data plane
  in plain text and never reach the browser at all.
- Prompted credentials travel browser to ray inside `argv` streams; the data plane MUST NOT log or
  record `argv` instructions or their `blob` data.
- The data plane logs instruction counts and opcodes at debug level only, never instruction arguments.
- The channel ID, session record ID (`session_id`), application ID and request ID appear in logs and audit
  details; the session token never does.

### 6.1 Stored credentials

The data plane relays the signed `RemoteConnectionParameters` (IF-3) and could read anything in them, so
stored credentials are encrypted to the rays of the application's group (ADR-0003 decision 9):

1. **Ray credential keys.** With every certificate request (IF-4 enroll and renew) a ray
   generates a P-256 key pair used only for this purpose and proves possession of it, bound to the CSR. The
   control plane records the public key with the issued certificate. Its key ID is base64url without
   padding of the first 16 bytes of SHA-256 over the 65-byte uncompressed public key.
2. **Sealing.** For every `Authorize` and `RenewGrant` of a stored-credential application the control
   plane serializes `RemoteCredentials`, encrypts it once with AES-256-GCM under a fresh random 32-byte
   content key (nonce of 12 zero bytes; additional data `zeroray/remote-credentials/v1`, 0x00, grant
   `jti`, 0x00, application ID), and seals the content key with HPKE (RFC 9180 base mode, DHKEM(P-256,
   HKDF-SHA256), HKDF-SHA256, AES-256-GCM; info `zeroray/remote-credentials-key/v1`; additional data
   grant `jti`, 0x00, application ID, 0x00, ray ID) to the current credential key of every ray
   of the group that is not revoked and holds a valid certificate. The hybrid form keeps the parameters
   well below the 64 KiB `StreamOpen` limit for groups of any practical size: each recipient adds about
   140 bytes.
3. **Binding.** Both additional data values contain the grant `jti` and the application ID, so a sealed
   copy cannot be moved to another grant or application, and the recipient additional data contains the
   ray ID, so a copy cannot be relabeled for another ray. The whole message is also covered by
   the control plane signature.
4. **Opening.** The ray looks for a recipient entry with its own ray ID and the key ID of one
   of its credential keys, opens the content key with HPKE, opens the ciphertext and parses
   `RemoteCredentials`. It rejects the stream with `STREAM_REJECT_CODE_CREDENTIALS_UNAVAILABLE` when no
   entry matches or either open fails, and it never logs the credentials or the content key.
5. **Ray selection.** For a stored-credential application the data plane prefers rays that
   have a recipient entry. When a ray answers `CREDENTIALS_UNAVAILABLE` (for example, it enrolled after
   the grant was issued), the data plane calls `Authorize` again for fresh parameters and
   retries once; a second failure closes the WebSocket with close code `4502` (section 5) and ends the session
   and recording with the audit `session_end` reason `error`.
6. **Key lifetime.** After a renewal the control plane seals only to the new credential key. The ray
   keeps each credential private key in its state volume until the certificate issued with it has expired,
   so parameters sealed shortly before a renewal still open. A revoked ray receives no further copies
   (FR-CON-05).

The test vector in [`testdata/remote-credentials/vectors.json`](testdata/remote-credentials/vectors.json)
fixes the byte layout; `api/spec_remote_credentials_test.go` opens it with Go `crypto/hpke`.
