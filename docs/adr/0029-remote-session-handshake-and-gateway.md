# ADR-0029: Remote session handshake, shared codec and guacd parameters

- **Status:** proposed
- **Date:** 2026-11-24
- **Workstream:** WS6
- **Issue:** #104

## Context

IF-7 (`api/spec/remote-channel.md`) says that the data plane opens the IF-3 `remote` stream "with the grant,
the control-plane-signed connection parameters and the initial size", and that the ray consumes the
whole Guacamole handshake before `StreamAccept`. `StreamOpen` has no field for the initial display size, and
the WS5 tunnel server's `OpenStream` writes `StreamOpen` and reads the result in one call, so the data plane
cannot send anything between the two. The specification is also silent on where the shared Guacamole codec
lives, on the order of the close steps when a revocation must end a session within 2 seconds, on which
`protocol_options` the ray passes to guacd, and on how a host key pinned "on first use" reaches the
control plane.

## Decision

1. **Initial size after the accept.** `StreamAccept` on a `remote` stream means that the ray verified
   the grant and the signed parameters and opened the stored credentials (so `PARAMETERS_INVALID` and
   `CREDENTIALS_UNAVAILABLE` still arrive as `StreamReject` and the retry of IF-7 section 6.1 works). The
   first bytes the data plane writes on the accepted stream are exactly one instruction
   `size,<width>,<height>,<dpi>;` with the IF-7 bounds. The ray reads it within 10 seconds (at most 64
   bytes), then dials guacd and performs `select`, `args`, `size`, `audio`, `video`, `image` and `connect`
   from the signed parameters and its configuration, and consumes `ready`. Only then does it relay further
   stream bytes to guacd. A failure after the accept (guacd unreachable, handshake refused) is reported as a
   Guacamole `error` instruction with a status name as text, then the stream closes; the data plane forwards
   it and closes the channel with `4502`. No contract change is needed; the IF-7 text should be aligned
   (step 6 and 7 and the lifecycle diagram).
2. **Data plane reads the parameters without verifying them.** The data plane parses the signed
   `RemoteConnectionParameters` payload only to learn `credentials_mode` for the `argv` and `required` filter.
   The ray is the verifier.
3. **One codec.** The Guacamole encoder and parsers live in `internal/dataplane/remote/guac` (standard library
   only). The ray imports it. Both directories are WS6 paths; the package carries no data plane logic.
4. **Close order.** On every channel end the data plane closes the IF-3 stream, sends the WebSocket close frame,
   then closes the recording (bounded wait of 5 seconds for outstanding acknowledgements) and writes
   `access.session_end`. IF-7 section 5 lists the recording and audit steps "before closing"; sending the close
   frame first keeps the 2-second revocation bound even when the recording store is slow. The audit event and
   `CloseRecording` still follow within seconds.
5. **guacd parameters.** The ray builds the guacd parameter set itself:
   - target `hostname` and `port` from the ray's signed configuration only (FR-CON-04);
   - credentials from the opened `SealedCredentials` only; prompt mode sends none and lets guacd ask;
   - `disable-copy` and `disable-paste` from the clipboard flag; RDP `enable-drive`, `disable-upload`,
     `disable-download`, SSH `enable-sftp`, `sftp-disable-upload`, `sftp-disable-download` from the file
     transfer flag; RDP drives live under the ray state volume per grant; printing, audio input and VNC
     SFTP are always off;
   - SSH `host-key` from `ssh_host_key` when set;
   - from `protocol_options` only the names on a per-protocol allow-list of display and terminal settings
     (`internal/ray/remote/params.go`). Names that choose a target, carry credentials, enable a
     transfer channel, write files or configure guacd's own recording are never taken from there; ignored
     names are logged by name only.
   The effective flags are the logical AND of the grant flags and the signed parameter flags; a mismatch is
   rejected as `PARAMETERS_INVALID`.
6. **guacd error text.** The ray replaces the text of every guacd `error` instruction with the Guacamole
   status name, so no target or guacd message can carry a credential to the browser or the logs.
7. **Host key on first use is open.** (Superseded by ADR-0050.) Until a channel exists to report a learned host key to the control plane,
   an SSH application without `ssh_host_key` connects without pinning. Raised on #104 as a contract gap
   (proposal: an IF-3 control message from the ray, relayed to the control plane, which stores the key
   once and signs it into later parameters).

## Consequences

- WS4 mounts `remote.Handler` on the portal host for `/remote/v1/` and calls `ApplyRevocations` and `Shutdown`;
  WS5 dispatches `STREAM_TYPE_REMOTE` to `remote.Gateway` (`Prepare` before `StreamAccept`, `Run` after) and
  announces the `stream.remote` capability; WS12 provides guacd on the ray's loopback. These are
  requested on #104.
- The data plane can tell a ray-side failure from a target close only by the `error` instruction; both end
  with `4502` or `1000` as IF-7 section 5 lists.
- If a later IF-3 version adds the size to `StreamOpen`, decision 1 becomes a compatibility path for the
  previous protocol version.
