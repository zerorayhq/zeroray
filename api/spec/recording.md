# IF-10 Session recording format

- **Contract:** IF-10 (specification sections 5.12 and 6.10)
- **Parties:** data plane recorder (WS6), control plane `RecordingService` and recording store (WS9 store,
  WS1 hosting), admin UI player (WS7), retention job (WS9)
- **Requirements:** FR-ACC-08, FR-REC-01, FR-REC-02, FR-REC-03, FR-REC-04, section 8.2
- **Related contracts:** IF-2 `RecordingService` in `api/proto/edge/v1` (transport, key wrapping), IF-7
  (what the channel carries), IF-8 (`access.recording_start`, `access.recording_end`, `admin.replay`,
  `admin.export`, `system.recording_delete`), IF-1 (recording endpoints)
- **Samples and vectors:** [`testdata/recording/`](testdata/recording/), checked by
  [`../spec_recording_test.go`](../spec_recording_test.go)

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Overview

A recording is one file of Guacamole protocol instructions, written by the data plane while it relays an
IF-7 channel. The data plane splits the file into chunks, encrypts each chunk with the recording's key and
sends it to the control plane through `RecordingService.WriteChunks`. The control plane stores the
ciphertext in object storage, keeps the plaintext hash of every chunk, and anchors the hash list in the
audit chain. Concatenating the decrypted chunks in sequence order yields the recording file, which the
admin UI plays with the `guacamole-common-js` session recording player and which an export returns as is.

## 2. Recording file

The file is UTF-8 text: a sequence of complete Guacamole instructions (`<length>.<value>` elements, lengths
in Unicode code points, `,` between elements, `;` after each instruction), with no separators between
instructions. Recommended file extension for exports: `.guac`; media type `application/octet-stream`.

### 2.1 Structure

```text
zeroray-recording-header,...;     first instruction, exactly once
<frame group>                         one or more
...
zeroray-recording-end,...;        last instruction, exactly once
```

**Header** (first instruction):

```text
zeroray-recording-header,<format>,<recording_id>,<session_id>,<application_id>,<user_id>,<protocol>,<mode>,<started_at>;
```

| Argument | Value |
| --- | --- |
| `format` | `1` for this version of the format |
| `recording_id` | Recording UUID from `OpenRecording` |
| `session_id` | Session record ID (never the session secret) |
| `application_id` | Application UUID |
| `user_id` | ZeroRay user UUID |
| `protocol` | `rdp`, `vnc`, `ssh` or `telnet` |
| `mode` | `on` or `required` |
| `started_at` | UTC time of timestamp offset 0, RFC 3339 with exactly three fractional digits |

**Frame groups.** A frame group is the sequence of instructions the data plane relayed between two server
`sync` instructions, ending with the `sync`. Its last instruction is the **timestamp instruction**:

```text
sync,<offset>;
```

where `offset` is the number of milliseconds between `started_at` and the moment the data plane relayed the
server's `sync`, measured with a monotonic clock. Offsets are non-negative integers and never decrease. The
data plane replaces the server's own `sync` timestamp with this offset in the recording only; the live
channel keeps the server's value, because the browser echoes it back.

**End** (last instruction):

```text
zeroray-recording-end,<reason>,<ended_at>;
```

`reason` is a session end reason from IF-8 (`user_disconnect`, `target_closed`, `revoked`, `idle_timeout`,
`logout`, `policy_denied`, `recording_failed`, `ray_lost`, `error`); `ended_at` is UTC, RFC 3339 with
three fractional digits, and is not earlier than `started_at` plus the last offset. Before writing the end
instruction the data plane closes any open frame group by writing `sync,<offset>;` with the current offset,
so the instruction before the end is always a `sync`.

### 2.2 What is recorded

| Recorded | Not recorded |
| --- | --- |
| Every server instruction forwarded to the browser after the IF-7 filter, in relay order (drawing, streams, `size`, `name`, `cursor`, server `mouse`, `clipboard` and `file` streams that the grant allows, `error`) | Server instructions dropped by the filter |
| Browser `key` instructions (keysym, pressed) | Browser `size`, `touch`, `sync`, `nop`, `ack`, `disconnect` |
| Browser `mouse` instructions (x, y, button mask; three arguments, distinguishing them from the two-argument server `mouse`) | Browser `clipboard`, `file`, `put`, `get`, `blob`, `end`, `argv` (prompted credentials are never recorded) |
| The rewritten `sync` timestamp instructions | Channel-internal instructions (empty opcode) and `zeroray-` control instructions other than the header and the end |

Browser input instructions are written at the position where they arrived between server instructions, so
their time resolution is the frame group they fall into. Keystrokes typed into a remote session, including
passwords typed on the target, are part of the recording; the recording notice (FR-REC-02) tells the user so.

The player ignores the `zeroray-recording-header` and `zeroray-recording-end` opcodes and the
browser input instructions it has no handler for; the admin UI reads the header for display.

## 3. Chunks

- A chunk is a byte range of the recording file that contains only complete instructions.
- The first chunk starts with the header; chunks follow each other without gaps or overlap; the last chunk
  ends with the end instruction. Empty chunks are never sent.
- A chunk is at most **4 MiB (4,194,304 bytes)** of plaintext and spans at most **5 seconds**. The data plane
  closes the current chunk and starts a new one before appending an instruction when either:
  1. appending it would make the chunk larger than 4,194,304 bytes, or
  2. 5 seconds or more have passed since the first instruction of the current chunk was appended.

  The data plane also closes a non-empty chunk by timer when 5 seconds pass without a new instruction. A
  single instruction larger than 4,194,304 bytes is a recording failure (IF-7 never relays one).
- **Sequence numbers** start at 0 for the chunk with the header and increase by 1. `CloseRecording` carries
  the final chunk count, which equals the last sequence number plus 1.
- The test vectors apply rule 2 with the recorded `sync` offsets as the clock.

## 4. Encryption

Each recording has its own random 32-byte key, generated by the control plane in `OpenRecording` and
delivered to the data plane wrapped (HPKE, as defined with the `OpenRecording` message in IF-2). The data
plane keeps the key in memory only and discards it after `CloseRecording`.

Each chunk is encrypted once with AES-256-GCM:

| Input | Value |
| --- | --- |
| Key | The recording key (32 bytes) |
| Nonce (12 bytes) | 4 zero bytes followed by the sequence number as an unsigned 64-bit big-endian integer |
| Additional data | The ASCII bytes `zeroray/recording/v1`, followed by the 16 raw bytes of the recording UUID, followed by the sequence number as an unsigned 64-bit big-endian integer |
| Plaintext | The chunk bytes |
| Output | Ciphertext followed by the 16-byte tag; this is the `ciphertext` field of `WriteChunks` |

- The nonce is derived, never transmitted. Because a key belongs to exactly one recording and a sequence
  number is used once, a nonce never repeats under a key.
- A chunk is encrypted exactly once. A retransmission after a lost acknowledgement resends the identical
  ciphertext; the data plane MUST NOT re-encrypt different plaintext under a sequence number it has sent.
- The additional data binds every chunk to its recording and position: a chunk moved to another recording
  or another position fails authentication.
- `WriteChunks` also carries `plaintext_sha256`, the SHA-256 of the chunk plaintext (32 raw bytes). The
  control plane decrypts each chunk on receipt, checks the hash, and only then acknowledges the sequence
  number. It stores the ciphertext unchanged.

## 5. Integrity anchoring

- The control plane keeps the ordered list of plaintext hashes in the recording's index row.
- On `CloseRecording` (or when the control plane closes a recording that the data plane abandoned) it writes
  the audit event `access.recording_end` (IF-8) with `chunk_count` and

  ```text
  chunk_list_sha256 = lowercase_hex( SHA-256( h_0 || h_1 || ... || h_(n-1) ) )
  ```

  where `h_i` is the 32-byte plaintext SHA-256 of chunk `i`. With zero chunks it is the SHA-256 of the empty
  string.
- On replay and export the control plane decrypts every chunk, recomputes its hash, compares it with the
  index, and recomputes `chunk_list_sha256` against the audit event. Any mismatch, missing chunk or failed
  GCM authentication stops the replay with an integrity error, raises a dashboard issue, and is audited.
- `access.recording_start` is written when `OpenRecording` succeeds. In mode `required` the session starts
  only after the chunk with sequence 0 is acknowledged; acknowledgements stopping for more than 10 seconds
  end the session (IF-7 close code `4412`).

## 6. Storage, retention and access

- Object keys: `recordings/<recording_id>/<sequence as 10-digit zero-padded decimal>.chunk`, one object per
  chunk, holding the `WriteChunks` ciphertext. The recording key is stored wrapped under the PKCS#11-held
  master key (NFR-SEC-04), in the index row.
- Retention: configurable in settings, per application override optional, **default 90 days** after the
  recording's end. A control plane job deletes expired recordings (objects, index row, wrapped key) and
  writes `system.recording_delete` per recording. An administrator deleting a recording writes
  `admin.delete` with target type `recording`. Deleting the wrapped key makes any leftover object copies
  unreadable.
- Access: only Auditors and System Administrators may list, replay or export recordings (FR-REC-04). Each
  replay writes `admin.replay`, each export `admin.export`, and no byte of a recording is served without one of
  them. A replay starts with `POST /recordings/{id}:replay` (IF-1), which writes `admin.replay` with
  `details.replay_id` and returns a replay token bound to the recording and the caller, valid for at most
  1 hour. `GET /recordings/{id}/stream` serves the decrypted, verified file for the player, supports byte ranges
  for seeking, and refuses every request without a valid token for that recording and caller, whatever its
  `Range`: a missing or malformed header gets 400, a well-formed token that is unknown, expired or issued for
  another recording or caller gets 403 `replay_token_invalid`. After the token expires the player starts a new replay (a
  new `admin.replay` entry). A failed start issues no token and no `replay_id`. A 404 or 409 is audited as
  `admin.replay` with outcome `failure` and without `details.replay_id`; a 403 from role enforcement is handled
  like every other RBAC denial and is not an `admin.replay` entry. `POST /recordings/{id}:export` returns the same bytes as a
  download. Replay and export are separate operations so the audit log tells them apart (ADR-0005).

## 7. Samples and test vectors

| File | Content |
| --- | --- |
| [`ssh-sample.guac`](testdata/recording/ssh-sample.guac) | Synthetic SSH session, mode `required`: terminal drawn with rectangles and glyph images, typed commands as `key` input, ended by `user_disconnect` |
| [`vnc-sample.guac`](testdata/recording/vnc-sample.guac) | Synthetic VNC session, mode `on`: desktop fill, cursor, tile images, `copy`, browser and server `mouse`, a few keys, ended by `target_closed` |
| `*.chunks.json` | For each sample: the TEST-ONLY key (`SHA-256("zeroray TEST-ONLY recording key: " || file name)`), recording ID, every chunk's sequence number, plaintext SHA-256 and base64 ciphertext, final chunk count and `chunk_list_sha256` |

The test parses both samples and checks every rule of section 2 that a file can show, re-derives the chunk
split from section 3, decrypts every chunk with the nonce and additional data of section 4, checks that a
wrong nonce or a wrong sequence in the additional data fails, and recomputes the hashes of section 5. The
samples are synthetic and small; they contain no real session data. To regenerate after a deliberate change:

```sh
go test ./api -run TestRecordingSamples -args -update-recording-vectors
```
