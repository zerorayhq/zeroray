# ADR-0034: Recording store: index, chunk acceptance, integrity checks and retention

- **Status:** accepted (accepted by orchestrator 2026-11-25)
- **Date:** 2026-11-24
- **Workstream:** WS9
- **Issue:** #113

## Context

Sections 5.12 and 6.10, `api/spec/recording.md` and `api/proto/zeroray/edge/v1/recording.proto` fix the
recording format, the chunk encryption, the key sealing, the object keys and the audit anchor (FR-REC-03,
FR-REC-04). They leave open where the recording key comes from and how it is stored, when a chunk counts as
stored, what happens with gaps, resends, missing chunks and recordings the data plane never closes, how much a
seek has to verify, how retention is computed and how replicas share the jobs.

## Decision

1. **Package and hosting.** `internal/controlplane/audit/recordings` implements `edgev1.RecordingServiceServer`
   (IF-10) and `contracts.RecordingsHandlers` (IF-1) in one `Service`. WS1 hosts it and runs `Service.Run`.
2. **Tables.** `recordings` (one row per recording, the user and application as seen at open time, state
   `recording`, `complete` or `failed`, the anchored `chunk_list_sha256`, the anchor's audit event ID,
   retention) and `recording_chunks` (plaintext SHA-256 and sizes per sequence number). The runtime role has
   `SELECT, INSERT, UPDATE, DELETE`, because retention and administrator deletion remove rows; every removal
   is audited first.
3. **Key.** `OpenRecording` draws a random 32-byte key, seals it to the data plane's one-time X25519 key
   (HPKE as in IF-2) and stores it only wrapped by the master key envelope with associated data
   `"zeroray/recording-key-wrap/v1" || recording ID`, so a wrapped key cannot be moved to another row.
   Deleting the row destroys the key.
4. **Chunk acceptance.** A chunk is decrypted with the derived nonce and associated data and checked against
   `plaintext_sha256` before anything is stored. Then, in one transaction that holds the recording row lock,
   the store checks that the recording is still open and the sequence not yet stored, writes the ciphertext
   unchanged to object storage, inserts the `recording_chunks` row and commits; only then is the chunk
   acknowledged. A stale stream can therefore never overwrite a stored or anchored chunk. Recording IDs are
   accepted in any UUID spelling and used in canonical lowercase form everywhere; object reads are capped at
   the largest chunk size. A sequence number must be the next one;
   an already stored number with the same hash is acknowledged again (resend after a broken stream); a gap, a
   different hash for a stored number, a chunk that fails authentication or a closed recording ends the stream
   with `INVALID_ARGUMENT` or `FAILED_PRECONDITION`.
5. **Closing.** `CloseRecording` writes `access.recording_end` over the stored chunks in sequence order. The
   recording is `complete` when chunks `0` to `final_chunk_count - 1` are all stored; otherwise it is `failed`,
   the event has outcome `failure` and the call returns `FAILED_PRECONDITION`. Closing a finalized recording
   again returns the stored result. A recording without a chunk for 15 minutes is finalized by the job as
   `failed` with reason `error`. No transaction is held across an audit append, which needs its own pool
   connection: under the row lock (with a 5 s `lock_timeout`) the final state, chunk list and the ID of the
   coming `access.recording_end` are committed; the event is appended afterwards. Append is idempotent per
   event ID, so when it fails a repeated close or the job (`ReconcileAnchors`) appends the same event, built
   from the index row. Until then the recording accepts no chunks and replay reports an integrity failure.
   The retention job likewise appends `system.recording_delete` before deleting, without a transaction.
6. **Integrity checks.** Every replay start, stream request or export first checks that the indexed hash list
   matches the index row and the `access.recording_end` event in the audit chain. A replay start
   (`POST /recordings/{id}:replay`) and every export then decrypt and check every chunk before responding; a
   stream request checks the chunks it returns. Chunks are checked again while they are streamed. A failure
   returns 409 and is logged at error level; at a replay start or export it is also audited as `replay` or
   `export` with outcome `failure` and `details.error` `integrity_check_failed`. Raising a dashboard issue needs an issue type in WS10's list and is left to a follow-up.
7. **Retention.** The retention in days is taken at open time from the application, else the settings
   default, else 90 days; `retention_until` is the end time plus that period. Every deletion first claims the
   row with a conditional update that stores the ID and IF-8 JSON of its audit event (`delete_event_id`,
   `delete_event`); only the claimant appends that event (idempotent per ID), then deletes the objects under the
   recording's prefix and the row. Replicas and concurrent requests therefore audit a recording's deletion once.
   An interrupted deletion stays claimed and the job finishes it with the same event; a failing row does not
   block the others. The job writes `system.recording_delete`; an administrator's deletion writes `admin.delete`
   with the recording as `before`, is refused with 409 while the recording is open, and returns 204 when another
   deleter already claimed the recording. The `recording_end` time is clamped between the start and the server
   clock.
8. **Object storage.** `S3Objects` uses `github.com/minio/minio-go/v7` (Apache-2.0) against any S3-compatible
   endpoint, with the endpoint, bucket, region, an optional CA bundle and the access key pair from
   configuration. Surviving the loss of a node (NFR-HA-03) is a property of the object store deployment
   (WS12).
9. **Replay tokens (#125).** `POST /recordings/{id}:replay` writes `admin.replay` with a new
   `details.replay_id` and only then stores the token, so no token exists without its audit entry. A failed
   start (404, 409) issues no token and is audited as `admin.replay` with outcome `failure`, `details.error` and
   no `replay_id`; a 404 for a UUID that is not a UUIDv7 cannot name a recording and is not audited. The token
   is 32 random bytes in base64url; `recording_replay_tokens` keeps only its SHA-256 with the replay ID, the
   recording, the principal type and ID and the admin session (empty for API tokens), and an expiry of at most
   one hour after creation, enforced by a CHECK. `GET /recordings/{id}/stream` requires the token in
   `Zeroray-Replay-Token` on every request, a seek included: a missing or malformed header gets 400; a
   well-formed token is compared with its binding in constant time and refused with 403 `replay_token_invalid`
   without saying why; stream requests write no audit entry except an integrity failure (item 10). Tokens are
   not single use, because the player seeks with many requests. Expired tokens are removed by `Service.Run`,
   and tokens of a deleted recording go with its row. Replay is refused with 404 once a deletion is claimed.
10. **Stream integrity failures are audited.** Recording format section 5 requires every integrity failure on
   replay to be audited. A `GET /recordings/{id}/stream` request that finds a chunk, the index or the anchor
   changed since the replay started returns 409 and writes `admin.replay` with outcome `failure` and
   `details.error` `integrity_check_failed`, without `replay_id` (the schema forbids it on a failure), like a
   failed start. A chunk that changes after the request verified it ends the response body with an error and
   writes the same entry once per request. Only an Auditor or System Administrator with a live token can
   cause these entries, so they cannot be used to flood the log anonymously.

## Consequences

- WS1 wiring: `recordings.New(recordings.Deps{Pool, Objects, Keys: env, Sessions, Applications, Settings,
  Audit: auditStore, Logger, Metrics})`, then `Hosted.Recording` and `Hosted.RecordingsHandlers` and
  `Service.Run` in the background; the S3 settings come from the control plane configuration.
- WS6's recorder can rely on: acknowledgement means durable, resends are safe, and `FAILED_PRECONDITION` on close
  means chunks were missing.
- WS7 starts a replay with `POST /recordings/{id}:replay` (this verifies the whole recording) and passes the
  returned token on every `GET /recordings/{id}/stream` request; seeking with ranges is cheap.
- Verifying a long recording on every playback start costs one pass over its chunks; revisit if playback start
  latency becomes a problem (for example by caching verification per recording).
