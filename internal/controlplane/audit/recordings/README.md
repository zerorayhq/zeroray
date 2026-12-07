# internal/controlplane/audit/recordings

The recording store of workstream WS9: the control plane side of IF-10 and the recordings area of the Admin
API (specification sections 5.12 and 6.10, [`api/spec/recording.md`](../../../../api/spec/recording.md),
FR-REC-03, FR-REC-04). Decisions: [ADR-0034](../../../../docs/adr/0034-recording-store.md).

| Part | Where |
| --- | --- |
| `RecordingService`: open with a sealed key, chunk acceptance and acknowledgement, close with the audit anchor | `edge.go` |
| Chunk AES-256-GCM, HPKE key sealing, chunk-list hash | `crypto.go` |
| Index tables `recordings`, `recording_chunks` | [`db/migrations/ws9/0014_recordings.sql`](../../../../db/migrations/ws9/0014_recordings.sql) |
| Result and time of the last integrity check (`integrity.verified`, #218) | `handlers.go` (`storeCheck`), [`db/migrations/ws9/0034_recording_integrity_result.sql`](../../../../db/migrations/ws9/0034_recording_integrity_result.sql) |
| `POST /recordings/{id}:replay` (audited start, hashed replay tokens bound to recording, principal and admin session, 1 hour TTL) and the token check of `GET .../stream` | `replay.go`, [`db/migrations/ws9/0016_recording_replay_tokens.sql`](../../../../db/migrations/ws9/0016_recording_replay_tokens.sql) |
| Object storage: S3 (`S3Objects`, minio-go) and in-memory (`MemoryObjects`) | `objects.go` |
| `GET /recordings`, `GET /recordings/{id}`, `DELETE`, `GET .../stream` with ranges, `POST ...:export`, integrity checks, retention | `handlers.go` |
| Master key rotation: `Service.Rewrapper()` re-wraps `recordings.wrapped_key` (`contracts.SealedRewrapper`, name `ws9/recordings`, #131) | `rewrap.go` |
| Jobs: abandoned recordings, retention, expired replay tokens | `service.go` (`Run`) |

## Hosting (WS1)

```go
objs, err := recordings.NewS3(cfg.Recordings.ObjectStorage) // endpoint, bucket, region, keys from a secret
_ = objs.EnsureBucket(ctx)
rec, err := recordings.New(recordings.Deps{
    Pool: pool, Objects: objs, Keys: envelope, Sessions: identity.SessionReader(), Applications: readers,
    Settings: readers, Audit: auditStore, Logger: logger,
    Active: cpMetrics.RecordingsActive, Bytes: cpMetrics.RecordingBytes, // WS10 metric set (ADR-0030)
})
hosted.Recording = rec            // Edge API, IF-10
hosted.RecordingsHandlers = rec   // Admin API, IF-1
go rec.Run(ctx)                   // abandoned recordings, late anchors and retention
```

For master key rotation (FR-CRT-04, #131) register `rw, err := rec.Rewrapper()` with WS11's rotation job.
It needs `Keys` to be the `*envelope.Envelope` (it re-seals with `Reseal`); row keys in `Failed` have the form
`recordings/<id>/wrapped_key`.

The edge gRPC server that hosts `RecordingService` must accept messages of a full chunk: raise its
`grpc.MaxRecvMsgSize` above `MaxChunkPlaintext` plus the GCM tag and framing (4 MiB of plaintext; the default
gRPC limit is 4 MiB in total), as WS1 does in !157.

## Tests

`go test ./internal/controlplane/audit/recordings/` runs against PostgreSQL in Docker: the IF-10 vectors are
recorded through a gRPC server, stored unchanged and anchored; a replay start is audited with its `replay_id`
and the stream returns the sample file only with a valid replay token (a missing or malformed header gets 400; unknown, foreign,
other-caller, other-session and expired tokens get 403 `replay_token_invalid`); a failed start is audited without
a `replay_id`; export is audited; a modified chunk or index is detected; resends, gaps and forged chunks; incomplete and abandoned
recordings; retention and deletion; search. The S3 adapter test runs MinIO from the chart's pinned image
(`docker.io/bitnamilegacy/minio`, override with `ZERORAY_TEST_MINIO_IMAGE`); it fails in CI (`CI` set) and is
skipped elsewhere when the image cannot be pulled.

## Last integrity check (FR-REC-03, #218)

`integrity.verified` in `GET /recordings` and `GET /recordings/{id}` is the stored result of the last integrity
check, with its time in `recordings.integrity_checked_at` (not part of the Admin API): `null` until a check ran,
`true` after a check of every chunk and the audit anchor passed (replay start, export, a stream request without
a range, `Service.Verify`), `false` after any check found a mismatch, a stream range or a body that was
already streaming included. A passed stream range covers only some chunks and is not stored. A failed write
of the result is logged and does not fail the request that ran the check.

Results are ordered by the time their check began, which is what `integrity_checked_at` holds, not by the
time they are written. A result never replaces one from a check that began later, and a pass never replaces
a mismatch from a check that began at the same time or later, so a long full check that passes cannot hide a
mismatch found while it ran. The start times come from the clock of the replica that ran each check, so the
ordering assumes that control plane replicas keep synchronized clocks (NTP), as audit event times already do;
a replica whose clock runs behind can have a newer result ignored until the next check.
