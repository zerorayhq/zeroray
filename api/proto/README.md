# Protobuf contracts

This directory is the buf module (see [`buf.yaml`](../buf.yaml) in `api/`) for the gRPC and
framing contracts of section 6 of the [specification](../../docs/spec/zeroray-specification.md).

| Package | Directory | Contract |
| --- | --- | --- |
| `zeroray.edge.v1` | [`zeroray/edge/v1`](zeroray/edge/v1/README.md) | IF-2 Edge API, including the IF-10 `RecordingService` |
| `zeroray.tunnel.v1` | [`zeroray/tunnel/v1`](zeroray/tunnel/v1/README.md) | IF-3 tunnel protocol |
| `zeroray.common.v1` | `zeroray/common/v1` | Types both carry unchanged: `SignedMessage`, `GrantKey`, `GrantFlags`, `AuditRecord`, `TargetProbe` |

## Layout

Section 6 names the locations `api/proto/edge/v1` and `api/proto/tunnel/v1`. With the buf module rooted at
`api/proto`, buf's `PACKAGE_DIRECTORY_MATCH` rule requires the directory to equal the package, so the packages
live under an extra `zeroray/` directory (`api/proto/zeroray/edge/v1`). The package names carry the
product prefix so that generated descriptors never collide with third-party packages named `edge.v1` or
`tunnel.v1`. Recorded in [ADR-0003](../../docs/adr/0003-edge-link-reversed-grpc.md), decision 1.

## Rules

- `buf lint` runs the `STANDARD` and `COMMENTS` rule sets: every service, RPC, message, field, enum and enum
  value has a comment, and the comments cite the specification sections and requirement IDs.
- `buf breaking` uses the `FILE` rule set. It becomes mandatory against `main` for every change after gate G0
  ([CONTRACTS.md](../../CONTRACTS.md)).
- proto3 only; resource IDs are server-assigned UUIDv7 strings in canonical lowercase form and request IDs are
  opaque tokens matching `^[A-Za-z0-9._:-]{1,128}$` (ADR-0005); secrets are never named `*_id` (the portal
  session secret is `session_token`); times and durations use `google.protobuf.Timestamp` and `Duration`;
  cryptographic material is `bytes` (DER for certificates and keys).
- No `go_package` or other language options: buf managed mode sets them in [`buf.gen.yaml`](../buf.gen.yaml).
  Generated Go code is in `api/gen/go/zeroray/...` (ADR-0007).

## Examples

[`examples/`](examples) holds at least one example per RPC request and response and per tunnel message,
in the canonical Protobuf JSON mapping, named `<full message name>.<case>.json`. All byte values are
placeholders (`example-only:...`); no example contains a real key, certificate, token or password.
[`../proto_examples_test.go`](../proto_examples_test.go) parses every example strictly and fails when a message
type, a oneof case or an RPC of the contract packages is not covered by any example.
