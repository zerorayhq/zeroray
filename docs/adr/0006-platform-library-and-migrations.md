# ADR-0006: Platform library, migrations runner and skeleton binaries

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS0
- **Issue:** #8

## Context

Section 10 (WS0) asks for a shared platform library (configuration, logging, metrics registry, mutual TLS
helpers, envelope cryptography, error model), a baseline migrations runner and three skeleton binaries.
Sections 5.11, 5.14, 7.1, 8.2 and 9 fix the outcomes (JSON logs with request IDs, `/healthz`, `/readyz` and
`/metrics` on a separate port, TLS 1.3, SPIFFE-style component identities, AES-256-GCM envelope encryption
under a PKCS#11 master key, forward-only SQL migrations ordered by `db/migrations/SEQUENCE.md`, PostgreSQL 16,
Testcontainers, cgo only in the control plane). They do not fix the configuration format, the libraries, the
format of `SEQUENCE.md`, how concurrent replicas migrate, or where the metrics registry lives, given that
`internal/platform/metrics/` belongs to WS10. `api/spec/observability.md` fixes metric names, log fields and
health semantics; this ADR follows it.

## Decision

1. **Package layout** under `internal/platform/`:
   `config` (loader and shared types), `logging` (slog JSON, request IDs, redaction), `telemetry` (Prometheus
   registry and handler), `health` (liveness and readiness), `mtls` (TLS configurations and identities, plus
   `mtls/mtlstest` for test certificates), `envelope` (envelope encryption and key providers), `problem`
   (error model), `migrate` (migrations runner), `pgtest` (Testcontainers PostgreSQL for tests) and `app`
   (wiring for binaries, plus `app/apptest` for startup tests). The metrics **registry** is in `telemetry`,
   because `internal/platform/metrics/` is owned by WS10 for the metric **definitions**; WS10 registers its
   collectors on the `*telemetry.Registry` each binary creates.
2. **Configuration** is an optional YAML file (`-config` flag or `ZERORAY_CONFIG`) overridden by
   environment variables named `ZERORAY_<YAML_PATH>` (for example `ZERORAY_SERVER_LISTEN_ADDR`). Every
   variable also has a `_FILE` form that reads the value from a file, which is how Kubernetes secrets (database
   URL, PKCS#11 PIN) are supplied. Unknown YAML keys are errors. Each binary's config struct has a `Validate`
   method; a listener without a certificate is rejected (NFR-SEC-01). YAML is decoded with
   `go.yaml.in/yaml/v3` (MIT and Apache-2.0), already in the module graph. A field tagged
   `zeroray:"env-only"` (the PKCS#11 PIN) is refused when the YAML file sets it, so that secret can only
   come from the environment or a `_FILE` secret (NFR-SEC-04, FR-CRT-04); the error names the variable, not
   the value. Fields tagged `zeroray:"secret"` (database URLs) may come from the file but are redacted
   like env-only fields when logged. `config.LogValue` renders a configuration struct by its YAML keys with
   those fields replaced by `[REDACTED]`; every configuration type that holds a secret implements
   `slog.LogValuer` with it, so logging a whole configuration is safe.
3. **Logging** uses `log/slog`'s JSON handler. Attribute keys are matched case-insensitively against the
   default or configured sensitive words (`secret`, `password`, `passphrase`, `token`, `private_key`,
   `api_key`, `authorization`, `cookie`, `credential`, `access_grant`, `ticket`, `database_url`, `pin`,
   `dsn`, `hmac`, `csrf`, `browser_binding` and a few more; plus the exact keys `code`, `state`, `nonce` and
   `code_verifier` of the OIDC callback, which match only as the whole key so `status_code` stays
   visible): a word longer than four characters matches anywhere in the
   normalized key (so `session_token`, `refreshToken` and `X-Api-Key` are redacted), a short word matches only
   as a whole word of the key split at `-`, `_`, `.`, spaces and camelCase (so `pin` hides `pkcs11_pin` but
   not `shipping`). `session_id`, `request_id` and other record IDs are not secrets and stay visible; secrets
   are never named `*_id` (ADR-0005). Matches are replaced with `[REDACTED]`. The request ID travels in the
   context and is added to every record by a handler wrapper. Request IDs are generated as UUIDv7;
   `logging.TrustedMiddleware` adopts an incoming `X-Request-ID` only when a caller-supplied predicate says
   the request came through a trusted proxy and the value matches `^[A-Za-z0-9._:-]{1,128}$`.
4. **Metrics** use `github.com/prometheus/client_golang` (Apache-2.0) with a private registry per binary, the
   Go and process collectors, `zeroray_<c>_build_info` and `zeroray_<c>_ready{check}` (evaluated at
   scrape time). No push client is linked; a test inspects the binaries' dependency graph for telemetry
   clients (NFR-OPS-02).
5. **Mutual TLS.** All configurations negotiate TLS 1.3 only; `LegacyTargetClientConfig` allows TLS 1.2 with
   ECDHE AEAD suites for rays toward legacy targets. Component identity is exactly one URI SAN
   `spiffe://zeroray/<role>/<name>` (TLS roles `controlplane`, `dataplane`, `ray`). Control plane
   replicas are `controlplane/<replica>` and peers pin them by role. The role `signer` (only
   `spiffe://zeroray/signer/grant`) is the grant and configuration signing identity: its certificate has
   id-kp-documentSigning as its only extended key usage, `MutualServerConfig` and `MutualClientConfig` reject
   it as a TLS peer, and `mtls.VerifySigner` checks a signer chain and returns its Ed25519 key (ADR-0003
   decision 5). Mutual TLS clients
   verify the server chain against the internal CA and authorize the identity instead of checking a hostname,
   because the control plane dials data plane replicas by address (section 5.13). Certificates are reloaded
   from files when they change, so rotation (section 8.2) needs no restart.
6. **Envelope encryption.** Each sealed value has a fresh AES-256 data key, wrapped by a `KeyProvider`. The
   sealed format is versioned (`0x01`), carries the master key ID so rotation keeps old values readable, and
   authenticates the header together with caller-supplied associated data (for example table, row and column).
   `KeyProvider.Wrap` returns the ID of the key it actually used, read under the same lock as the key, so a
   rotation that races a seal can never record the wrong key ID.
   Providers: `SoftwareProvider` (tests, in memory) and `PKCS11Provider` (build tag `pkcs11`, cgo), which
   wraps with `CKM_AES_GCM` under a non-extractable token key found by label. The PKCS#11 binding is
   `github.com/miekg/pkcs11` (BSD-3-Clause). Without the tag, `NewPKCS11Provider` returns
   `ErrPKCS11NotBuilt`, so the data plane and ray stay pure Go (`CGO_ENABLED=0`, checked by
   `make build` and CI) and the control plane refuses to start rather than run without its key.
7. **Error model.** `problem.Error` carries a `Kind` that maps to one HTTP status and one gRPC code. HTTP
   responses are RFC 9457 `application/problem+json` with `type` `urn:zeroray:problem:<name>`, `title`,
   `status`, `detail`, `instance`, and the extensions `code`, `request_id` and `errors`. The generic names
   per kind are `bad-request`, `unauthenticated`, `forbidden`, `not-found`, `conflict`,
   `precondition-failed`, `rate-limited`, `unavailable`, `deadline-exceeded`, `not-implemented` and
   `internal`; an `Error` may set a more specific `Type` name and `Code`. Field errors are
   `{"pointer": "<JSON Pointer>", "detail": "..."}`, the shape the OpenAPI contracts use. The
   wrapped internal cause is never sent to clients. gRPC mapping uses `google.golang.org/grpc/codes` and
   `status` (Apache-2.0).
8. **`SEQUENCE.md` format.** Only the Markdown table between `<!-- migrations:begin -->` and
   `<!-- migrations:end -->` is read. Columns are `Seq | Workstream | File | Description`. Sequence numbers are
   four digits, start at 0001 and have no gaps; the file is `db/migrations/<workstream>/NNNN_name.sql` with
   `NNNN` equal to the sequence number. A workstream reserves a number by adding its row in the same pull
   request as the file; a merge conflict on the table is the signal to take the next number. Every listed file
   must exist and every `.sql` file must be listed.
9. **Migrations runner.** The control plane runs migrations at startup (NFR-OPS-01) with `pgx` v5 (MIT). The
   runner takes a session-level PostgreSQL advisory lock on a dedicated connection, polling
   `pg_try_advisory_lock` so a waiting replica holds no open transaction (a blocked `pg_advisory_lock` would
   deadlock with `CREATE INDEX CONCURRENTLY` in the lock holder). It creates `schema_migrations` (version,
   workstream, name, SHA-256 checksum, applied at, duration), applies each pending migration and its
   bookkeeping row in one transaction, or outside a transaction when the file starts with
   `-- zeroray:no-transaction`. It refuses to start when an applied file's checksum changed or a pending
   migration is numbered below an applied one, and it tolerates applied versions newer than the binary so an
   older replica can restart during a rolling upgrade. Migrations are read from a directory
   (`database.migrations_dir`, `/usr/share/zeroray/migrations` in the image) because Go cannot embed files
   from `db/migrations/` into `cmd/controlplane`; embedding would need a Go file in `db/migrations/`, which no
   workstream owns today. Migrations run with `database.migrations_url` when it is set and with the runtime
   `database.url` otherwise (development only). The role names are fixed so migrations can name them in
   `GRANT` statements: **`zeroray_migrate`** is the migration role and owns the schema;
   **`zeroray_app`** is the runtime role used by `database.url`. `zeroray_app` must not own the schema
   and has no `UPDATE`, `DELETE` or `TRUNCATE` on the audit tables, so the append-only audit log (FR-AUD-03)
   holds even against a compromised control plane process. Each workstream's migrations grant
   `zeroray_app` the privileges it needs on their tables (WS9: exactly `INSERT` and `SELECT` on the audit
   tables); WS12 creates both roles (`NOSUPERUSER NOCREATEDB NOCREATEROLE`, `zeroray_app` also without
   `CREATE` on the schema) and supplies both URLs as secrets in the chart.
10. **Tests with PostgreSQL** use `github.com/testcontainers/testcontainers-go` and its `postgres` module
    (MIT) with `postgres:16-alpine`. They skip when Docker is unreachable, except when `CI` is set.
11. **Images.** One multi-stage Dockerfile per binary in `cmd/<binary>/`. Data plane and ray: static
    build on `gcr.io/distroless/static-debian13:nonroot`. Control plane: cgo build with a cross C compiler for
    the other architecture, runtime `debian:trixie-slim` with the `softhsm2` package and UID 65532, because the
    PKCS#11 module needs glibc and SoftHSM2's own libraries; a hardware HSM module is mounted and selected by
    configuration. CI builds `linux/amd64` and `linux/arm64` with `docker buildx` and does not push. Digest
    pinning, SBOM and signing remain with WS12.

## Consequences

- Workstreams get one way to read configuration, log, register metrics, add readiness checks, build TLS
  configurations, encrypt secrets and report errors; `apptest`, `mtlstest` and `pgtest` make the same checks
  cheap in their tests.
- The control plane image is larger than distroless and carries a shell; WS12 may harden it (for example a
  distroless base with the SoftHSM2 libraries copied in) without changing code.
- Every workstream that adds tables grants the runtime role only the privileges it needs in the same
  migration; tests run with a separate runtime role (`cmd/controlplane` `TestSeparateMigrationRole`).
- PKCS#11 login state is per process, so providers that share a module share one library context; the module
  is finalized when the last provider closes.
- If a Go file in `db/migrations/` becomes acceptable to the ownership map, the runner can switch to an
  embedded `fs.FS` without changing the migration format.
- Revisit item 6 if a hardware HSM without `CKM_AES_GCM` is chosen; `CKM_AES_KEY_WRAP_PAD` is the fallback.

## Amendment of 2026-12-23: distroless control plane image (issue #255)

Decision 11's control plane runtime is replaced by ADR-0086: `gcr.io/distroless/cc-debian13:nonroot` pinned by
digest, with Debian trixie's SoftHSM2 module copied in, registered in the package database and checked at build
time, and the shell tasks of the chart and the backup scripts moved to `zeroray-tools`. The cgo build, UID
65532 and the mounted hardware HSM module stay as decided here; no control plane code changed.
