// Package platform is the root of the shared platform library owned by WS0
// (specification section 10, ADR-0006):
//
//   - config: typed configuration from YAML and ZERORAY_* environment variables
//   - logging: JSON logs with request IDs and secret redaction
//   - telemetry: per-binary Prometheus registry and /metrics handler
//   - health: /healthz liveness and /readyz readiness with registered checks
//   - mtls: TLS 1.3 configurations and spiffe://zeroray/<role>/<name> identities
//   - envelope: AES-256-GCM envelope encryption with software and PKCS#11 key providers
//   - problem: error kinds mapped to RFC 9457 problem details and gRPC status codes
//   - migrate: forward-only SQL migrations ordered by db/migrations/SEQUENCE.md
//   - app: wiring shared by the three binaries
//
// Test helpers: app/apptest, mtls/mtlstest, pgtest. Metric definitions live
// in internal/platform/metrics/, owned by WS10.
package platform
