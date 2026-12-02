# ADR-0008: Observability listener on loopback by default, TLS otherwise

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS0
- **Issue:** #20

## Context

Section 5.11 puts `/metrics`, `/healthz` and `/readyz` on a port of their own, and the Zabbix template reads
the same endpoints plus `/status.json`. `api/spec/observability.md` served them over plain HTTP on all
interfaces (`:9090`). NFR-SEC-01 requires TLS 1.3 for all traffic between components and to users, and
Prometheus, Zabbix and the kubelet reach the listener over the network. The control plane's `pkcs11`
readiness check also wrapped a data key in the token on every probe and every scrape (the
`zeroray_<component>_ready` gauge runs the checks), which turns the scrape rate into token load.

## Decision

1. `observability.listen_addr` defaults to `127.0.0.1:9090`. On loopback the listener may speak plain HTTP,
   because no traffic leaves the host or pod.
2. Any address that is not a literal loopback IP (`:9090`, `0.0.0.0`, `::`, a pod IP or any host name,
   since a name may resolve elsewhere) requires
   `observability.tls.cert_file` and `key_file`; configuration validation refuses to start otherwise. There
   is no switch to allow plain HTTP on the network.
3. With a certificate the listener speaks TLS 1.3, server-authenticated only. Scrapers are not
   authenticated (`client_ca_file` is rejected): the endpoints carry nothing secret, and NetworkPolicy or the
   host firewall limits who reaches them. The key is a file, reloaded on change, never a PKCS#11 object, so a
   handshake costs no token operation. In the charts (WS12) the certificate comes from a Kubernetes Secret;
   which CA issues it is WS12's decision, not a component CA identity.
4. Every binary accepts `healthcheck` as its first argument: it loads the same configuration, requests
   `/readyz` from its own listener (on loopback when bound to all interfaces) and exits 0 on 200. With TLS
   it accepts exactly the certificate in `cert_file`, so it needs no CA. The distroless images declare
   `HEALTHCHECK` with it; Kubernetes may use it as an exec probe or use `httpGet` with `scheme: HTTPS`.
   Docker runs the health check without the container's arguments, so images take their configuration from
   `ZERORAY_CONFIG` and environment variables, not `-config`.
5. Readiness checks that are expensive or touch the PKCS#11 token wrap themselves in `health.Cached`. The
   control plane's `pkcs11` check queries the token at most once per 15 seconds. A cached check runs detached
   from the caller's context with its own 5-second timeout, so a probe that gives up early cannot cache a
   cancellation as a failure.

## Consequences

- WS12 configures TLS for the observability listener in the charts and the ray Compose file, or keeps
  it on loopback where nothing scrapes it. WS10's Zabbix template uses HTTPS items.
- `make dev` publishes the listeners through Docker port mappings, so it generates a development-only
  self-signed certificate in `bin/dev/tls/` and checks them over HTTPS.
- A readiness failure of the token shows up within 15 seconds instead of at the next probe.
- `healthcheck -live` probes `/healthz` for Kubernetes liveness probes (issue #50), while plain `healthcheck`
  keeps probing `/readyz`. A failing dependency then takes a pod out of service without restarting it.
- Revisit if scrapers must be authenticated (for example a shared cluster): mutual TLS for scrapers would then
  need its own trust anchor, separate from the component CA.
