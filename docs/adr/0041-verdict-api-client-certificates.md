# ADR-0041: Client certificates for the verdict API

- **Status:** proposed
- **Date:** 2026-11-24
- **Workstream:** WS3 (decision by the orchestrator; listener side WS1)
- **Issue:** #109; contract change #119

## Context

Section 6.9 (IF-9) says external systems push verdicts to `POST /api/webhook/v1/verdicts`, authenticated by
HMAC or mutual TLS. Each webhook endpoint chooses one with `inbound_auth` and, for mutual TLS, names the
expected client certificate identity in `inbound_client_identity` (IF-1). The specification does not say:

- which CA issues the external system's client certificates, and where the control plane gets its trust
  anchors from;
- how the management listener, which also serves the Admin API and the admin UI, requests and verifies
  client certificates without disturbing browser users.

The built-in CA issues certificates to ZeroRay components only (owner decision), so it cannot issue
them to external systems.

## Decision

1. **Trust anchors per endpoint.** Each webhook endpoint carries an optional `inbound_client_ca_pem`: the
   PEM bundle of the CA certificates that issue that external system's client certificates. It is
   required when `inbound_auth` is `mutual_tls`. It is separate from `ca_bundle_pem`, which verifies the
   endpoint's server certificate on outbound calls. The field is an additive IF-1 change (#119). The column
   `webhook_endpoints.inbound_client_ca_pem` is created by migration 0015.
2. **Listener (WS1).** The management listener requests client certificates with
   `tls.VerifyClientCertIfGiven`. Its `ClientCAs` is the union of the client CA bundles of all `mutual_tls`
   endpoints, from `policy.Service.WebhookClientCAs(ctx)`, applied per handshake through
   `GetConfigForClient`. The union is cached, not read on the handshake path, so a slow or unavailable
   database never delays a handshake of the admin UI, the Admin API or the verdict API: a background
   ticker reads it at startup and then every 30 seconds, each read bounded by 10 seconds, and the last
   good union stays in use while it cannot be read. Endpoint changes therefore apply without a restart,
   within about 40 seconds. Until the first read succeeds, and while no endpoint uses mutual TLS, the
   listener does not request client certificates. Clients without a certificate, including administrators'
   browsers, connect as before. The CertificateRequest names the subjects of every CA in the union, so a
   client can see which client CAs are configured on any endpoint.
3. **Verification per endpoint (WS3).** The verdict handler accepts a mutual TLS push only when:
   - the leaf certificate chains to the `inbound_client_ca_pem` of the endpoint named in the push, at the
     current time and with the client authentication extended key usage. The listener's union check alone
     is not enough, because it would let one external system authenticate as another;
   - and a URI or DNS subject alternative name of the leaf equals `inbound_client_identity`.

   Anything else answers 401. An endpoint without a client CA accepts no certificate.
4. **HMAC stays the default** (`inbound_auth: hmac`). Outbound calls are always signed with the endpoint's
   HMAC secret, whatever `inbound_auth` says (ADR-0036).
5. **Admin API.** `inbound_client_ca_pem` (IF-1, contract change #119) must hold at least one PEM
   certificate and is required with `mutual_tls`; a save without it fails validation.

## Consequences

- Each external system brings its own PKI, and trust is scoped to its endpoint.
- The Admin API and the UI are unaffected: the TLS layer only asks for a certificate, and fails a
  handshake only when a presented certificate does not chain to any configured client CA. A browser that
  offers an unrelated certificate on the management host would fail. This is accepted because the admin
  host is not used with client certificates otherwise.
- WS1 implements point 2. Until the listener requests client certificates, a `mutual_tls` push fails safely
  with 401, so HMAC is the only working method in a deployment until then.
- A new `mutual_tls` endpoint, or a changed client CA, may answer 401 for up to about 40 seconds until the
  next read of the union reaches the listener. A CA that stays in the union for up to 40 seconds after
  its endpoint changed authenticates nothing, because point 3 checks each push against the CA of the
  endpoint it names.
