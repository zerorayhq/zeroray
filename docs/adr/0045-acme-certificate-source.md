# ADR-0045: ACME and upload certificate sources

- **Status:** accepted
- **Date:** 2026-11-25
- **Workstream:** WS11
- **Issue:** #114

## Context

Sections 5.11 and 5.14 and FR-CRT-01 and FR-CRT-02 require the server certificate sources upload and ACME. The
public base domain gets a wildcard certificate from Let's Encrypt through DNS-01 on Google Cloud DNS, with other
DNS providers pluggable, and HTTP-01 and TLS-ALPN-01 stay available for other ACME servers. Section 7.1 gives WS11
the table `acme_accounts`. Section 9 names the `go-acme/lego` library as the ACME client and "the DNS providers of
`go-acme/lego`" for public certificates. The specification does not say how accounts and keys are stored, when
certificates are renewed, how several control plane replicas share the work, how DNS providers are configured per
certificate, or how HTTP-01 and TLS-ALPN-01 responses reach the data planes, which terminate all public traffic
(section 4.1).

## Decision

1. **Client: a deviation from section 9.** The control plane uses `golang.org/x/crypto/acme` (BSD-3-Clause,
   maintained by the Go team) instead of `go-acme/lego`, and its own `pki.DNSProvider` interface instead of
   lego's provider registry. Reasons:
   - *Key custody.* lego can work with keys and CSRs supplied by the caller (`ObtainForCSR`), but its account
     model expects an in-memory private key behind its user interface. With `x/crypto/acme` the client only
     needs a `crypto.Signer`, so the PKI service keeps every key from generation to sealing in its own code
     (decisions 2 and 3), and the account key could later move into the token without changing the client.
   - *Configuration model.* lego's DNS providers are usually configured from process environment variables;
     most can also be built from an explicit configuration struct, but that differs per provider. The control
     plane needs per-certificate provider selection through the Admin API (`acme.dns_provider`) and credentials
     from its own configuration and secrets, which one small interface (decision 7) keeps uniform.
   - *Dependency surface.* `x/crypto` was already in the module graph. lego adds its own dependency tree, and
     each of its providers pulls the vendor SDK (for Cloud DNS the Google API client libraries). The reference
     deployment needs one provider.
   - *Control of scheduling.* Leases across replicas, back-off and audit events (decisions 4 and 5) sit around
     single RFC 8555 calls, which `x/crypto/acme` exposes directly.

   Section 5.14's "other providers pluggable" is kept by the `pki.DNSProvider` interface (decision 7): it is the
   DNS-01 half of lego's `challenge.Provider` (`Present`/`CleanUp` for one TXT value). A thin adapter can wrap any
   lego DNS provider (lego computes the same record name and value from domain and key authorization), so an
   operator on another DNS service can get support by adding that adapter and importing only the providers they
   need, without changing the ACME flow. Until such an adapter exists, `google-cloud-dns` is the only built-in
   provider. The coordinator is asked to align section 9 with this decision.
2. **Accounts.** One account per directory URL and contact address, created on first use and kept in
   `acme_accounts` (migration 0020). The account key is a software ECDSA P-256 key sealed with the envelope master
   key under the associated data `acme_accounts/<id>/key`. It is neither a CA, master nor grant key, so section
   5.14 allows it outside the token. Concurrent first registrations by two replicas are resolved by the unique
   constraint; the losing replica's account stays unused at the CA.
3. **Certificate keys.** Each order uses a new software ECDSA P-256 key, sealed like the self-signed and
   uploaded keys (ADR-0014 decision 9, NFR-SEC-04). The issued chain must match the key and cover every host name
   before it is stored.
4. **Scheduling.** A new ACME certificate is stored as `pending` and its first order starts in the background of
   the request; `POST /certificates/{id}:renew` and a change of host names or ACME settings set
   `acme_renew_requested_at` and start an order the same way (202). The existing renewal job
   (`RenewDueCertificates`, hourly) also renews every ACME certificate past two thirds of its lifetime (30 days
   before expiry for a 90-day certificate) and picks up requests a stopped replica left behind. An order holds
   a lease (`acme_lease_until`, 15 minutes, longer than the 10-minute order timeout) taken with a conditional
   UPDATE, so exactly one replica runs it and no transaction stays open during the order. A request made while an
   order runs stays set and triggers another order.
5. **Failures.** A failed order stores `last_error`, emits `certificate_failure` (IF-8), and backs off for
   5 minutes × 2^(failures − 1), at most 6 hours; an administrator renewal skips the back-off. A certificate that
   was never issued becomes `failed`; one that was issued keeps serving its last good chain, and its approaching
   expiry raises the WS10 dashboard issue (14 days).
6. **Challenge types.** The default challenge is `dns-01`. Wildcard host names require it. `http-01` and
   `tls-alpn-01` are offered only when the control plane has a `ChallengePublisher` that delivers the responses to
   every data plane replica before the CA is asked to validate. The edge configuration (IF-2) has no field for
   them yet; the contract change is requested on issue #114. Until it lands, those challenges are refused with
   `422 challenge_not_available`. The publisher interface is tested end to end against Pebble with a test
   publisher that serves the responses as a data plane would.
7. **DNS providers.** Providers implement `pki.DNSProvider` (`Present` adds a TXT value to the record and returns
   when the provider's authoritative servers serve it; `CleanUp` removes only that value) and are registered by
   name in `pki.Deps.DNSProviders`. The certificate's `acme.dns_provider` must name a registered provider
   (`422 dns_provider_unknown` otherwise). The reference provider `google-cloud-dns` uses the Cloud DNS v1 REST
   API with a service account key file or Application Default Credentials (scope
   `ndev.clouddns.readwrite`, `golang.org/x/oauth2/google`, BSD-3-Clause) and waits until each change is
   `done`. `Config.DNSPropagationDelay` adds one fixed wait per order for providers without such a signal. An order
   publishes the responses to all its authorizations before the CA validates the first, and removes them after the
   last: a wildcard and its base name share one TXT record, and a CA resolver that cached the first value alone
   most likely refused the second (Let's Encrypt staging, issue #378). The service account
   needs record-change rights on the base domain zone only (section 11): a custom role with `dns.changes.create`,
   `dns.changes.get`, `dns.resourceRecordSets.list`, `dns.resourceRecordSets.create`,
   `dns.resourceRecordSets.update` and `dns.resourceRecordSets.delete`, bound on that managed zone, not
   `roles/dns.admin` on the project. WS1 wires the provider from control plane configuration
   (`pki.acme.dns_providers`).
8. **Private ACME CAs.** `Config.ACMEHTTPClient` carries the trust roots for a private directory such as the
   deployment's step-ca (ADR-0056, owner decision of 2026-11-26, which replaced Boulder). Directory URLs must be
   `https`. step-ca implements RFC 8555 with the `http-01`, `dns-01` and `tls-alpn-01` challenges and needs no
   External Account Binding by default, so the client needs nothing specific to it.
9. **Upload.** An uploaded chain is accepted only when the key belongs to the leaf (`422 key_mismatch`), the leaf
   is valid for server authentication and has not expired, and it covers every host name. A PATCH can replace
   chain and key together; host names can change only to names the current chain covers. Uploads are never
   renewed by the control plane (`409 not_renewable`).
10. **Tests.** Pebble (MPL-2.0) and `pebble-challtestsrv` are built at test time from a pinned version with
    `go install` (or taken from `ZERORAY_PEBBLE_DIR`) and run as separate processes; nothing of them is linked
    into ZeroRay. The mock DNS provider of the acceptance criteria writes TXT records into
    `pebble-challtestsrv`, which is Pebble's DNS server.

## Manual protocol: Let's Encrypt with Cloud DNS (FR-CRT-02)

Real Let's Encrypt is not reachable from CI and has rate limits, so a person verifies it once per release on the
reference deployment:

1. On the development VM, mint the DNS-01 service account key (`zeroray-dns01-key`) and store it as the
   Kubernetes secret that `pki.acme.dns_providers.google-cloud-dns.credentials_file` points to.
2. Create the certificate with the staging directory first:
   `POST /api/admin/v1/certificates` with `source: acme`, host names `<base-domain>` and `*.<base-domain>`,
   `acme.directory_url: https://acme-staging-v02.api.letsencrypt.org/directory`, `acme.dns_provider:
   google-cloud-dns`.
3. Within five minutes the certificate is `valid`, a `certificate_issue` audit event exists, and
   `openssl s_client -connect portal.<base-domain>:443` on a new connection shows the staging issuer, without a data
   plane restart.
4. During the order, `gcloud dns record-sets list --zone <zone> --name _acme-challenge.<base-domain>.` shows the
   TXT values; afterwards the record is gone.
5. Repeat with `https://acme-v02.api.letsencrypt.org/directory` through `PATCH` (ACME settings change), then
   `POST :renew`, and check that the serial changes and the old one is no longer served.
6. Record the date, the serials and the result in the release checklist (WS13).

## Consequences

- Certificates for the public hostnames are issued and renewed without operator action and reach data planes
  through the configuration revision that every change already publishes.
- HTTP-01 and TLS-ALPN-01 need a contract change of IF-2 and WS4 work in the data plane before they can be
  enabled; the control plane side is done and tested.
- An ACME order runs outside any database transaction, so it cannot hold pool connections while it waits for the
  CA (ADR-0014 consequences).
- `cmd/controlplane` (WS1) has to pass `DNSProviders` and, for a private CA, `ACMEHTTPClient` to `pki.New`.
- Section 9 names lego; this ADR records the deviation, and the specification is to be aligned by the coordinator.
- Supporting a DNS service other than Google Cloud DNS needs a provider or a lego adapter (decision 1).
- The HTTP-01 and TLS-ALPN-01 criterion is proven against Pebble with a test publisher only; production delivery
  is tracked in #129.
