# Certificates

Sources: specification sections 5.11 and 5.14, FR-CRT-01 to FR-CRT-03, IF-1 certificates,
ADR-0014, [`deploy/helm/zeroray/README.md`](../../deploy/helm/zeroray/README.md).

ZeroRay uses three trust domains (section 5.14):

| Trust domain | Certificates | Who handles them |
| --- | --- | --- |
| Public | `portal.<base-domain>`, `tunnel.<base-domain>` and `*.<base-domain>` on the data plane; the Admin API listener | You, through the chart or the Admin API (below) |
| Internal applications | Server certificates of the published targets | Your private CA, trusted by the control plane and the rays for upstream HTTPS |
| ZeroRay components | Mutual TLS identities of control plane, data planes and rays | The built-in internal CA, automatically |

## Data plane server certificate

The data plane needs one certificate that covers `portal.<base-domain>`, `tunnel.<base-domain>` and
`*.<base-domain>`. A wildcard certificate is the usual choice.

Put it in a `kubernetes.io/tls` Secret in the data plane namespace and set `dataplane.tls.existingSecret`:

```sh
kubectl -n zeroray-dataplane create secret tls zeroray-dataplane-tls --cert=fullchain.pem --key=privkey.pem
helm upgrade zeroray <chart> -n zeroray -f my-values.yaml --set dataplane.tls.existingSecret=zeroray-dataplane-tls
```

The certificate list in the Admin API (`GET $ADMIN/certificates`) shows it with source `kubernetes_secret`.
It cannot be changed through the API: replace the Secret to renew it. `dataplane.tls.selfSigned=true` makes the
chart generate a self-signed certificate, for development only (browsers warn, and rays need
`compose.server-ca.yaml`).

The Admin API can also issue self-signed certificates for chosen host names
(`POST $ADMIN/certificates` with `"source": "self_signed"`), for tests.

## Admin API certificate

The Admin API listener needs its own certificate: `controlplane.tls.existingSecret` (a TLS Secret in the control
plane namespace), or `controlplane.tls.selfSigned=true` for development. Without either, the listener is off.
Administrators reach it through the network peers allowed in `controlplane.networkPolicy.adminIngressFrom`.

## Internal applications behind a private CA

If published applications use HTTPS with certificates from a private CA, give the control plane that root, so
the root reaches the rays in their signed configuration (FR-CRT-03, FR-ACC-07):

```yaml
controlplane:
  upstreamTrust:
    privateCA:
      configMap: private-root   # or secret: ...; key defaults to ca.crt
```

The ConfigMap or Secret lives in the control plane namespace. If it is set but unreadable, the control plane
refuses to start. Per application you can also set a CA bundle and a TLS server name (`http.ca_bundle_pem`,
`http.tls_server_name`) and leave verification on (`http.tls_verify`, default on).

## Internal CA

The control plane creates the internal CA at the first start, inside the PKCS#11 token (section 5.14). It
issues the identities of data plane replicas (at join, valid 7 days) and rays (at enrollment), and
they renew them over their links. Nothing needs to be done, apart from backing up the token
([backup-and-restore.md](backup-and-restore.md)). The dashboard issue list and the monitoring metrics report
component certificates that come close to expiry ([monitoring.md](monitoring.md)).

## Status

- **ACME is not available yet.** `POST /certificates` with source `acme` or `upload` answers 422
  `source_not_available`. Issuing and renewing the public wildcard certificate with Let's Encrypt over DNS-01
  (FR-CRT-02), and HTTP-01 and TLS-ALPN-01 for other ACME servers, follow with WS11 (#129). Until then, obtain
  the certificate outside ZeroRay (for example with your existing ACME client) and put it in the Secret.
- Boulder as the private ACME CA for internal applications, installed by the charts, is not on `main` yet.
  Until it is, use your own private CA as described above.
- After WS11 implements ADR-0049 (data plane replica revocation, WS0 !211), revoking a compromised replica
  also requires renewing the server certificates whose keys it held. See
  [data-plane-join-tokens.md](data-plane-join-tokens.md).
