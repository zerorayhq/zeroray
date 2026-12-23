# Manual test protocols: Let's Encrypt and Microsoft Entra ID

Sources: specification sections 5.2, 5.11 and 5.14, FR-CRT-01, FR-CRT-02, FR-IDN-01 to FR-IDN-04, FR-POL-01,
ADR-0018, ADR-0045, ADR-0053, issue #269. Maintained by WS13.

CI checks both integrations against stand-ins only: ACME against Pebble with a mock DNS server, Entra ID against
recorded fixtures. A person runs the two protocols below against the real services, on the release candidate of
every major release and after a change to `internal/controlplane/pki/acme.go`, `dns_google.go` or
`internal/controlplane/identity/entra.go`.

Record each run on the release's test issue with the template at the end. Never record tokens, client secrets,
key files, tenant IDs, real user names or real host names in the repository.

## Test installation

Both protocols use one throwaway installation of the release candidate. It needs no inbound access from the
internet: DNS-01 is validated in DNS, and Entra ID only redirects the tester's browser. The control plane needs
outbound TCP 443 to the ACME server, `dns.googleapis.com`, `oauth2.googleapis.com`, `login.microsoftonline.com`
and `graph.microsoft.com`.

1. Verify the release candidate's signatures ([install.md](../operations/install.md#verify-the-release-signatures)).
2. Prepare a DNS zone used by nothing else, delegated from its parent, for example `le-test.example.com`, with
   `*.le-test.example.com` pointing at the cluster's load balancer. A private address is fine.
3. Create a Google service account with `roles/dns.admin` **on that managed zone only**, and a key file for it.
4. Store the key in the control plane namespace:
   `kubectl -n zeroray-controlplane create secret generic acme-dns --from-file=key.json=<key file>`.
5. Install the chart with these values. The data plane gets no `dataplane.tls` value on purpose: its public
   listener then serves only certificates from the control plane, so what a browser sees comes from the ACME order.

   ```yaml
   baseDomain: le-test.example.com
   controlplane:
     pkcs11: {enabled: true, keyProvider: true}
     tls: {selfSigned: true}
     breakGlassToken: {generate: true}
     pki:
       acme:
         dnsPropagationDelay: 30s
         googleCloudDNS:
           project: <project ID>
           managedZone: <managed zone name>
           credentialsSecret: acme-dns
   dataplane:
     service: {type: LoadBalancer}
   database:
     bundled: {enabled: true}
   ```

6. Join the data plane ([install.md, step 2](../operations/install.md#step-2-join-the-data-plane)). The Admin API
   is reached through `kubectl port-forward`; `$ADMIN` and `$TOKEN` are as in the
   [operator guide](../operations/README.md).

## Protocol 1: Let's Encrypt with DNS-01 on Google Cloud DNS (FR-CRT-02)

Use the staging directory until L1 to L4 pass. The production directory allows only a few identical certificates
per week.

| Step | Action | Expected |
| --- | --- | --- |
| L1 | `POST $ADMIN/certificates` with the body below and the staging directory | 201, `status` `pending` |
| L2 | During the order, list the zone's TXT records | `_acme-challenge.<base-domain>.` exists while the order runs and is gone afterwards |
| L3 | Poll `GET $ADMIN/certificates/{id}` | `valid` within five minutes, both host names listed, no *Last error* |
| L4 | `openssl s_client -connect portal.<base-domain>:443 -servername portal.<base-domain>` | A staging issuer, without a data plane restart |
| L5 | `PATCH` the certificate's `acme` settings (with `If-Match`) to the production directory | A new order starts and ends `valid`; a browser opens `https://portal.<base-domain>/` without a warning |
| L6 | Note the serial, then `POST $ADMIN/certificates/{id}:renew` | `valid` with a new serial; new connections serve only the new one, without a data plane restart |
| L7 | `GET $ADMIN/audit-events?class=system&action=certificate_issue`, and the same with `certificate_renew` | Events for the first issue and for the renewals |
| L8 | Take the service account's role on the zone away, renew, then give the role back | The order fails with a readable *Last error*, the old certificate stays in service, and a renewal after the role is back succeeds |

```json
{
  "name": "public wildcard",
  "source": "acme",
  "hostnames": ["le-test.example.com", "*.le-test.example.com"],
  "acme": {
    "directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "challenge": "dns-01",
    "dns_provider": "google-cloud-dns",
    "account_email": "<contact address>"
  }
}
```

The production directory is `https://acme-v02.api.letsencrypt.org/directory`.

## Protocol 2: Microsoft Entra ID (FR-IDN-01 to FR-IDN-04)

Run it after protocol 1, because the redirect URI needs a host with a trusted certificate.

Prepare in a test tenant that holds no real users:

- users `tester-allowed` and `tester-denied`, and a security group `zeroray-test` with only `tester-allowed` in it;
- the app registration described in [identity-providers.md](../operations/identity-providers.md#microsoft-entra-id),
  steps 1 to 4, followed literally: this run also tests that guide;
- the client secret in a file, never on a command line.

Publish one HTTP application through a ray and assign a policy that requires the group's **object ID**
([rays.md](../operations/rays.md), [admin guide](../manuals/admin-guide.md)).

| Step | Action | Expected |
| --- | --- | --- |
| E1 | Register the provider as in step 5 of the guide | 201, `enabled`, `client_secret_set: true`, no secret in the answer |
| E2 | Sign in to the portal as `tester-allowed` and open the application | The application is listed and opens |
| E3 | `GET $ADMIN/sessions?user_id=<user ID>`, then the session | The session belongs to the Entra ID provider; note its `amr` values |
| E4 | Sign in as `tester-denied` in a private window and open the application's address directly | The portal does not list it, the address answers *Access denied*, and the audit log has an `access` event with the denial |
| E5 | Add an MFA condition with the `amr` value from E3, then change it to a value the tenant does not send | Allowed with the first, denied with the second |
| E6 | Remove `tester-allowed` from the group and keep the session open | Access ends without a new sign-in after the next claim refresh (every 15 minutes) |
| E7 | Add the user back, wait for a refresh, then block sign-in for the user in Entra ID | The session does not outlive the refresh that Entra ID refuses |
| E8 | Sign out in the portal | Entra ID returns to `https://portal.<base-domain>/logged-out` |
| E9 | Put `tester-allowed` into more than 200 security groups, `zeroray-test` among them, and sign in | Group overage is resolved through Microsoft Graph: the application still opens |

E9 needs a script that creates the groups; delete them afterwards.

## Clean up

Uninstall the test installation and its volumes, delete the service account key, the service account, the DNS zone
and its delegation, and in Entra ID the app registration, the test users and the groups.

## Result template

```text
Version and image digests:
Date and tester:
Cluster (distribution, version, architecture):
L1 ... L8: pass / fail / not run, with the serials and issuers of L4 to L6
E1 ... E9: pass / fail / not run, with the amr values of E3
Deviations and the issues opened for them:
```
