# Manual test protocols: Let's Encrypt and Microsoft Entra ID

Sources: specification sections 5.2, 5.11 and 5.14, FR-CRT-01, FR-CRT-02, FR-IDN-01 to FR-IDN-04, FR-POL-01,
ADR-0018, ADR-0045, ADR-0053, issue #269. Maintained by WS13.

CI checks both integrations against stand-ins only: ACME against Pebble with a mock DNS server, Entra ID against
recorded fixtures. A person runs the two protocols below against the real services, on the release candidate of
every major release and after a change to `acme.go` or `dns_google.go` in `internal/controlplane/pki/`, or to
`entra.go`, `login.go`, `refresh.go` or `oidc.go` in `internal/controlplane/identity/`.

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
4. Install the chart with these values and without `--wait`. The data plane gets no `dataplane.tls` value on
   purpose: its public listener then serves only certificates from the control plane, so what a browser sees comes
   from the ACME order.

   ```yaml
   baseDomain: le-test.example.com
   controlplane:
     identity: {adminURL: "https://localhost:18444"}   # the port-forward of step 6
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

5. The chart has now created the namespaces. Store the key, for which the control plane pod is waiting
   before its init containers start:

   ```sh
   kubectl -n zeroray-controlplane create secret generic acme-dns --from-file=key.json=<key file>
   kubectl -n zeroray-controlplane rollout status deployment/zeroray-controlplane
   ```

6. Reach the Admin API through a port-forward. Its self-signed certificate names `localhost`:

   ```sh
   kubectl -n zeroray-controlplane port-forward svc/zeroray-controlplane 18444:443 &
   ADMIN=https://localhost:18444/api/admin/v1
   kubectl -n zeroray-controlplane get secret zeroray-controlplane-api-tls -o jsonpath='{.data.tls\.crt}' \
     | base64 -d > admin-ca.pem                           # curl --cacert admin-ca.pem
   ```

   `$TOKEN` is at first the break-glass token (key `break-glass-token` of the Secret `zeroray-generated`). Create
   API tokens for the roles you need with it. `PATCH` requests need the resource's `If-Match` header and
   `Content-Type: application/merge-patch+json`; the API answers 422 to `application/json`.
7. Do items 1 to 3 of [install.md, step 2](../operations/install.md#step-2-join-the-data-plane). The upgrade
   replaces the control plane pod: wait for its rollout and start the port-forward again. Do **not** wait for the
   data plane rollout yet: without `dataplane.tls`, a replica becomes ready only once the control plane holds a
   certificate for the portal host, which L1 to L3 provide.

## Protocol 1: Let's Encrypt with DNS-01 on Google Cloud DNS (FR-CRT-02)

Use the staging directory until L1 to L4 pass. The production directory allows only a few identical certificates
per week.

| Step | Action | Expected |
| --- | --- | --- |
| L1 | `POST $ADMIN/certificates` with the body below and the staging directory | 201, `status` `pending` |
| L2 | During the order, repeat `gcloud dns record-sets list --zone=<zone> --name=_acme-challenge.<base-domain>. --type=TXT` | The record appears during the order, holds one value for each of the two names until both are validated, and is gone afterwards |
| L3 | Poll `GET $ADMIN/certificates/{id}` | `valid` within five minutes, both host names listed, `last_error` null |
| L4 | Wait for `kubectl -n zeroray-dataplane rollout status deployment/zeroray-dataplane`, then `openssl s_client -connect portal.<base-domain>:443 -servername portal.<base-domain>` | The rollout completes; a staging issuer is served |
| L5 | `PATCH` the certificate's `acme` settings (with `If-Match`) to the production directory | `last_renewed_at`, serial and issuer change and `last_error` is null; a browser opens `https://portal.<base-domain>/` without a warning, without a data plane restart |
| L6 | Note the serial, then `POST $ADMIN/certificates/{id}:renew` | A new serial and `last_renewed_at`; new connections serve only the new certificate, without a data plane restart |
| L7 | `GET $ADMIN/audit-events?class=system&action=certificate_issue`, and the same with `certificate_renew` | Events for the first issue and for the renewals |
| L8 | Take the service account's role on the zone away and wait a few minutes for it to take effect. Then `PATCH` the staging directory **and** another `acme.account_email` | `last_error` names the DNS failure, a `certificate_failure` event exists, and the production certificate stays in service |
| L9 | Give the role back, wait again, and `PATCH` the production directory and the first account email back | `last_error` null, a new serial from the production issuer (an automatic retry may serve a staging certificate in between) |

An issued certificate stays `valid` during a later order and after a failed one, so judge L5 to L9 by
`last_renewed_at`, `last_error` and the serial, not by `status`. Let's Encrypt can reuse an authorization that the
account validated recently and then asks for no new DNS record. L6 therefore proves renewal, not DNS-01, and L8
needs a new account to force the DNS step.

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

Run it after protocol 1, because the redirect URI needs a host with a trusted certificate. It replaces the
former `internal/controlplane/identity/ENTRA_MANUAL_TEST.md`.

Prepare in a test tenant that holds no real users:

- users `tester-allowed` and `tester-denied`, and a security group `zeroray-test` with only `tester-allowed` in it;
- a second factor for `tester-allowed`, required by Conditional Access, security defaults or the per-user setting;
- the app registration described in [identity-providers.md](../operations/identity-providers.md#microsoft-entra-id),
  steps 1 to 4, followed literally: this run also tests that guide;
- for E12 and E13, a second registration with the same claims and permissions and the redirect URI
  `https://localhost:18444/api/admin/v1/auth/callback`;
- the client secrets in files, never on a command line.

Publish one HTTP application through a ray and assign a policy that requires the group's **object ID**
([rays.md](../operations/rays.md), [admin guide](../manuals/admin-guide.md)).

| Step | Action | Expected |
| --- | --- | --- |
| E1 | Register the provider as in step 5 of the guide | 201, `enabled`, `client_secret_set: true`, no secret in the answer |
| E2 | Sign in to the portal as `tester-allowed` and open the application | The application is listed and opens |
| E3 | `GET $ADMIN/sessions?user_id=<user ID>`, then the session | The session belongs to the Entra ID provider and its `amr` contains `mfa`. An empty `amr` is a deviation from the guide's MFA section |
| E4 | Sign in as `tester-denied` in a private window and open the application's address directly | The portal does not list it, the address answers *Access denied*, and the audit log has an `access` event with the denial |
| E5 | Add an MFA condition with the `amr` value from E3, then change it to a value the tenant does not send (skip if E3 found none). Remove the condition afterwards and check that the application opens again | Allowed with the first, denied with the second |
| E6 | Remove `tester-allowed` from the group and keep the session open. Add the user back afterwards | Access ends without a new sign-in after the next claim refresh (every 15 minutes); the `auth` / `refresh` audit event has `groups_changed: true` |
| E7 | Sign out in the portal | The session ends with reason `logout`; after Entra ID's sign-out page the browser returns to `https://portal.<base-domain>/logged-out`. If Entra ID asks which account to sign out, the `login_hint` claim is missing (step 3 of the guide): record a deviation |
| E8 | Put `tester-allowed` into more than 200 security groups, `zeroray-test` among them, and sign in | Group overage is resolved through Microsoft Graph: the application still opens, `groups_count` in the next `auth` / `refresh` audit event matches Entra ID (nested groups included), and the control plane log has no overage warning. Then remove the user from `zeroray-test`: access ends after the next refresh. Add the user back. |
| E9 | Revoke the consent to `User.Read` and `GroupMember.Read.All` and sign in again as in E8, in a new private window. Restore the consent afterwards | The login fails, audited with reason `group_resolution_failed`; no new session exists |
| E10 | Set `entra.tenant_id` to another tenant ID and sign in. Set it back afterwards | The login fails, audited with reason `tenant_mismatch` |
| E11 | `PATCH` the provider with `scopes` without `profile` | 422 that names `/scopes`; the provider is unchanged |
| E12 | Add the second registration as `admin_client`, map a group to the role *Auditor*, and sign in to the admin UI as a member and as a non-member | The member has the Auditor role only; the non-member is refused with 403 |
| E13 | (Priority L, ADR-0069.) After E2 and E12 with the same user, read `SELECT subject, person_key FROM users WHERE idp_id = '<provider ID>'` with `psql` in the bundled PostgreSQL pod | Two rows with different `subject` and the same `person_key`, `<tenant ID>/<object ID of the user>` |
| E14 | Sign in as `tester-allowed`, then block sign-in for the user in Entra ID | At the next refresh the session ends with reason `refresh_failed` |
| E15 | Search the control plane logs of the run for the client secrets, `eyJ` (tokens) and refresh tokens | No match |

E8 needs a script that creates the groups; delete them afterwards.

## Clean up

Uninstall the chart and delete its namespaces, because `helm uninstall` keeps them with the token volume and the
generated Secret. Delete the service account key, the service account, the DNS zone
and its delegation, and in Entra ID both app registrations, the test users and the groups.

## Result template

```text
Version and image digests:
Date and tester:
Cluster (distribution, version, architecture):
L1 ... L9: pass / fail / not run, with the serials and issuers of L4 to L9
E1 ... E15: pass / fail / not run, with the amr values of E3
Deviations and the issues opened for them:
```
