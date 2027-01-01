# Installing ZeroRay into an existing Kubernetes cluster

Sources: specification sections 4.1 and 5.13, [install.md](../../docs/operations/install.md) (reference),
[chart README](../helm/zeroray/README.md), [ADR-0060](../../docs/adr/0060-manual-installation-into-an-existing-cluster.md)
(decisions of this path), [ADR-0058](../../docs/adr/0058-single-node-installation.md) (bundle),
[`values-existing-cluster.yaml`](values-existing-cluster.yaml).

This guide installs ZeroRay by hand, step by step, into a Kubernetes cluster that already exists and that
you do not own completely (other applications run there too). It is written for someone who knows `kubectl`
and has used Helm before, but has not installed ZeroRay. Every command is meant to be copied. Plan one to
two hours for the first installation.

Which guide do you need?

| Situation | Guide |
| --- | --- |
| A Kubernetes cluster exists (K3s, RKE2, kubeadm, AKS, EKS, GKE, ...) and you install into it | **This guide** |
| One empty Ubuntu server, nothing installed yet | [Single node](../single-node/README.md): one command, the installer sets up K3s too |
| Production with your own database, identity provider and object store, or two clusters (management and DMZ) | [install.md](../../docs/operations/install.md) and the [chart README](../helm/zeroray/README.md); this guide is a good first exercise |

Like the single-node installation, this guide uses the **bundled test dependencies**: PostgreSQL, Keycloak
(with a ready test realm) and MinIO run inside the installation. That is right for evaluations, pilots and
internal use. For production, replace them (see [Towards production](#towards-production)).

## Contents

1. [What you will have at the end](#what-you-will-have-at-the-end)
2. [Step 1: check the prerequisites](#step-1-check-the-prerequisites)
3. [Step 2: get the bundle](#step-2-get-the-bundle)
4. [Step 3: make the images available](#step-3-make-the-images-available)
5. [Step 4: namespaces and Secrets](#step-4-namespaces-and-secrets)
6. [Step 5: write your values files](#step-5-write-your-values-files)
7. [Step 6: install the chart](#step-6-install-the-chart)
8. [Step 7: Keycloak ingress and DNS records](#step-7-keycloak-ingress-and-dns-records)
9. [Step 8: set up second factors in Keycloak](#step-8-set-up-second-factors-in-keycloak)
10. [Step 9: first configuration with the break-glass token](#step-9-first-configuration-with-the-break-glass-token)
11. [Step 10: join the data plane and remove the break-glass token](#step-10-join-the-data-plane-and-remove-the-break-glass-token)
12. [Step 11: first login](#step-11-first-login)
13. [Step 12: a ray in the cluster](#step-12-a-ray-in-the-cluster)
14. [Step 13: publish the first application](#step-13-publish-the-first-application)
15. [Country database (GeoIP)](#country-database-geoip) (optional)
16. [Final check](#final-check)
17. [Users](#users), [Upgrade](#upgrade), [Backup](#backup), [Uninstall](#uninstall),
    [Troubleshooting](#troubleshooting), [Towards production](#towards-production)

## What you will have at the end

| Address | What | Served by |
| --- | --- | --- |
| `https://portal.<domain>/` | User portal: login, application launcher, remote sessions | data plane load balancer |
| `https://<app>.<domain>/` | Each published web application | data plane load balancer |
| `tunnel.<domain>:443` | Ray tunnels (mutual TLS) | data plane load balancer |
| `https://admin.<domain>/` | Admin UI, only from your administrators' networks | control plane load balancer |
| `https://keycloak.<domain>/` | Keycloak login pages | your ingress controller |

```mermaid
flowchart LR
  U[Browser] -->|443| DPLB[LB address 1]
  A[Administrator] -->|443| CPLB[LB address 2]
  U -->|443 login| ING[Your ingress controller]
  C2[Ray elsewhere] -->|443 tunnel| DPLB
  subgraph Cluster[Your Kubernetes cluster]
    DPLB --> DP[Data plane x2<br/>ns zeroray-dataplane]
    CPLB --> CP[Control plane + admin UI<br/>ns zeroray-controlplane]
    ING --> KC[Keycloak<br/>ns zeroray-idp]
    CP --- PG[(PostgreSQL)]
    CP --- S3[(MinIO)]
    CP -->|edge link| DP
    C1[Ray<br/>ns zeroray-ray] -->|tunnel| DPLB
  end
  C1 --> T1[Applications the cluster reaches]
  C2 --> T2[Applications in another network]
```

Words used below:

- **Control plane**: the brain. Stores configuration, signs users in, decides who may use what, runs the admin UI.
- **Data plane**: the front door. Browsers and rays talk only to it. It holds no data of its own and
  gets its configuration from the control plane over the **edge link**, which the control plane opens.
- **Ray**: a small agent in the network of the applications. It dials out to the data plane, so the
  applications need no inbound firewall opening.
- **Break-glass token**: a temporary System Administrator password for the API, used only during setup.

## Step 1: check the prerequisites

### What you need

**Cluster**

- Kubernetes 1.31 or newer, amd64 or arm64 nodes (tested on K3s).
- `cluster-admin` rights (the chart creates NetworkPolicies, and you create namespaces).
- About 3 vCPU and 6 GB RAM free (requests are lower; Keycloak alone may use 1.5 GB).
- A **default StorageClass** with ReadWriteOnce volumes. About 17 GB: PostgreSQL 5 GB, MinIO 10 GB, the rest small.
- A **CNI that enforces NetworkPolicies** (Calico, Cilium, Canal, K3s and RKE2 defaults). Plain Flannel
  does not: the installation would run, but without the network separation it depends on.
- **LoadBalancer Services with two free addresses** (cloud load balancer, MetalLB, kube-vip, ...). On a
  one-node K3s with only ServiceLB this does not work, because every Service on port 443 needs its own address:
  use the [single-node guide](../single-node/README.md) there.
- An **ingress controller** with an IngressClass (Traefik, NGINX-based, HAProxy, ...) for the Keycloak login pages.
- Nodes can pull images from `ghcr.io` and Docker Hub, or you copy the images into your
  own registry (step 3).

**Network and names**

- A DNS domain you can add records to, for example `zeroray.example.com`. All names below sit under it.
- A **publicly trusted wildcard certificate** for `*.<domain>` (Let's Encrypt through cert-manager with
  DNS-01, or bought). It must be publicly trusted: the control plane checks Keycloak's certificate against the
  public roots, and rays check the tunnel certificate the same way. A certificate from a private company CA
  is not covered by this guide.
- The networks of your administrators as CIDRs (office, VPN), for example `198.51.100.0/24`. Only they reach the admin UI.

**Your workstation** (Linux or macOS)

- `kubectl` working against the cluster, Helm 3 (3.19 is tested; the bundle has a Linux build in `bin/helm`),
  `jq` 1.6 or newer, `curl`, `base64`, `sed`, `tar`, `sha256sum` (macOS: `shasum -a 256`).
- Only for step 3 option B: [`crane`](https://github.com/google/go-containerregistry/blob/main/cmd/crane/README.md).
- Your workstation must be in one of the administrator networks above (step 9 calls the admin API).

### Check it

```sh
kubectl version                      # server version 1.31 or newer
kubectl auth can-i '*' '*' -A        # yes
kubectl get storageclass             # one line says (default)
kubectl get ingressclass             # note the NAME, you need it in step 7
kubectl get nodes -o wide            # all Ready
kubectl get pods -A | grep -Ei 'calico|cilium|canal|kube-router|antrea'   # a NetworkPolicy-capable CNI
```

On K3s and RKE2 the NetworkPolicy controller is built in (unless the cluster was started with
`disable-network-policy`); the last command may then print nothing, which is fine. If in doubt, ask whoever runs
the cluster: "Are NetworkPolicies enforced, and can I get two LoadBalancer addresses?"

## Step 2: get the bundle

ZeroRay comes as one **bundle** per version, for example `zeroray-v0.3.0-linux-amd64.tar.gz`, with a
`.sha256` file next to it. Ask the project team for it. It contains the Helm chart, the Keycloak test realm, all
container images as archives, Helm, and since this version the files of this guide in `kubernetes/`.

**Bundles are for the project's own installations only.** A bundle contains copyleft software (the ray
image with GPL components, MinIO under AGPL-3.0). Until the source offer of ADR-0048 decision 6 is in place
(issue #124), do not give it to customers or other third parties and do not publish it.

```sh
sha256sum -c zeroray-<version>-linux-amd64.tar.gz.sha256    # must print OK
tar xzf zeroray-<version>-linux-amd64.tar.gz
cd zeroray-<version>-linux-amd64
ls          # install.sh README.md VERSION COMMIT chart/ realm/ images/ bin/ kubernetes/ SHA256SUMS
sha256sum -c SHA256SUMS --quiet                                 # prints nothing when every file is intact
```

`install.sh` is the single-node installer; you do not run it here. If `kubernetes/` is missing, the bundle is
older than this guide: take the four files from this directory of the repository at the bundle's `COMMIT` or later.

Now set the variables that the rest of the guide uses. **Run every later command in this shell, in the bundle
directory.** If you open a new terminal, set them again.

```sh
export DOMAIN=zeroray.example.com          # your domain
export VERSION=$(cat VERSION)                 # image tag of this bundle
export REG=ghcr.io/zerorayhq/zeroray   # option B in step 3: your registry instead
export REALM=zeroray-dev                   # the test realm's name, keep it
```

## Step 3: make the images available

The nodes must be able to pull seven images. Choose **one** option. Either way you end with a file
`my-images.yaml` that names every ZeroRay image **by digest**, so the cluster runs exactly the images of the
bundle even if someone later overwrites a tag in a registry (ADR-0048). The third-party images (PostgreSQL,
Keycloak, MinIO) are pinned by digest in the chart already.

**Option A: pull from the public registry (simplest).** The nodes reach `ghcr.io`
and Docker Hub. The release images are public, so no pull Secret is needed; if you mirror them into a private
registry, create the pull Secret for it in step 4. Write `my-images.yaml` with
the digests the bundle recorded when it was built:

```sh
d() { grep "^$1 " images/images.txt | cut -d' ' -f3; }
cat > my-images.yaml <<EOF
images:
  controlplane: {tag: "$VERSION", digest: "$(d controlplane)"}
  dataplane: {tag: "$VERSION", digest: "$(d dataplane)"}
  acmeCA: {tag: "$VERSION", digest: "$(d acme-ca)"}
EOF
export RAY_IMAGE="$REG/ray:$VERSION@$(d ray)"
cat my-images.yaml      # every digest is sha256: followed by 64 characters
```

**Option B: copy the images into your own registry.** For clusters that may pull only from an internal
registry. Log in to your registry with crane (`crane auth login registry.example.com -u <user>`), then push
every archive of the bundle. The loop checks each pushed image against the configuration digest the bundle
recorded and stops at the first difference:

```sh
export REG=registry.example.com/zeroray    # your registry and path
: > pushed.txt
grep -v '^#' images/images.txt | while read -r file ref _ config; do
  case "$file" in
    controlplane|dataplane|ray|acme-ca) dst="$REG/$file:$VERSION" ;;
    postgresql|keycloak|minio) dst="$REG/$file:${ref##*:}" ;;
    *) continue ;;      # the Traefik archive is for the single-node installation only
  esac
  crane push "images/$file.tar" "$dst" >/dev/null || { echo "FAILED to push $file"; break; }
  if [ "sha256:$(crane config "$dst" | sha256sum | cut -d' ' -f1)" != "$config" ]; then echo "MISMATCH $file"; break; fi
  echo "$file ${dst%:*} ${dst##*:} $(crane digest "$dst")" >> pushed.txt
done
wc -l pushed.txt        # 7 pushed.txt; any FAILED or MISMATCH line above means: stop and ask the project team
```

(macOS: `shasum -a 256` instead of `sha256sum`.) Then write `my-images.yaml` from the digests your registry
gave the copies:

```sh
{ echo "images:"
  while read -r file repo tag digest; do
    case "$file" in ray) continue ;; acme-ca) file=acmeCA ;; esac
    printf '  %s: {repository: "%s", tag: "%s", digest: "%s"}\n' "$file" "$repo" "$tag" "$digest"
  done < pushed.txt
  echo "  pullSecrets: []      # delete this line if your registry needs credentials (then create zeroray-registry in step 4)"
} > my-images.yaml
export RAY_IMAGE="$(grep '^ray ' pushed.txt | cut -d' ' -f2):$VERSION@$(grep '^ray ' pushed.txt | cut -d' ' -f4)"
cat my-images.yaml
```

## Step 4: namespaces and Secrets

The chart can create its namespaces itself, but the pull Secret and the certificate have to exist before the
first pod starts, so you create the namespaces first. They enforce the `restricted` Pod Security level, as the
chart would.

```sh
for ns in zeroray-controlplane zeroray-dataplane zeroray-idp zeroray-ray; do
  kubectl create namespace "$ns"
  kubectl label namespace "$ns" pod-security.kubernetes.io/enforce=restricted \
    pod-security.kubernetes.io/warn=restricted pod-security.kubernetes.io/audit=restricted
done
```

**Pull Secret (option A of step 3).** The commands ask for the deploy token and pass it to `kubectl` on its
input, so it lands neither in your shell history nor on a command line that other users of the machine could
see:

```sh
read -rp 'Deploy token user: ' REG_USER; read -rsp 'Deploy token: ' REG_TOKEN; echo
AUTH=$(printf '%s:%s' "$REG_USER" "$REG_TOKEN" | base64 | tr -d '\n')
for ns in zeroray-controlplane zeroray-dataplane zeroray-idp zeroray-ray; do
  printf '{"auths":{"ghcr.io":{"auth":"%s"}}}' "$AUTH" | kubectl -n "$ns" create secret generic \
    zeroray-registry --type=kubernetes.io/dockerconfigjson --from-file=.dockerconfigjson=/dev/stdin
done
unset REG_TOKEN AUTH
```

**Certificate.** All ZeroRay names are covered by one wildcard certificate. It goes into the Secret
`zeroray-tls` in three namespaces. Choose one way:

- *Option A, certificate files* (for example from your IT department or a provider). `tls.crt` must hold the
  certificate followed by the intermediate certificates (full chain), `tls.key` the private key:

  ```sh
  for ns in zeroray-controlplane zeroray-dataplane zeroray-idp; do
    kubectl -n "$ns" create secret tls zeroray-tls --cert=tls.crt --key=tls.key
  done
  ```

  Remember to replace the Secrets before the certificate expires (same command with
  `--dry-run=client -o yaml | kubectl apply -f -`), then restart the control plane
  (`kubectl -n zeroray-controlplane rollout restart deployment/zeroray-controlplane`) so that the admin UI
  serves the new one. The data plane notices the change by itself.

- *Option B, cert-manager.* If the cluster has cert-manager with a ClusterIssuer that can do DNS-01 for your
  domain (a wildcard certificate needs DNS-01):

  ```sh
  kubectl get clusterissuer                       # note the name
  sed -e "s/demo.example.com/$DOMAIN/g" -e "s/CHANGE-ME/<your issuer>/" kubernetes/certificates.yaml | kubectl apply -f -
  kubectl get certificate -A | grep zeroray-tls   # wait until all three say READY True
  ```

Check: `kubectl get secret -A | grep -E 'zeroray-(tls|registry)'` lists `zeroray-tls` three times and,
with option A of step 3, `zeroray-registry` four times.

## Step 5: write your values files

Helm takes its settings from values files. Next to `my-images.yaml` from step 3 you write two more, and later a
fourth.

**1. `my-values.yaml`: the settings.** Copy the example and change what is marked `CHANGE`:

```sh
cp kubernetes/values-existing-cluster.yaml my-values.yaml
```

Open `my-values.yaml` in an editor and set:

- `controlplane.networkPolicy.adminIngressFrom`: your administrator networks instead of `203.0.113.0/24`.
  Several networks are several `- ipBlock:` entries.
- `keycloak.bundled.ingressFrom`: the namespace and the pod label of your ingress controller, so that only
  the controller can reach Keycloak (Keycloak believes the `X-Forwarded-*` headers of whoever reaches it).
  Find them with `kubectl get pods -A -l 'app.kubernetes.io/name in (traefik,ingress-nginx,rke2-ingress-nginx,haproxy-ingress,contour,envoy)' --show-labels`:
  the first column is the namespace, and the labels show the pod's `app.kubernetes.io/name`. For example K3s:
  namespace `kube-system`, label `traefik`. If your controller runs with `hostNetwork: true` (see
  `kubectl -n <namespace> get pod <pod> -o jsonpath='{.spec.hostNetwork}'`), replace the whole entry with an
  `- ipBlock: {cidr: <node network>}`.

The other settings are explained in the file's comments. You do not need to change them for a first installation.

**2. `my-domain.yaml`: the names**, generated from your variables:

```sh
cat > my-domain.yaml <<EOF
baseDomain: $DOMAIN
controlplane:
  identity:
    adminURL: https://admin.$DOMAIN
keycloak:
  bundled:
    hostname: https://keycloak.$DOMAIN
EOF
```

**3. The Keycloak realm** with your names in it (the realm file uses `zeroray.localhost` as a placeholder):

```sh
sed "s/zeroray\.localhost/$DOMAIN/g" realm/realm-zeroray-dev.json.tmpl > my-realm.json.tmpl
```

Keep these files together with `my-images.yaml` from step 3: every later upgrade needs them. They contain no
passwords.

## Step 6: install the chart

Use Helm 3 (`helm version`; 3.19 is the tested release). On a Linux workstation without Helm, use the bundle's:
`export PATH=$PWD/bin:$PATH`.

```sh
helm upgrade --install zeroray chart/ --namespace zeroray --create-namespace \
  -f my-values.yaml -f my-images.yaml -f my-domain.yaml --set-file keycloak.bundled.realmTemplate=my-realm.json.tmpl \
  --set controlplane.breakGlassToken.generate=true \
  --timeout 10m
```

`--set controlplane.breakGlassToken.generate=true` creates the break-glass token for the setup in steps 9 and
10; step 10 removes it again. Do **not** add `--wait`: the data plane becomes ready only after step 10.

Wait for the components (each command returns when its pods are ready; the first start takes a few minutes
because images are pulled):

```sh
kubectl -n zeroray-controlplane rollout status statefulset/zeroray-postgresql --timeout 10m
kubectl -n zeroray-idp rollout status deployment/zeroray-keycloak --timeout 10m
kubectl -n zeroray-controlplane rollout status deployment/zeroray-controlplane --timeout 10m
kubectl -n zeroray-controlplane rollout status deployment/zeroray-acme-ca --timeout 10m
kubectl get pods -n zeroray-controlplane; kubectl get pods -n zeroray-idp; kubectl get pods -n zeroray-dataplane
```

The data plane pods show `Running` with `0/1` ready. That is expected until step 10.

**Important: back up now.** At its first start the control plane created its keys in the SoftHSM2 token on the
volume `zeroray-controlplane-token`, and the chart created the Secret `zeroray-generated` with all generated
passwords. Without both, the encrypted data cannot be read. Both survive `helm uninstall`. See [Backup](#backup).

## Step 7: Keycloak ingress and DNS records

**Keycloak ingress.** Use the IngressClass name from step 1:

```sh
sed -e "s/demo.example.com/$DOMAIN/g" -e "s/CHANGE-ME/<your ingress class>/" kubernetes/keycloak-ingress.yaml | kubectl apply -f -
```

**Addresses.** Read the three external addresses:

```sh
kubectl -n zeroray-dataplane get svc zeroray-dataplane          # EXTERNAL-IP = address 1
kubectl -n zeroray-controlplane get svc zeroray-controlplane    # EXTERNAL-IP = address 2
kubectl -n zeroray-idp get ingress zeroray-keycloak             # ADDRESS     = address 3
```

`<pending>` means the cluster has no free load balancer address: see [Troubleshooting](#troubleshooting). Some
cloud load balancers show a host name instead of an IP; then use CNAME records below instead of A records.

**DNS records.** Create them in your DNS zone (or ask whoever manages it):

| Name | Type | Value |
| --- | --- | --- |
| `*.<domain>` | A | address 1 (data plane: portal, tunnel, applications) |
| `admin.<domain>` | A | address 2 (admin UI) |
| `keycloak.<domain>` | A | address 3 (ingress controller) |

The two named records win over the wildcard. Wait until they resolve:

```sh
for h in portal tunnel admin keycloak; do printf '%-9s ' $h; dig +short "$h.$DOMAIN" | tail -n1; done
```

**Check.** Keycloak must answer with your certificate, and the admin UI must answer from your workstation:

```sh
curl -sS "https://keycloak.$DOMAIN/realms/$REALM/.well-known/openid-configuration" | jq -r .issuer
#   https://keycloak.<domain>/realms/zeroray-dev
curl -sS -o /dev/null -w '%{http_code}\n' "https://admin.$DOMAIN/"
#   200 (or a 30x redirect)
```

A certificate error means the Secret `zeroray-tls` is wrong (not the full chain, or another domain). A
timeout on `admin` means your workstation's address is not in `adminIngressFrom`, or your load balancer hides
client addresses (see Troubleshooting).

## Step 8: set up second factors in Keycloak

The test realm has three users and requires a second factor at login. This step makes a **security key**
(WebAuthn, for example a YubiKey) the default second factor and keeps an **authenticator app** (TOTP, QR code)
as the alternative. It also fixes the settings that the first installations needed. Run the script from the
bundle inside the Keycloak container:

```sh
kubectl -n zeroray-idp exec -i deploy/zeroray-keycloak -- bash -s < kubernetes/keycloak-realm-setup.sh
```

It ends with `keycloak-realm-setup: done (realm zeroray-dev)`. Running it again is safe. On a fresh
installation the chart already imports the realm with the second-factor settings below
(`keycloak.bundled.secondFactor`, default `webauthn`); the script still adds the rest (group, default roles,
admin console URL) and brings a realm imported by an older chart in line. It needs Keycloak
26.4 or later (the bundled one is 26.8); keep that in mind if you ever adapt it for another Keycloak. For the authenticator
app as the default instead, run it with `env SECOND_FACTOR=totp` in front of `bash -s`, and set
`keycloak.bundled.secondFactor` in `my-values.yaml` to the same value (`totp`), so that a Keycloak that imports
the realm again starts with the same second factor. What it changes, so that
you can check it in the Keycloak admin console (see [Users](#users) for how to open it):

| Where in the admin console (realm `zeroray-dev`) | Setting |
| --- | --- |
| Authentication > Required actions | *Webauthn Register*, *Configure OTP*, *Update Password* and *Delete Credential* on, none of them a default action: the login flow below decides when a user enrols a second factor |
| Authentication > Flows > *zeroray browser otp* | *WebAuthn Authenticator* added as an alternative to the OTP form, first in order, with the reference `hwk` |
| Authentication > Flows > *zeroray browser forms* | New step *zeroray browser second factor setup* after it: when a login used no second factor (a new user, or one who deleted the last one), the user must register a security key before the login completes, or an authenticator app if the user holds the realm role `zeroray-totp` (for people without a key). Without this step such a user would get in with the password alone. After the factor, an *Allow access* step records its reference (`hwk` or `otp`, configs `amr setup default` and `amr setup alternative`), so the login that registers the factor already counts as using it. |
| Authentication > Flows > *zeroray direct grant denied*, bound as the realm's direct grant flow; Clients > each client > *Direct access grants* off | No client can trade a password alone for a token (password grant), so nobody can reach the account API without the second factor |
| Realm roles | `zeroray-totp` (with TOTP as the default: `zeroray-security-key`), see above |

**Do not change these by hand.** Never disable or delete the *zeroray browser second factor setup* step or
the *zeroray direct grant denied* flow, never bind another direct grant flow to the realm, and never give a
client its own browser or direct grant flow (*Clients > client > Advanced > Authentication flow overrides*): each
of these lets a password alone in again. The script stops with an error if a client has such an override.
| Authentication > Policies > Webauthn Policy | Relying party name *ZeroRay*, authenticator attachment *cross-platform* (USB/NFC keys such as a YubiKey), user verification *discouraged* (no PIN; the key is the second factor after the password) |
| Users > each user > Role mapping | `default-roles-zeroray-dev` (without it the account console shows "Something went wrong", HTTP 403) |
| Groups | `zeroray-policy-admins`, with `alice` as member |
| Realm `master` > Realm settings > Frontend URL | `http://localhost:8080`, so the admin console login stays on the port-forward |

Keycloak 26 calls a security key a **Passkey** on its pages, for example "Use your Passkey to sign in". It is
the same thing.

## Step 9: first configuration with the break-glass token

Now you tell the control plane about Keycloak, make two Keycloak groups administrators, and create the token
the data plane joins with. You do it through the Admin API with the break-glass token, because nobody can log
in to the admin UI yet.

Prepare a private working directory for the break-glass token and an `api` helper. The token goes into a file
that only you can read, and curl reads it from there, so it never appears on a command line, in the shell
history or on the screen:

```sh
ADMIN=https://admin.$DOMAIN/api/admin/v1
SETUP=$(mktemp -d); chmod 700 "$SETUP"
kubectl -n zeroray-controlplane get secret zeroray-generated -o jsonpath='{.data.break-glass-token}' \
  | base64 -d | sed 's/^/Authorization: Bearer /' > "$SETUP/auth"
api() { curl -sS --fail-with-body -H "@$SETUP/auth" "$@"; }
api "$ADMIN/identity-providers" | jq .        # test: prints {"items": [] ...}
```

An HTTP 401 means the token is missing (did step 6 run with `generate=true`?).

The Keycloak client ID and secret go from their Secret straight into the request body below, on a pipe.

**1. Register Keycloak as identity provider** (for the portal):

```sh
IDP_ID=$(kubectl -n zeroray-controlplane get secret zeroray-controlplane-oidc -o json \
  | jq --arg i "https://keycloak.$DOMAIN/realms/$REALM" '{display_name: "Keycloak", type: "keycloak", issuer: $i,
      client_id: (.data["client-id"] | @base64d), client_secret: (.data["client-secret"] | @base64d)}' \
  | api -X POST "$ADMIN/identity-providers" -H 'Content-Type: application/json' --data-binary @- | jq -r .id)
echo "$IDP_ID"      # an ID, not empty and not null
```

If this fails with a message about the issuer, the control plane cannot reach `https://keycloak.<domain>`
from inside the cluster: see Troubleshooting.

**2. Allow admin login through Keycloak** (the realm's client also serves as admin client):

```sh
ETAG=$(api "$ADMIN/identity-providers/$IDP_ID" | jq -r .etag)
kubectl -n zeroray-controlplane get secret zeroray-controlplane-oidc -o json \
  | jq '{admin_client: {client_id: (.data["client-id"] | @base64d), client_secret: (.data["client-secret"] | @base64d)}}' \
  | api -X PATCH "$ADMIN/identity-providers/$IDP_ID" -H 'Content-Type: application/merge-patch+json' -H "If-Match: $ETAG" \
      --data-binary @- | jq .admin_client.client_id
```

**3. Administrator roles for Keycloak groups.** ZeroRay separates duties: a *System Administrator* publishes
applications but cannot decide who may use them; a *Policy Administrator* writes the access policies. One group
per role (step 8 put `alice` in both):

```sh
for m in "zeroray-admins:System Administrator" "zeroray-policy-admins:Policy Administrator"; do
  api -X POST "$ADMIN/admin-role-mappings" -H 'Content-Type: application/json' -d "$(jq -n \
    --arg i "$IDP_ID" --arg g "${m%%:*}" --arg r "${m#*:}" \
    '{idp_id: $i, group_id: $g, group_display_name: $g, role: $r}')" | jq -c '{group_id, role}'
done
```

Without the Policy Administrator mapping you could publish applications but never give anyone access to them.

**4. Data plane join token** (valid one year), stored straight into a Secret, and the control plane's CA
fingerprint, which the data plane uses to recognize the real control plane:

```sh
api -X POST "$ADMIN/enrollment-tokens" -H 'Content-Type: application/json' \
  -d '{"kind":"dataplane","description":"data plane join","expires_in_seconds":31536000}' \
  | jq -jr .token | kubectl -n zeroray-dataplane create secret generic zeroray-dataplane-join --from-file=token=/dev/stdin
FP=$(kubectl -n zeroray-controlplane exec deploy/zeroray-controlplane -c controlplane -- \
  /usr/local/bin/controlplane pki trust-bundle -fingerprint)
echo "$FP"          # 64 hexadecimal characters
```

## Step 10: join the data plane and remove the break-glass token

Write the third values file and upgrade **without** the break-glass setting. This one upgrade turns on the edge
link and switches the break-glass token off:

```sh
cat > my-edge.yaml <<EOF
dataplane:
  edge:
    enabled: true
    joinTokenSecret: zeroray-dataplane-join
    joinCAFingerprint: "$FP"
EOF
helm upgrade --install zeroray chart/ --namespace zeroray \
  -f my-values.yaml -f my-images.yaml -f my-domain.yaml -f my-edge.yaml --set-file keycloak.bundled.realmTemplate=my-realm.json.tmpl \
  --timeout 10m
kubectl -n zeroray-controlplane rollout status deployment/zeroray-controlplane --timeout 10m
kubectl -n zeroray-dataplane rollout status deployment/zeroray-dataplane --timeout 10m
```

Both data plane pods are now `1/1` ready. The chart keeps generated values in its Secret even when they are
switched off, so delete the token there too, and the copy in your working directory:

```sh
kubectl -n zeroray-controlplane patch secret zeroray-generated --type=json \
  -p '[{"op":"remove","path":"/data/break-glass-token"}]'
rm -rf "$SETUP"
curl -sS -o /dev/null -w '%{http_code}\n' "https://portal.$DOMAIN/"      # 200 or a redirect
```

From now on, administrators log in to the admin UI with Keycloak and a second factor. Keep `my-edge.yaml` with
the other files: every later `helm upgrade` needs all four values files.

## Step 11: first login

Each test user's initial password is in the Secret `zeroray-generated`. Show one at a time when you need it,
and clear the screen afterwards (`clear`), or pipe it into your clipboard instead (`| pbcopy` on macOS,
`| xclip -selection clipboard` on Linux) and leave out the `; echo`:

```sh
kubectl -n zeroray-controlplane get secret zeroray-generated -o jsonpath='{.data.alice-password}' | base64 -d; echo
```

| User | Groups | Use |
| --- | --- | --- |
| `alice` | `zeroray-admins`, `zeroray-policy-admins`, `engineering` | Administrator (both roles) and user |
| `bob` | `engineering` | Ordinary user |
| `carol` | `contractors` | User who will be denied (to see a policy at work) |

1. Open `https://admin.<domain>/`, select **Sign in with Keycloak**, log in as `alice`.
2. Keycloak asks you to register a security key: insert it and touch it when the browser asks. No PIN is
   asked. You land on the admin dashboard.
3. In a private browser window, open `https://portal.<domain>/` and log in as `bob` the same way. The portal is
   empty: no application is published yet.

Want an authenticator app as well, or a second key? Each user manages their second factors in Keycloak's
account console, `https://keycloak.<domain>/realms/zeroray-dev/account/` (*Account security > Signing in*). An
app added there is offered under **Try another way** at the next login. A user who deletes their only second
factor there must register a new one at the next login, before it completes. Lost keys: see [Users](#users).

## Step 12: a ray in the cluster

Applications are reached through rays. This ray runs in the cluster and reaches what the cluster's
pods reach. For applications in another network, run a ray there with Docker Compose instead
([rays.md](../../docs/operations/rays.md), with `ZERORAY_DATAPLANE_URL=https://tunnel.<domain>`).

1. In the admin UI as `alice`: **Connectivity > Ray groups > New ray group**, name `cluster`.
2. **Enrollment tokens > New enrollment token**: kind *Ray enrollment*, group `cluster`, validity 1 hour.
   Copy the token (it is shown once) and the fingerprints of its CA pin line (the value after
   `ZERORAY_ENROLLMENT_CA_FINGERPRINTS=`; `ca_fingerprints` in the API, public). Enter them comma-separated
   as shown, for example `<fingerprint>,<fingerprint>`; the command below keeps the value as one argument.
3. Start the ray:

   ```sh
   read -rsp 'Enrollment token: ' ENROLL; echo
   read -rp 'CA fingerprints (empty if none): ' PIN
   printf %s "$ENROLL" | kubectl -n zeroray-ray create secret generic ray-enrollment --from-file=token=/dev/stdin \
     ${PIN:+"--from-literal=ca-fingerprints=$PIN"}
   unset ENROLL PIN
   sed -e "s/demo.example.com/$DOMAIN/g" -e "s#IMAGE#$RAY_IMAGE#" kubernetes/ray.yaml | kubectl apply -f -
   kubectl -n zeroray-ray rollout status deployment/ray --timeout 5m
   ```

   With step 3 option B and a registry without credentials, delete the `imagePullSecrets` lines from a copy of
   `ray.yaml` first.

4. **Connectivity > Rays** shows the ray **Online** within a minute.

With the Kubernetes operator (`operator.enabled`), a `RayGroup` with `spec.rays` does all of this instead: the
operator runs the rays as a StatefulSet in the RayGroup's namespace and enrolls each one with a single-use token
of its own, pinned to the token's CA fingerprints ([Kubernetes operator guide](../../docs/manuals/kubernetes-operator.md), examples in
[`operator/`](operator/README.md)).

## Step 13: publish the first application

As `alice` in the admin UI:

1. **Access > Applications > New application**: name `Wiki`, hostname label `wiki`, protocol *HTTP* (or the
   real one), target host and port as the ray sees them (for example `wiki.internal.example` and `80`),
   ray group `cluster`. Save.
2. **Access > Policies > New policy**: name `engineering`, kind *Policy*. In the tree, **All of (AND)** with two
   conditions: *Groups* `engineering` (identity provider Keycloak), and *Multi-factor authentication* with **both**
   `hwk` and `otp`. Save.

   Why both: a login with a security key reports `hwk`, a login with an authenticator app `otp`. A rule with only
   `otp` (the form's default) denies everyone who uses a security key.
3. Open the application again, choose the policy in the **Access policy** box and select **Assign policy**.

Check: `bob`, still signed in from step 11, sees *Wiki* in the portal and opens `https://wiki.<domain>/`: the
first login, which registered the key, already counts as a login with the key (`hwk`). (A realm set up by an
earlier version of the script reports only `pwd` for that login; run `keycloak-realm-setup.sh` again, or log
out and log in again with the key.) `carol` does not see it and gets *Access denied* on the address. **Audit log** shows an `access` / `allow` entry for bob.

No DNS record or certificate is needed per application: the wildcard record and certificate cover every
`<label>.<domain>`.

## Country database (GeoIP)

Policies can allow or deny by country (for example "only from CZ and DE"). For that the control plane needs a
country database; without one, no country condition is ever met. Nothing else depends on it, so this part is
optional, but do it now if you plan country rules. `kubernetes/geoip.yaml` creates a 256 MiB volume
`zeroray-geoip` in the control plane namespace and a CronJob that downloads the database on the 5th of every
month, checks that it really is a MaxMind DB file and only then replaces `country.mmdb`. The control plane picks up
a replaced file within a minute, without a restart.

The default source is **DB-IP IP to Country Lite**: free, no account, licence CC BY 4.0. If you show its results
(for example in a report), credit "IP Geolocation by DB-IP (https://db-ip.com)". The CronJob needs outgoing HTTPS
to `download.db-ip.com` (its NetworkPolicy allows port 443) and pulls `docker.io/curlimages/curl`, pinned by
digest; copy that image into your registry like the others (step 3) if the cluster cannot pull from Docker Hub.

1. Create everything and run the first download right away instead of waiting for the 5th:

   ```sh
   kubectl apply -f kubernetes/geoip.yaml
   kubectl -n zeroray-controlplane create job geoip-first --from=cronjob/zeroray-geoip-update
   kubectl -n zeroray-controlplane wait --for=condition=complete job/geoip-first --timeout 10m
   kubectl -n zeroray-controlplane logs job/geoip-first
   ```

   The log ends with `geoip: /geoip/country.mmdb replaced (... bytes)`. If the job fails, the log says why.

2. Only now tell the chart about the file. In `my-values.yaml`, uncomment the `geoip:` lines at the start of
   the `controlplane:` block so that they read as below, and run the `helm upgrade` of step 10 again:

   ```yaml
   controlplane:
     geoip:
       volume:
         persistentVolumeClaim:
           claimName: zeroray-geoip
           readOnly: true
       file: country.mmdb
   ```

   The order matters: a configured file that does not exist stops the control plane.

3. Check: `kubectl -n zeroray-controlplane logs deploy/zeroray-controlplane | grep -i geoip` prints
   neither `no GeoIP database configured` nor `is ignored`. After each monthly update it prints
   `geoip database reloaded`.

**Behind an HTTPS proxy.** The NetworkPolicy `zeroray-geoip-update` allows port 443 to public addresses only.
If the cluster must go out through a proxy, edit `kubernetes/geoip.yaml` before step 1: in the NetworkPolicy,
replace the `to:` list with an `ipBlock` for the proxy's address (`cidr: 10.1.2.3/32`) and its port, and add
`HTTPS_PROXY` (for example `http://10.1.2.3:3128`) next to `GEOIP_SOURCE` under `env:`.

**MaxMind GeoLite2 instead.** Create a free MaxMind account, accept the GeoLite2 licence, create a licence key and
store both in a Secret, then switch the source and run step 1 again (from `create job`, with a new job name):

```sh
read -rp 'MaxMind account ID: ' MM_ID; read -rsp 'MaxMind licence key: ' MM_KEY; echo
kubectl -n zeroray-controlplane create secret generic zeroray-geoip-maxmind \
  --from-file=account-id=<(printf %s "$MM_ID") --from-file=license-key=<(printf %s "$MM_KEY")
unset MM_ID MM_KEY
kubectl -n zeroray-controlplane set env cronjob/zeroray-geoip-update GEOIP_SOURCE=maxmind
```

**Your own file** (no internet access from the cluster): suspend the CronJob
(`kubectl -n zeroray-controlplane patch cronjob zeroray-geoip-update -p '{"spec":{"suspend":true}}'`) and
copy a MaxMind DB format country file into the volume as `country.mmdb` with any pod that mounts it.

## Final check

- [ ] Every pod is `Running` and ready: `kubectl get pods -A | grep zeroray`.
- [ ] `alice` logs in to the admin UI with a security key.
- [ ] `bob` opens the application from the portal; `carol` is denied.
- [ ] The ray is **Online**.
- [ ] `kubectl -n zeroray-controlplane get secret zeroray-generated -o jsonpath='{.data.break-glass-token}'`
      prints nothing.
- [ ] A first backup exists (below), and `my-values.yaml`, `my-images.yaml`, `my-domain.yaml`, `my-edge.yaml`
      and `my-realm.json.tmpl` are stored safely.
- [ ] The password grant is refused: `curl -s -d grant_type=password -d client_id=admin-cli -d username=bob -d password=wrong "https://keycloak.$DOMAIN/realms/$REALM/protocol/openid-connect/token" | grep -o unauthorized_client`
      prints `unauthorized_client` (no client may trade a password for a token). The wrong password is on purpose:
      without step 8 the answer would be `invalid_grant`.

## Users

ZeroRay stores no passwords; users live in Keycloak. Its admin console is deliberately not published. Open it
through a port-forward:

```sh
kubectl -n zeroray-controlplane get secret zeroray-generated -o jsonpath='{.data.keycloak-admin-password}' | base64 -d; echo
kubectl -n zeroray-idp port-forward svc/zeroray-keycloak 8080:8080
```

Browse to `http://localhost:8080/admin/`, log in as `admin`, switch to the realm `zeroray-dev`, and:

- **New user**: *Users > Add user*, then *Credentials > Set password* (temporary), and *Groups > Join group*:
  `engineering` for users, `zeroray-admins` and `zeroray-policy-admins` for administrators. New users get
  the default roles, and the login flow makes them register a security key at the first login. A user without a
  security key: *Role mapping > Assign role* `zeroray-totp` before the first login; they set up an
  authenticator app instead.
- **Replacing a key** (the user still has the old one): the user adds the new key first in the account console
  (*Account security > Signing in > Set up Passkey*) and only then deletes the old one, so there is never a
  moment without a second factor.
- **Lost security key**: *Users > user > Credentials*, delete the *webauthn* entry, and on the same page
  *Reset password* with *Temporary* on. Then *Users > user > Sessions > Sign out*: deleting a credential does
  not end sessions that already exist. Give the user the new password through another channel (phone, in
  person). At the next login the user sets a password and registers a new key before the login completes. The
  password reset matters: whoever knows the password at that moment can register their own key.
- **Test users**: once you have your own accounts, delete `alice`, `bob` and `carol` (keep at least one account
  in `zeroray-admins`).

For your organization's own identity provider (Keycloak or Microsoft Entra ID) instead of the bundled one, see
[identity-providers.md](../../docs/operations/identity-providers.md).

## Upgrade

1. Get and check the new bundle (step 2), unpack it next to the old one, copy `my-values.yaml`,
   `my-domain.yaml` and `my-edge.yaml` into it, `cd` into it and set the variables again (`VERSION` changes).
2. Make the new images available and write the new `my-images.yaml` (step 3, same option as before; it sets
   `RAY_IMAGE` too). Compare the new `kubernetes/values-existing-cluster.yaml` with your `my-values.yaml`
   and take over new settings (`diff kubernetes/values-existing-cluster.yaml my-values.yaml`).
3. Regenerate `my-realm.json.tmpl` from the new `realm/` (step 5).
4. Upgrade and watch:

   ```sh
   helm upgrade zeroray chart/ --namespace zeroray \
     -f my-values.yaml -f my-images.yaml -f my-domain.yaml -f my-edge.yaml --set-file keycloak.bundled.realmTemplate=my-realm.json.tmpl \
     --timeout 10m
   kubectl -n zeroray-controlplane rollout status deployment/zeroray-controlplane --timeout 10m
   kubectl -n zeroray-dataplane rollout status deployment/zeroray-dataplane --timeout 10m
   kubectl -n zeroray-ray set image deployment/ray ray="$RAY_IMAGE"
   ```

5. Run the Keycloak script of the new bundle again (step 8).

Database migrations run by themselves when the control plane starts. Never change chart objects by hand
(`kubectl edit`, `kubectl set image` on chart objects): the next `helm upgrade` would conflict with them. Put
changes in `my-values.yaml`. Rollback and migrations: [upgrade.md](../../docs/operations/upgrade.md).

**Data plane join token.** It is valid one year, and replicas need it whenever they restart. Before it expires:
run the `helm upgrade` above once more with `--set controlplane.breakGlassToken.generate=true`, load the values of
step 9, run `kubectl -n zeroray-dataplane delete secret zeroray-dataplane-join`, repeat step 9 part 4, then
run the `helm upgrade` above without the break-glass setting and delete the token as in step 10.

## Backup

Back up as described in [backup-and-restore.md](../../docs/operations/backup-and-restore.md); the scripts in
[`deploy/backup/`](../backup/backup.sh) handle the bundled database, both tokens, the bundled MinIO's recordings and
the Keycloak volume. What matters:

- the control plane token volume `zeroray-controlplane-token` and the Secret `zeroray-generated`
  (without them the encrypted data cannot be read),
- the database (PostgreSQL in `zeroray-controlplane`),
- the private ACME CA volume `zeroray-acme-ca`,
- the Keycloak volume `zeroray-keycloak-data` (users and their second factors),
- the session recordings: the bundled MinIO's volume, or your own bucket with its own tools,
- your `my-*` files and the certificate. (The GeoIP volume needs no backup: the CronJob downloads it again.)

## Uninstall

```sh
kubectl -n zeroray-ray delete deployment ray
helm uninstall zeroray --namespace zeroray
```

This keeps the namespaces, the token volume, the database volumes and the generated Secret on purpose, so a
reinstall finds its data again. To remove **everything, including all data**, also delete the namespaces:

```sh
kubectl delete namespace zeroray-controlplane zeroray-dataplane zeroray-idp zeroray-ray zeroray
```

Then delete the DNS records. With cert-manager nothing else is left (the Certificates were in the namespaces).

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `ErrImagePull` / `ImagePullBackOff` | `kubectl -n <ns> describe pod <pod>` shows the reason. Option A: the image tag does not exist (release versions without `v`), or, with a private mirror, the pull Secret is missing in that namespace or its token may not read the images. Option B: wrong `repository` or tag in `my-values.yaml`. |
| Pod `Pending` | `kubectl -n <ns> describe pod <pod>`: no default StorageClass (PVC `Pending`), or not enough CPU or memory. |
| `EXTERNAL-IP` stays `<pending>` | The cluster has no free LoadBalancer address. Ask for two addresses (MetalLB pool, cloud quota). With K3s ServiceLB on one node, port 443 is already taken by the ingress controller: use the single-node guide. |
| `curl` to `admin.<domain>` times out | Your address is not in `adminIngressFrom`, or the load balancer replaces client addresses (some cloud load balancers in "instance" or proxy mode). Check `kubectl -n zeroray-controlplane logs deploy/zeroray-controlplane` for your requests; add the address the cluster sees. |
| Keycloak 502 / 504 / timeout through the ingress | The ingress controller cannot reach Keycloak: `keycloak.bundled.ingressFrom` in `my-values.yaml` does not match its namespace and pod label (step 5), or the controller runs with `hostNetwork` (some RKE2 setups) and connects from node addresses: then use an `ipBlock` with the node network. Fix and run the `helm upgrade` again. |
| Step 9 part 1: issuer error | The control plane cannot fetch `https://keycloak.<domain>/realms/zeroray-dev/.well-known/openid-configuration`. Check from a test pod in another namespace: `kubectl -n default run t --rm -it --image=curlimages/curl --restart=Never -- curl -sv https://keycloak.$DOMAIN/realms/$REALM`. If that works, the control plane's NetworkPolicy blocks the port. Common causes: the ingress controller's pod port is not in `controlplane.networkPolicy.externalEgressPorts` (add it), or DNS inside the cluster does not resolve the name. |
| Data plane stays `0/1` after step 10 | `kubectl -n zeroray-dataplane logs deploy/zeroray-dataplane` and the control plane log. A wrong fingerprint or an expired token: repeat step 9 part 4. |
| Admin UI: "Login failed ... your groups map to no administrator role" | Step 9 part 3 missing, or the user is not in `zeroray-admins` / `zeroray-policy-admins`. |
| Keycloak account console: "Something went wrong" | The user lacks `default-roles-zeroray-dev`: run step 8 again. |
| Security key not accepted, or a PIN is asked | Run step 8 again (cross-platform, no user verification). Platform authenticators (Windows Hello, Touch ID) are deliberately not offered. |
| Application in the portal, but "Access denied" for a security-key user | The policy's MFA rule lists only `otp`: add `hwk` (step 13). |
| Ray not **Online** | `kubectl -n zeroray-ray logs deploy/ray`. Token expired or already used: delete the Secret `ray-enrollment` and the PVC `ray-state`, create a new token, repeat step 12. |
| Country conditions never match | No country database (section above), or `kubectl -n zeroray-controlplane logs job/<name>` of the last GeoIP job shows a failed download: the cluster blocks outgoing HTTPS, or a proxy is required. |
| Web application 502 | The ray cannot reach the target: check host and port from the ray's network. |

## Towards production

This installation runs the test dependencies inside the cluster. For production, change in `my-values.yaml`
(details in the [chart README](../helm/zeroray/README.md) and [install.md](../../docs/operations/install.md)):

- **Database**: `database.cloudnativepg` (three PostgreSQL instances with failover; needs the CloudNativePG
  operator) or your own PostgreSQL 16 (`database.external.existingSecret`), instead of `database.bundled`.
- **Identity provider**: your organization's Keycloak or Microsoft Entra ID
  ([identity-providers.md](../../docs/operations/identity-providers.md)), instead of the bundled Keycloak and its
  test realm. Its client must allow the redirect URI `https://portal.<domain>/api/portal/v1/auth/callback` and
  the post-logout redirect URI `https://portal.<domain>/logged-out` (the bundled realm allows
  `https://portal.<domain>/*`); otherwise logging out ends on an error page of the identity provider.
- **Recordings**: your own S3-compatible store (`controlplane.recordings.objectStorage`) instead of the bundled MinIO.
- **Two clusters**: the reference topology puts the data plane in a DMZ cluster and everything else in a
  management cluster (chart README, *Split topology*).
- **Monitoring and SIEM**: [monitoring.md](../../docs/operations/monitoring.md), [siem.md](../../docs/operations/siem.md).
