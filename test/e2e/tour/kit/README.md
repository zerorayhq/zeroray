# Tour kit (WS13, ADR-0061)

The tour kit gives the feature tour of the `k3d` profile the parts an
ordinary installation does not have: applications the test accounts may
open, a target that shows what the data plane sent upstream, a webhook stub
the test controls, and a syslog sink the test reads. It is a test fixture
and never part of a ZeroRay deliverable. `deploy/ci/k3d-install.sh` sets it
up unless `TOUR_KIT=0`.

| Part | Where it runs | What it does |
| --- | --- | --- |
| `tourkit echo` (`compose.echo.yaml`) | Docker Compose, next to the kit ray `tour-kit` | HTTP target `tour-echo`: on `:8080` (plain) and `:8443` (TLS, a CA of its own) it reflects each request as JSON (`/kit/echo.json`), echoes WebSocket messages (`/kit/ws`), sends server-sent events (`/kit/sse`), serves a page that exercises both (`/kit/live`), redirects to the Host it received over plain HTTP (`/kit/redirect/self/<path>`, path and query kept), to that host on the port the request arrived on (`/kit/redirect/self-port/<path>`) and to another host (`/kit/redirect/elsewhere`), and serves its own and an unrelated CA (`/kit/ca.pem`, `/kit/other-ca.pem`) |
| `compose.pin.yaml` | Docker Compose, added by `k3d-hook.sh ray-start` when `UXT_KIT_CA_FINGERPRINTS` is set | Passes the enrollment token's CA fingerprints to the run-scoped ray as `ZERORAY_ENROLLMENT_CA_FINGERPRINTS`, which pins them at enrollment (ADR-0094, `connectivity.ray-pinned-enrollment`); public values |
| `tourkit services` (`k3d-services.yaml`) | Namespace `zeroray-tourkit` of the cluster | Webhook stub on `:443` (IF-9): `POST /hook/<key>` answers with the verdict the test set for that key (allow, deny, pending as 202, or a server error) and keeps every call with its raw body and `Zeroray-Webhook-*` headers. Syslog sink on `:6514`: TLS (1.2 or later), RFC 5425 octet counting or LF framing, keeps the messages. Control API on `:8080` |
| `tourprepare` (`../../cmd/tourprepare`) | Once, from the install script | Enrolls the kit ray next to the echo target and the sample SSH, Telnet, VNC and RDP targets, publishes the applications the profile lists in `existing_apps` (`Tour kit echo`, `Tour kit SSH`, `Tour kit Telnet`, `Tour kit VNC`, `Tour kit RDP`, `Tour kit SSH recorded`) and one policy that allows `ZERORAY_E2E_ALLOWED_GROUP` (`engineering` on k3d); creates the self-signed certificate `Tour kit certificate` (host `tour-kit-certificate.zeroray.localhost`, which no application uses) so the certificate list is not empty |
| `k3d-hook.sh` | On the runner, from the tour (profile field `kit_cmd`, capability `kit-hook`; `kit-ray` declared for the ray commands) | Changes no API offers, on the cluster named in `ZERORAY_E2E_KUBE_CONTEXT` only (`deploy/ci/e2e-hook-lib.sh`): `recording-storage stop\|start` (the bundled MinIO), `ray-start`/`ray-kill`/`ray-stop`/`ray-logs`/`ray-target-host <uxt-name>` (run-scoped rays with their own `target-web`; `ray-start` pins the token's CA fingerprints from `UXT_KIT_CA_FINGERPRINTS` through `compose.pin.yaml`), `dataplane-add`/`dataplane-remove` (state in `UXT_STATE_DIR`: `dataplane-replicas`, `removed-replicas`), `restart dataplane\|controlplane`, `audit-verify-anchors` (`controlplane audit verify-anchors` on standard input in the control plane container), `kit-drive-files`, `k8s-application`/`k8s-ingress`/`k8s-ingress-app`/`k8s-events`/`k8s-delete` (run-scoped custom resources and Ingresses in the namespace of the Kubernetes operator examples, `UXT_K8S_NAMESPACE`, default `web-team`; capability `kubernetes-operator`), `k8s-ray-pin <namespace> <pod>` (the CA pin an in-cluster ray pod was given: its token and fingerprints file paths and the public `<pod>.ca-fingerprints` key, never a token), `run-end <run id>` |

Both services run as user 65532 in a distroless static image
(`Dockerfile`), with a read-only root file system and no capabilities. The
webhook stub listens on 443 through the pod's
`net.ipv4.ip_unprivileged_port_start` sysctl, because the control plane's
egress policy allows external port 443 (and, with the kit, 6514). Their TLS
certificates come from a CA made at start-up; the CA's key never leaves the
process.

## Control API

The install forwards the control API to `http://localhost:18091`, which the
profile names as `siem_sink` and `webhook_stub`. It has no authentication,
so the kit's Service exposes only the webhook stub and the syslog sink; the
port-forward goes to the Deployment's pod (`deploy/tour-kit`). The tour's client is
`framework/kit.ts`.

| Request | Meaning |
| --- | --- |
| `GET /info` | `webhook_base_url` and the syslog destination (`host`, `port`, `transport: tcp_tls`, `server_name`) as the control plane reaches them |
| `GET /ca.pem` | The CA of the webhook and syslog certificates, for `ca_bundle_pem` |
| `PUT /hooks/<key>` | Body `{"verdict":"allow"\|"deny"\|"pending"\|"error","ttl":60,"reason":"..."}` |
| `DELETE /hooks/<key>` | Forget the hook and its calls |
| `GET /hooks/<key>/calls` | Calls the hook received, oldest first |
| `GET /syslog/messages?contains=a&contains=b` | Received messages that contain every given string |

The API has no authentication: it is reachable only through the
port-forward of the disposable cluster. Each feature uses hook keys and
message filters with its run ID, so features do not see each other's data.

## Building and running locally

```sh
CGO_ENABLED=0 go build -o /tmp/tourkit ./test/e2e/cmd/tourkit
/tmp/tourkit echo -http :8080 -https :8443 -names localhost
/tmp/tourkit services -webhook :9443 -syslog :6514 -control :8081 -names localhost
go test ./test/e2e/cmd/tourkit ./test/e2e/cmd/tourprepare
```

`deploy/ci/k3d-install.sh` builds the image `zeroray/tourkit:<tag>`,
imports it into the cluster, applies `k3d-services.yaml`, waits for the
deployment, starts the port-forward and runs `tourprepare` with the
settings of the e2e environment file.
