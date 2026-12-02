{{/*
Common helpers of the ZeroRay chart.
*/}}

{{- define "zeroray.chart" -}}
{{ .Chart.Name }}-{{ .Chart.Version | replace "+" "_" }}
{{- end }}

{{/* Labels shared by every object; pass a dict with root and component. */}}
{{- define "zeroray.labels" -}}
helm.sh/chart: {{ include "zeroray.chart" .root }}
app.kubernetes.io/name: zeroray
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/part-of: zeroray
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
app.kubernetes.io/version: {{ .root.Chart.AppVersion | quote }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/* Selector labels; pass a dict with root and component. */}}
{{- define "zeroray.selectorLabels" -}}
app.kubernetes.io/name: zeroray
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- define "zeroray.cpNamespace" -}}{{ .Values.namespaces.controlplane }}{{- end }}
{{- define "zeroray.dpNamespace" -}}{{ .Values.namespaces.dataplane }}{{- end }}
{{- define "zeroray.idpNamespace" -}}{{ .Values.namespaces.idp }}{{- end }}

{{/* Image reference; pass a dict with root and the image values. */}}
{{- /* Image reference: repository:tag, plus @digest when one is pinned
(ADR-0048). The runtime pulls by digest; the tag documents the release. */}}
{{- define "zeroray.image" -}}
{{- $tag := .image.tag | default .root.Chart.AppVersion -}}
{{- $digest := .image.digest | default "" -}}
{{- if and $digest (not (regexMatch "^sha256:[0-9a-f]{64}$" $digest)) -}}
{{- fail (printf "image digest %q of %s is not sha256:<64 hex>" $digest .image.repository) -}}
{{- end -}}
{{ .image.repository }}:{{ $tag }}{{ if $digest }}@{{ $digest }}{{ end }}
{{- end }}

{{- define "zeroray.imagePullSecrets" -}}
{{- with .Values.images.pullSecrets }}
imagePullSecrets:
{{- range . }}
  - name: {{ . }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Pod and container security contexts of every ZeroRay container: non-root,
read-only root filesystem, no capabilities, no privilege escalation, default
seccomp profile (WS12 acceptance criteria, Pod Security Standard
"restricted"). UID 65532 is the nonroot user of the images.
*/}}
{{- define "zeroray.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: {{ .uid | default 65532 }}
runAsGroup: {{ .uid | default 65532 }}
fsGroup: {{ .uid | default 65532 }}
fsGroupChangePolicy: OnRootMismatch
seccompProfile:
  type: RuntimeDefault
{{- end }}

{{- define "zeroray.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
capabilities:
  drop: ["ALL"]
seccompProfile:
  type: RuntimeDefault
{{- end }}

{{/* Object names. */}}
{{- define "zeroray.cp.name" -}}zeroray-controlplane{{- end }}
{{- define "zeroray.dp.name" -}}zeroray-dataplane{{- end }}
{{- define "zeroray.pg.name" -}}zeroray-postgresql{{- end }}
{{- define "zeroray.cnpg.name" -}}zeroray-pg{{- end }}

{{/* Which sides of the product this release installs (topology, ADR-0051). */}}
{{- define "zeroray.hasCP" -}}{{- if has .Values.topology (list "single" "management") -}}true{{- end -}}{{- end }}
{{- define "zeroray.hasDP" -}}{{- if has .Values.topology (list "single" "dmz") -}}true{{- end -}}{{- end }}
{{- define "zeroray.kc.name" -}}zeroray-keycloak{{- end }}
{{- define "zeroray.minio.name" -}}zeroray-minio{{- end }}
{{- define "zeroray.generatedSecretName" -}}zeroray-generated{{- end }}

{{/* Realm name of the bundled Keycloak, read from the realm import file. */}}
{{- define "zeroray.kc.realm" -}}
{{- include "zeroray.validate" . -}}
{{- (.Values.keycloak.bundled.realmTemplate | mustFromJson).realm | default "zeroray-dev" -}}
{{- end }}

{{/*
Pod label that NetworkPolicies select on. It is separate from the
Deployment selector, so a test pod can carry it without being adopted.
*/}}
{{- define "zeroray.networkRoleLabel" -}}zeroray.io/network-role{{- end }}

{{/*
The headless service that resolves to every data plane replica; the control
plane discovers the replicas through it and keeps one edge link per replica
(section 5.13).
*/}}
{{- define "zeroray.dataplane.edgeServiceName" -}}zeroray-dataplane-edge{{- end }}
{{- define "zeroray.dataplane.edgeServiceFQDN" -}}
{{ include "zeroray.dataplane.edgeServiceName" . }}.{{ include "zeroray.dpNamespace" . }}.svc.cluster.local
{{- end }}

{{/*
zeroray.generated returns a random value that the chart generates once and
keeps across upgrades in the Secret zeroray-generated of the control plane
namespace. Values generated during one render are cached in .Values so that
every template sees the same value. Pass a list: root context, key.
*/}}
{{- define "zeroray.generated" -}}
{{- $root := index . 0 -}}
{{- $key := index . 1 -}}
{{- if not (hasKey $root.Values "__generated") -}}
{{- $cache := dict -}}
{{- $existing := lookup "v1" "Secret" (include "zeroray.cpNamespace" $root) (include "zeroray.generatedSecretName" $root) -}}
{{- if $existing -}}
{{- range $k, $v := ($existing.data | default dict) -}}
{{- $_ := set $cache $k ($v | b64dec) -}}
{{- end -}}
{{- else if and $root.Release.IsUpgrade (not $root.Values.secrets.allowRegenerate) -}}
{{- fail (printf "Secret %s/%s not found during an upgrade (or rendered without cluster access). New values would lock out the database and the PKCS#11 token; restore the Secret, or set secrets.allowRegenerate=true if nothing depends on it yet." (include "zeroray.cpNamespace" $root) (include "zeroray.generatedSecretName" $root)) -}}
{{- end -}}
{{- $_ := set $root.Values "__generated" $cache -}}
{{- end -}}
{{- $cache := index $root.Values "__generated" -}}
{{- if not (hasKey $cache $key) -}}
{{- $_ := set $cache $key (randAlphaNum 32) -}}
{{- end -}}
{{- index $cache $key -}}
{{- end }}

{{/* Keys stored in the generated Secret. */}}
{{- define "zeroray.generatedKeys" -}}
{{- $keys := list -}}
{{- if .Values.database.bundled.enabled -}}
{{- $keys = concat $keys (list "postgres-password" "migrate-password" "app-password") -}}
{{- else if .Values.database.cloudnativepg.enabled -}}
{{- $keys = concat $keys (list "migrate-password" "app-password") -}}
{{- end -}}
{{- if and .Values.controlplane.pkcs11.enabled (not .Values.controlplane.pkcs11.existingSecret) -}}
{{- $keys = concat $keys (list "pkcs11-pin" "pkcs11-so-pin") -}}
{{- end -}}
{{- if and .Values.controlplane.breakGlassToken.generate (not .Values.controlplane.breakGlassToken.existingSecret) -}}
{{- $keys = append $keys "break-glass-token" -}}
{{- end -}}
{{- if and .Values.acmeCA.enabled (not .Values.acmeCA.pkcs11.existingSecret) -}}
{{- $keys = concat $keys (list "acme-ca-pin" "acme-ca-so-pin") -}}
{{- end -}}
{{- if .Values.objectStorage.bundled.enabled -}}
{{- $keys = concat $keys (list "minio-access-key" "minio-secret-key") -}}
{{- end -}}
{{- if .Values.keycloak.bundled.enabled -}}
{{- $keys = concat $keys (list "keycloak-admin-password" "oidc-client-secret" "alice-password" "bob-password" "carol-password") -}}
{{- end -}}
{{- toJson $keys -}}
{{- end }}

{{/* Secret and key of the break-glass token; empty name when it is off. */}}
{{- define "zeroray.breakGlass.secretName" -}}
{{- $bg := .Values.controlplane.breakGlassToken -}}
{{- if $bg.existingSecret -}}{{ $bg.existingSecret }}{{- else if $bg.generate -}}{{ include "zeroray.generatedSecretName" . }}{{- end -}}
{{- end }}
{{- define "zeroray.breakGlass.key" -}}
{{- if .Values.controlplane.breakGlassToken.existingSecret -}}{{ .Values.controlplane.breakGlassToken.key }}{{- else -}}break-glass-token{{- end -}}
{{- end }}

{{/* Secret holding the PKCS#11 PINs and the key names in it. */}}
{{- define "zeroray.pkcs11.secretName" -}}
{{- .Values.controlplane.pkcs11.existingSecret | default (include "zeroray.generatedSecretName" .) -}}
{{- end }}
{{- define "zeroray.pkcs11.pinKey" -}}
{{- if .Values.controlplane.pkcs11.existingSecret }}pin{{ else }}pkcs11-pin{{ end -}}
{{- end }}
{{- define "zeroray.pkcs11.soPinKey" -}}
{{- if .Values.controlplane.pkcs11.existingSecret }}so-pin{{ else }}pkcs11-so-pin{{ end -}}
{{- end }}

{{/* Private ACME CA (ADR-0056): names, PIN Secret and keys. */}}
{{- define "zeroray.acme.name" -}}zeroray-acme-ca{{- end }}
{{- define "zeroray.acme.rootConfigMap" -}}zeroray-acme-ca-root{{- end }}
{{- define "zeroray.acme.secretName" -}}
{{- .Values.acmeCA.pkcs11.existingSecret | default (include "zeroray.generatedSecretName" .) -}}
{{- end }}
{{- define "zeroray.acme.pinKey" -}}
{{- if .Values.acmeCA.pkcs11.existingSecret }}pin{{ else }}acme-ca-pin{{ end -}}
{{- end }}
{{- define "zeroray.acme.soPinKey" -}}
{{- if .Values.acmeCA.pkcs11.existingSecret }}so-pin{{ else }}acme-ca-so-pin{{ end -}}
{{- end }}
{{/* Upstream trust source of the control plane: the explicit
controlplane.upstreamTrust.privateCA, else the chart's own CA root. */}}
{{- define "zeroray.upstreamTrust" -}}
{{- $p := .Values.controlplane.upstreamTrust.privateCA | default dict -}}
{{- if or $p.configMap $p.secret -}}
{{- toJson $p -}}
{{- else if .Values.acmeCA.enabled -}}
{{- toJson (dict "configMap" (include "zeroray.acme.rootConfigMap" .) "secret" "" "key" "ca.crt") -}}
{{- else -}}
{{- toJson $p -}}
{{- end -}}
{{- end }}

{{/* Secret and keys with the control plane's database URLs. "managed"
means the chart runs the database (bundled or CloudNativePG) and writes the
URLs itself. */}}
{{- define "zeroray.database.managed" -}}
{{- if or .Values.database.bundled.enabled .Values.database.cloudnativepg.enabled -}}true{{- end -}}
{{- end }}
{{- define "zeroray.database.secretName" -}}
{{- if include "zeroray.database.managed" . -}}zeroray-controlplane-database{{- else -}}{{ .Values.database.external.existingSecret }}{{- end -}}
{{- end }}
{{- define "zeroray.database.urlKey" -}}
{{- if include "zeroray.database.managed" . -}}url{{- else -}}{{ .Values.database.external.urlKey }}{{- end -}}
{{- end }}
{{- define "zeroray.database.migrationsUrlKey" -}}
{{- if include "zeroray.database.managed" . -}}migrations-url{{- else -}}{{ .Values.database.external.migrationsUrlKey }}{{- end -}}
{{- end }}
{{- define "zeroray.database.enabled" -}}
{{- if or (include "zeroray.database.managed" .) .Values.database.external.existingSecret -}}true{{- end -}}
{{- end }}
{{/* Host:port the control plane connects to for a managed database. */}}
{{- define "zeroray.database.host" -}}
{{- if .Values.database.cloudnativepg.enabled -}}
{{- printf "%s-rw.%s.svc" (include "zeroray.cnpg.name" .) (include "zeroray.cpNamespace" .) -}}
{{- else -}}
{{- printf "%s.%s.svc.cluster.local" (include "zeroray.pg.name" .) (include "zeroray.cpNamespace" .) -}}
{{- end -}}
{{- end }}

{{/*
zeroray.tlsSecret renders a kubernetes.io/tls Secret with a self-signed
certificate, generated once and kept across upgrades. Pass a dict with root,
namespace, name, component, cn and dns (list).
*/}}
{{- define "zeroray.selfSignedTLSSecret" -}}
{{- $existing := lookup "v1" "Secret" .namespace .name -}}
{{- $crt := "" -}}
{{- $key := "" -}}
{{- $sans := printf "%s|%s" .cn (join "," .dns) | sha256sum | trunc 16 -}}
{{- if and $existing $existing.data (eq (index ($existing.metadata.annotations | default dict) "zeroray.io/subject-hash" | default "") $sans) -}}
{{- $crt = index $existing.data "tls.crt" -}}
{{- $key = index $existing.data "tls.key" -}}
{{- else -}}
{{- $cert := genSelfSignedCert .cn nil .dns 825 -}}
{{- $crt = $cert.Cert | b64enc -}}
{{- $key = $cert.Key | b64enc -}}
{{- end -}}
apiVersion: v1
kind: Secret
metadata:
  name: {{ .name }}
  namespace: {{ .namespace }}
  labels:
    {{- include "zeroray.labels" (dict "root" .root "component" .component) | nindent 4 }}
  annotations:
    zeroray.io/self-signed: "development only"
    # The certificate is regenerated when its names change.
    zeroray.io/subject-hash: {{ $sans | quote }}
type: kubernetes.io/tls
data:
  tls.crt: {{ $crt }}
  tls.key: {{ $key }}
{{- end }}

{{- define "zeroray.cp.tlsSecretName" -}}
{{- if .Values.controlplane.tls.existingSecret -}}{{ .Values.controlplane.tls.existingSecret }}{{- else if .Values.controlplane.tls.selfSigned -}}zeroray-controlplane-api-tls{{- end -}}
{{- end }}
{{- define "zeroray.dp.tlsSecretName" -}}
{{- if .Values.dataplane.tls.existingSecret -}}{{ .Values.dataplane.tls.existingSecret }}{{- else if .Values.dataplane.tls.selfSigned -}}zeroray-dataplane-tls{{- end -}}
{{- end }}

{{/* Listener certificate Secret of the observability listener per component (metrics.enabled). */}}
{{- define "zeroray.cp.metricsTLSSecretName" -}}
{{- if .Values.metrics.tls.controlplaneSecret -}}{{ .Values.metrics.tls.controlplaneSecret }}{{- else if .Values.metrics.tls.selfSigned -}}zeroray-controlplane-metrics-tls{{- end -}}
{{- end }}
{{- define "zeroray.dp.metricsTLSSecretName" -}}
{{- if .Values.metrics.tls.dataplaneSecret -}}{{ .Values.metrics.tls.dataplaneSecret }}{{- else if .Values.metrics.tls.selfSigned -}}zeroray-dataplane-metrics-tls{{- end -}}
{{- end }}

{{/*
zeroray.observability returns the observability block of a component's
configuration as JSON. Pass a dict with root.
*/}}
{{- define "zeroray.observability" -}}
{{- if .root.Values.metrics.enabled -}}
{{- dict "listen_addr" (printf ":%d" (int .root.Values.metrics.port)) "tls" (dict "cert_file" "/etc/zeroray/tls/metrics/tls.crt" "key_file" "/etc/zeroray/tls/metrics/tls.key") | toJson -}}
{{- else -}}
{{- dict "listen_addr" "127.0.0.1:9090" | toJson -}}
{{- end -}}
{{- end }}

{{/*
zeroray.metricsObjects renders, with metrics.enabled, the headless
Service that lists a component's pods for scrapers and, with
metrics.tls.selfSigned, the listener certificate. Pass a dict with root,
component, namespace and secret. Each object starts with "---".
*/}}
{{- define "zeroray.metricsObjects" -}}
{{- $root := .root -}}
{{- if $root.Values.metrics.enabled }}
{{- $svc := printf "zeroray-%s-metrics" .component }}
{{- $labels := dict "root" $root "component" .component }}
{{- $own := ternary $root.Values.metrics.tls.controlplaneSecret $root.Values.metrics.tls.dataplaneSecret (eq .component "controlplane") }}
{{- if and $root.Values.metrics.tls.selfSigned (not $own) }}
---
{{ include "zeroray.selfSignedTLSSecret" (dict "root" $root "namespace" .namespace "name" .secret "component" .component "cn" (printf "%s.%s.svc" $svc .namespace) "dns" (list $svc (printf "%s.%s.svc" $svc .namespace) (printf "%s.%s.svc.cluster.local" $svc .namespace) "localhost")) }}
{{- end }}
---
# Scrape targets of the observability listener (api/spec/observability.md
# section 1): every pod, ready or not, so that /readyz and the _ready gauge
# of an unready pod are still scraped.
apiVersion: v1
kind: Service
metadata:
  name: {{ $svc }}
  namespace: {{ .namespace }}
  labels:
    {{- include "zeroray.labels" $labels | nindent 4 }}
spec:
  clusterIP: None
  publishNotReadyAddresses: true
  selector:
    {{- include "zeroray.selectorLabels" $labels | nindent 4 }}
  ports:
    - name: metrics
      port: {{ $root.Values.metrics.port }}
      targetPort: metrics
{{- end }}
{{- end }}

{{/* Validation of value combinations; included from NOTES.txt and namespaces.yaml. */}}
{{- define "zeroray.validate" -}}
{{- if not (has .Values.topology (list "single" "management" "dmz")) -}}
{{- fail (printf "topology must be single, management or dmz, not %q" (toString .Values.topology)) -}}
{{- end -}}
{{- if and (eq .Values.topology "management") .Values.dataplane.edge.enabled -}}
{{- if not .Values.controlplane.edgeLink.targets -}}
{{- fail "topology management with dataplane.edge.enabled needs controlplane.edgeLink.targets (the DMZ replica addresses, port 8443)" -}}
{{- end -}}
{{- if not .Values.controlplane.networkPolicy.edgeTo -}}
{{- fail "topology management with dataplane.edge.enabled needs controlplane.networkPolicy.edgeTo (CIDRs of the DMZ replica addresses)" -}}
{{- end -}}
{{- end -}}
{{- if and (eq .Values.topology "dmz") .Values.dataplane.edge.enabled (not .Values.dataplane.networkPolicy.edgeFrom) -}}
{{- fail "topology dmz with dataplane.edge.enabled needs dataplane.networkPolicy.edgeFrom (the management cluster's egress CIDRs)" -}}
{{- end -}}
{{- if gt (len .Values.dataplane.perReplicaService.addresses) (int .Values.dataplane.replicas) -}}
{{- fail "dataplane.perReplicaService.addresses has more entries than dataplane.replicas" -}}
{{- end -}}
{{- if not (has .Values.dataplane.perReplicaService.type (list "LoadBalancer" "ClusterIP" "NodePort")) -}}
{{- fail "dataplane.perReplicaService.type must be LoadBalancer, NodePort or ClusterIP" -}}
{{- end -}}
{{- range (concat .Values.controlplane.networkPolicy.edgeTo .Values.dataplane.networkPolicy.edgeFrom) -}}
{{- if not (regexMatch "^([0-9]{1,3}(\\.[0-9]{1,3}){3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*)/[0-9]{1,3}$" (toString .)) -}}
{{- fail (printf "edgeTo/edgeFrom entry %q is not a CIDR" (toString .)) -}}
{{- end -}}
{{- end -}}
{{- with .Values.metrics }}
{{- if .enabled }}
{{- if not .scrapeFrom }}
{{- fail "metrics.enabled needs metrics.scrapeFrom (NetworkPolicy peers of the scrapers)" }}
{{- end }}
{{- if or (not (include "zeroray.cp.metricsTLSSecretName" $)) (not (include "zeroray.dp.metricsTLSSecretName" $)) }}
{{- fail "metrics.enabled needs a listener certificate per component: metrics.tls.controlplaneSecret and metrics.tls.dataplaneSecret, or metrics.tls.selfSigned (api/spec/observability.md: any address other than loopback requires TLS)" }}
{{- end }}
{{- if or (lt (int .port) 1024) (gt (int .port) 65535) (has (int .port) (list (int $.Values.controlplane.apiPort) (int $.Values.dataplane.ports.public) (int $.Values.dataplane.ports.edge) (int $.Values.dataplane.ports.peer))) }}
{{- fail "metrics.port must be an unprivileged port not used by a service port" }}
{{- end }}
{{- end }}
{{- end }}
{{- $dbModes := 0 -}}
{{- range (list .Values.database.bundled.enabled .Values.database.cloudnativepg.enabled .Values.database.external.existingSecret) -}}
{{- if . -}}{{- $dbModes = add1 $dbModes -}}{{- end -}}
{{- end -}}
{{- if gt $dbModes 1 -}}
{{- fail "database.bundled.enabled, database.cloudnativepg.enabled and database.external.existingSecret are mutually exclusive" -}}
{{- end -}}
{{- $cnpg := .Values.database.cloudnativepg -}}
{{- if and $cnpg.enabled (lt (int $cnpg.instances) 1) -}}
{{- fail "database.cloudnativepg.instances must be at least 1 (3 for high availability)" -}}
{{- end -}}
{{- if and $cnpg.enabled $cnpg.synchronous.enabled (ge (int $cnpg.synchronous.number) (int $cnpg.instances)) -}}
{{- fail "database.cloudnativepg.synchronous.number must be lower than instances (or set synchronous.enabled=false for a single instance)" -}}
{{- end -}}
{{- if and $cnpg.enabled $cnpg.synchronous.enabled (not (has $cnpg.synchronous.dataDurability (list "required" "preferred"))) -}}
{{- fail "database.cloudnativepg.synchronous.dataDurability must be required or preferred" -}}
{{- end -}}
{{- if and (include "zeroray.hasCP" .) .Values.keycloak.bundled.enabled (not .Values.keycloak.bundled.realmTemplate) -}}
{{- fail "keycloak.bundled.enabled needs keycloak.bundled.realmTemplate (--set-file keycloak.bundled.realmTemplate=test/fixtures/keycloak/realm-zeroray-dev.json.tmpl)" -}}
{{- end -}}
{{- if and .Values.controlplane.pkcs11.keyProvider (not .Values.controlplane.pkcs11.enabled) -}}
{{- fail "controlplane.pkcs11.keyProvider needs controlplane.pkcs11.enabled" -}}
{{- end -}}
{{- if and .Values.controlplane.pkcs11.enabled (gt (int .Values.controlplane.replicas) 1) -}}
{{- fail "controlplane.replicas must be 1 while the SoftHSM2 token is on a ReadWriteOnce volume (controlplane.pkcs11.enabled)" -}}
{{- end -}}
{{- if ne (int .Values.dataplane.ports.peer) 8444 -}}
{{- fail "dataplane.ports.peer must be 8444: the control plane's edge link announces peers on that fixed port (section 5.4, ADR-0039)" -}}
{{- end -}}
{{- if lt (int .Values.dataplane.replicas) 1 -}}
{{- fail "dataplane.replicas must be at least 1" -}}
{{- end -}}
{{- with .Values.dataplane.edge -}}
{{- if and .enabled (include "zeroray.hasDP" $) -}}
{{- if not .joinTokenSecret -}}
{{- fail "dataplane.edge.enabled needs dataplane.edge.joinTokenSecret (a Secret with a data plane join token, issue #64)" -}}
{{- end -}}
{{- if not .joinTokenKey -}}
{{- fail "dataplane.edge.joinTokenKey must name the key of the join token in dataplane.edge.joinTokenSecret" -}}
{{- end -}}
{{- if not (regexMatch "^[0-9a-fA-F]{64}$" (toString .joinCAFingerprint)) -}}
{{- fail "dataplane.edge.joinCAFingerprint must be the hex SHA-256 of the internal CA certificate" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and .Values.dataplane.edge.enabled (include "zeroray.hasCP" .) -}}
{{- /* The control plane refuses edge_link targets without these (cmd/controlplane Config.Validate). */ -}}
{{- if not (include "zeroray.database.enabled" .) -}}
{{- fail "dataplane.edge.enabled needs the control plane database (database.bundled.enabled or database.external.existingSecret): join tokens and replicas are stored there" -}}
{{- end -}}
{{- $cfg := .Values.controlplane.config | default dict -}}
{{- $edgeFiles := and (dig "edge_link" "cert_file" "" $cfg) (dig "edge_link" "key_file" "" $cfg) (dig "edge_link" "ca_file" "" $cfg) -}}
{{- if not (or .Values.controlplane.pkcs11.keyProvider $edgeFiles) -}}
{{- fail "dataplane.edge.enabled needs controlplane.pkcs11.keyProvider (the internal CA issues the edge link certificate) or edge_link cert_file, key_file and ca_file in controlplane.config" -}}
{{- end -}}
{{- end -}}
{{- if and (include "zeroray.breakGlass.secretName" .) (not .Values.controlplane.pkcs11.keyProvider) -}}
{{- fail "controlplane.breakGlassToken needs controlplane.pkcs11.keyProvider: the control plane only authenticates Admin API callers when the key store exists, so the token would be refused" -}}
{{- end -}}
{{- with .Values.controlplane.service -}}
{{- if and .externalTrafficPolicy (not (has .type (list "NodePort" "LoadBalancer"))) -}}
{{- fail "controlplane.service.externalTrafficPolicy applies only to service type NodePort or LoadBalancer" -}}
{{- end -}}
{{- end -}}
{{- with .Values.dataplane.service -}}
{{- if and .externalTrafficPolicy (not (has .type (list "NodePort" "LoadBalancer"))) -}}
{{- fail "dataplane.service.externalTrafficPolicy applies only to service type NodePort or LoadBalancer" -}}
{{- end -}}
{{- if and .externalTrafficPolicy (not (has .externalTrafficPolicy (list "Local" "Cluster"))) -}}
{{- fail "dataplane.service.externalTrafficPolicy must be Local or Cluster" -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
zeroray.kc.withAMR: the realm JSON (argument) with the "amr" claim for
MFA-per-policy rules (FR-IDN-04, issue #127). Keycloak's AMR mapper reports
the reference value configured on each authenticator that ran, so the realm
gets a browser flow whose password form says "pwd" and whose OTP form says
"otp" (a TOTP login yields amr ["pwd","otp"]), and the
zeroray-controlplane client gets the mapper. The pieces are the same as
in WS0's realm fixture (#126, aliases "amr pwd" and "amr otp", Keycloak's
own export key "autheticatorFlow"), so a realm file that already has them is
left as it is: an existing oidc-amr-mapper on the client, or a realm
browserFlow of its own. In every case a reference value without
default.reference.maxAge gets the SSO session's maximum lifespan: Keycloak
treats a missing max age as 0 and would drop a password entered before a
slow OTP entry.
*/}}
{{- define "zeroray.kc.withAMR" -}}
{{- $r := . | mustFromJson -}}
{{- $maxAge := $r.ssoSessionMaxLifespan | default 36000 | int | toString -}}
{{- range $c := ($r.clients | default list) -}}
{{- if eq $c.clientId "zeroray-controlplane" -}}
{{- $mappers := $c.protocolMappers | default list -}}
{{- $has := false -}}
{{- range $mappers }}{{ if eq .protocolMapper "oidc-amr-mapper" }}{{ $has = true }}{{ end }}{{ end -}}
{{- if not $has -}}
{{- $m := dict "name" "amr" "protocol" "openid-connect" "protocolMapper" "oidc-amr-mapper" "consentRequired" false "config" (dict "id.token.claim" "true" "access.token.claim" "true" "introspection.token.claim" "true") -}}
{{- $_ := set $c "protocolMappers" (append $mappers $m) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if not $r.browserFlow -}}
{{- $top := dict "alias" "zeroray browser" "description" "Browser login: password, then TOTP; each step sets its amr value for ssoSessionMaxLifespan (FR-IDN-04). The TOTP enrollment login runs no OTP form, so its amr is empty." "providerId" "basic-flow" "topLevel" true "builtIn" false "authenticationExecutions" (list
  (dict "authenticator" "auth-cookie" "requirement" "ALTERNATIVE" "priority" 10 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "authenticator" "identity-provider-redirector" "requirement" "ALTERNATIVE" "priority" 25 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "flowAlias" "zeroray browser forms" "requirement" "ALTERNATIVE" "priority" 30 "autheticatorFlow" true "userSetupAllowed" false)) -}}
{{- $forms := dict "alias" "zeroray browser forms" "description" "Username and password form, then the OTP form." "providerId" "basic-flow" "topLevel" false "builtIn" false "authenticationExecutions" (list
  (dict "authenticator" "auth-username-password-form" "authenticatorConfig" "amr pwd" "requirement" "REQUIRED" "priority" 10 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "flowAlias" "zeroray browser otp" "requirement" "CONDITIONAL" "priority" 20 "autheticatorFlow" true "userSetupAllowed" false)) -}}
{{- $otp := dict "alias" "zeroray browser otp" "description" "OTP form for users with OTP configured (every fixture user must configure it)." "providerId" "basic-flow" "topLevel" false "builtIn" false "authenticationExecutions" (list
  (dict "authenticator" "conditional-user-configured" "requirement" "REQUIRED" "priority" 10 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "authenticator" "auth-otp-form" "authenticatorConfig" "amr otp" "requirement" "REQUIRED" "priority" 20 "autheticatorFlow" false "userSetupAllowed" false)) -}}
{{- $_ := set $r "authenticationFlows" (concat ($r.authenticationFlows | default list) (list $top $forms $otp)) -}}
{{- $_ := set $r "authenticatorConfig" (concat ($r.authenticatorConfig | default list) (list
  (dict "alias" "amr pwd" "config" (dict "default.reference.value" "pwd" "default.reference.maxAge" $maxAge))
  (dict "alias" "amr otp" "config" (dict "default.reference.value" "otp" "default.reference.maxAge" $maxAge)))) -}}
{{- $_ := set $r "browserFlow" "zeroray browser" -}}
{{- end -}}
{{- range $cfg := ($r.authenticatorConfig | default list) -}}
{{- if and $cfg.config (hasKey $cfg.config "default.reference.value") (not (hasKey $cfg.config "default.reference.maxAge")) -}}
{{- $_ := set $cfg.config "default.reference.maxAge" $maxAge -}}
{{- end -}}
{{- end -}}
{{- $r | mustToJson -}}
{{- end -}}

{{/*
zeroray.recordings: the effective recording object storage settings as
JSON (endpoint, bucket, region, insecure, secret, idKey, secretKey,
caConfigMap); endpoint is empty when no storage is configured. The bundled
MinIO and an explicit endpoint exclude each other. With the bundled store the
control plane uses MinIO's root key pair (test dependency only).
*/}}
{{- define "zeroray.recordings" -}}
{{- $o := .Values.controlplane.recordings.objectStorage -}}
{{- $r := dict "endpoint" $o.endpoint "bucket" ($o.bucket | default "recordings") "region" $o.region "insecure" $o.insecure "secret" $o.existingSecret "idKey" ($o.accessKeyIdKey | default "access-key-id") "secretKey" ($o.secretAccessKeyKey | default "secret-access-key") "caConfigMap" $o.caConfigMap -}}
{{- if and $o.endpoint .Values.objectStorage.bundled.enabled -}}
{{- fail "controlplane.recordings.objectStorage.endpoint and objectStorage.bundled.enabled exclude each other: disable the bundled store when using your own" -}}
{{- end -}}
{{- if .Values.objectStorage.bundled.enabled -}}
{{- $_ := set $r "endpoint" (printf "%s.%s.svc.cluster.local:9000" (include "zeroray.minio.name" .) (include "zeroray.cpNamespace" .)) -}}
{{- $_ := set $r "insecure" true -}}
{{- $_ := set $r "secret" (include "zeroray.generatedSecretName" .) -}}
{{- $_ := set $r "idKey" "minio-access-key" -}}
{{- $_ := set $r "secretKey" "minio-secret-key" -}}
{{- end -}}
{{- if and $r.endpoint (not $r.secret) -}}
{{- fail "controlplane.recordings.objectStorage.endpoint needs existingSecret with the access key pair" -}}
{{- end -}}
{{- if and $r.endpoint (not .Values.controlplane.pkcs11.keyProvider) -}}
{{- fail "controlplane.recordings.objectStorage needs controlplane.pkcs11.keyProvider: recording keys are wrapped by the master key" -}}
{{- end -}}
{{- toJson $r -}}
{{- end -}}
