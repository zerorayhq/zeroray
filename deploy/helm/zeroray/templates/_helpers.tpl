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
(section 5.13). The FQDN ends with a dot so that the resolver, which runs
every 5 seconds, does not try the pod's search domains first (ndots:5).
*/}}
{{- define "zeroray.dataplane.edgeServiceName" -}}zeroray-dataplane-edge{{- end }}
{{- define "zeroray.dataplane.edgeServiceFQDN" -}}
{{ include "zeroray.dataplane.edgeServiceName" . }}.{{ include "zeroray.dpNamespace" . }}.svc.cluster.local.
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
{{- if (.Values.keycloak.bundled.adminClient | default dict).enabled -}}
{{- $keys = append $keys "oidc-admin-client-secret" -}}
{{- end -}}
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

{{/*
zeroray.cp.kubernetesSecrets returns, as a JSON object with the list under
"refs", the "<namespace>/<name>" TLS Secrets the control plane imports as
server certificates (pki.kubernetes_secrets): it lists them under
/certificates with source kubernetes_secret and warns before they expire
(FR-CRT-03, issue #385). These are dataplane.tls.existingSecret when the data
plane runs in this cluster (topology single; in the split topology it lives
in the DMZ cluster, whose API the control plane never reaches),
controlplane.pki.kubernetesSecrets and controlplane.config.pki.kubernetes_secrets.
The Admin API listener's own Secret is not imported: imported certificates
are distributed to the data planes, which must not hold its key.
*/}}
{{- define "zeroray.cp.kubernetesSecrets" -}}
{{- $refs := list -}}
{{- if and (eq .Values.topology "single") .Values.dataplane.tls.existingSecret -}}
{{- $refs = append $refs (printf "%s/%s" (include "zeroray.dpNamespace" .) .Values.dataplane.tls.existingSecret) -}}
{{- end -}}
{{- $refs = concat $refs ((.Values.controlplane.pki | default dict).kubernetesSecrets | default list) -}}
{{- $refs = concat $refs (((.Values.controlplane.config | default dict).pki | default dict).kubernetes_secrets | default list) -}}
{{- range $refs -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?/[a-z0-9]([-.a-z0-9]*[a-z0-9])?$" (toString .)) -}}
{{- fail (printf "controlplane.pki.kubernetesSecrets: %q is not <namespace>/<name> of a Secret" (toString .)) -}}
{{- end -}}
{{- end -}}
{{- dict "refs" (uniq $refs) | toJson -}}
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
{{- with .Values.monitoring }}
{{- if and .serviceMonitor.enabled .podMonitor.enabled }}
{{- fail "monitoring.serviceMonitor.enabled and monitoring.podMonitor.enabled scrape the same pods twice; switch on one of them" }}
{{- end }}
{{- if and (or .serviceMonitor.enabled .podMonitor.enabled) (not $.Values.metrics.enabled) }}
{{- fail "monitoring.serviceMonitor.enabled and monitoring.podMonitor.enabled need metrics.enabled (the observability listener stays on loopback otherwise)" }}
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
{{- $p11 := .Values.controlplane.pkcs11 -}}
{{- if and $p11.enabled $p11.initSoftHSM (gt (int .Values.controlplane.replicas) 1) -}}
{{- fail "controlplane.replicas must be 1 while the SoftHSM2 token is on a ReadWriteOnce volume (controlplane.pkcs11.initSoftHSM); a highly available control plane needs a network HSM (controlplane.pkcs11.initSoftHSM=false, ADR-0082)" -}}
{{- end -}}
{{- if and $p11.enabled (not $p11.initSoftHSM) -}}
{{- if not $p11.keyProvider -}}
{{- fail "controlplane.pkcs11.initSoftHSM=false (network HSM mode) needs controlplane.pkcs11.keyProvider=true: without it the control plane does not use the HSM at all" -}}
{{- end -}}
{{- if not $p11.moduleVolume -}}
{{- fail "controlplane.pkcs11.initSoftHSM=false (network HSM mode) needs controlplane.pkcs11.moduleVolume with the HSM's PKCS#11 module" -}}
{{- end -}}
{{- if not $p11.existingSecret -}}
{{- fail "controlplane.pkcs11.initSoftHSM=false (network HSM mode) needs controlplane.pkcs11.existingSecret with the PIN of the HSM partition (key pin): a generated PIN cannot match an existing token" -}}
{{- end -}}
{{- if not (regexMatch "^/[^:]*$" ($p11.moduleMountPath | default "")) -}}
{{- fail "controlplane.pkcs11.moduleMountPath must be an absolute path" -}}
{{- end -}}
{{- range ($p11.networkEgress | default dict).ports -}}
{{- if not (and (ge (int .) 1) (le (int .) 65535)) -}}
{{- fail (printf "controlplane.pkcs11.networkEgress.ports: %v is not a TCP port" .) -}}
{{- end -}}
{{- end -}}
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
zeroray-controlplane client gets the mapper. A login that used no second
factor runs the setup subflow: the OTP form, not configured, adds the
CONFIGURE_TOTP required action, and an allow-access step records "otp"
(config "amr setup default"). Keycloak issues the code only after that
action has accepted a code from the new authenticator, so the login that
sets up TOTP counts as a second factor (issue #169); a required action
alone adds nothing to amr. The pieces are the same as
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
{{- $top := dict "alias" "zeroray browser" "description" "Browser login: password, then TOTP; each step sets its amr value for ssoSessionMaxLifespan (FR-IDN-04). A login that sets up TOTP gets amr otp from the setup subflow, and finishes only after the code is confirmed." "providerId" "basic-flow" "topLevel" true "builtIn" false "authenticationExecutions" (list
  (dict "authenticator" "auth-cookie" "requirement" "ALTERNATIVE" "priority" 10 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "authenticator" "identity-provider-redirector" "requirement" "ALTERNATIVE" "priority" 25 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "flowAlias" "zeroray browser forms" "requirement" "ALTERNATIVE" "priority" 30 "autheticatorFlow" true "userSetupAllowed" false)) -}}
{{- $forms := dict "alias" "zeroray browser forms" "description" "Username and password form, then the OTP form, or the TOTP setup for a login that used no second factor." "providerId" "basic-flow" "topLevel" false "builtIn" false "authenticationExecutions" (list
  (dict "authenticator" "auth-username-password-form" "authenticatorConfig" "amr pwd" "requirement" "REQUIRED" "priority" 10 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "flowAlias" "zeroray browser otp" "requirement" "CONDITIONAL" "priority" 20 "autheticatorFlow" true "userSetupAllowed" false)
  (dict "flowAlias" "zeroray browser second factor setup" "requirement" "CONDITIONAL" "priority" 30 "autheticatorFlow" true "userSetupAllowed" false)) -}}
{{- $otp := dict "alias" "zeroray browser otp" "description" "OTP form for users with OTP configured (every fixture user must configure it)." "providerId" "basic-flow" "topLevel" false "builtIn" false "authenticationExecutions" (list
  (dict "authenticator" "conditional-user-configured" "requirement" "REQUIRED" "priority" 10 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "authenticator" "auth-otp-form" "authenticatorConfig" "amr otp" "requirement" "REQUIRED" "priority" 20 "autheticatorFlow" false "userSetupAllowed" false)) -}}
{{- $setup := dict "alias" "zeroray browser second factor setup" "description" "Runs when the login used no second factor (issue #169)." "providerId" "basic-flow" "topLevel" false "builtIn" false "authenticationExecutions" (list
  (dict "authenticator" "conditional-credential" "authenticatorConfig" "no second factor used" "requirement" "REQUIRED" "priority" 0 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "flowAlias" "zeroray second factor setup default" "requirement" "REQUIRED" "priority" 10 "autheticatorFlow" true "userSetupAllowed" false)) -}}
{{- $setupDefault := dict "alias" "zeroray second factor setup default" "description" "The user sets up TOTP: the OTP form adds the CONFIGURE_TOTP required action, and the login completes only after a valid code from the new authenticator. Allow access records amr otp for that login (FR-IDN-04, issue #169)." "providerId" "basic-flow" "topLevel" false "builtIn" false "authenticationExecutions" (list
  (dict "authenticator" "auth-otp-form" "requirement" "REQUIRED" "priority" 10 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "authenticator" "allow-access-authenticator" "authenticatorConfig" "amr setup default" "requirement" "REQUIRED" "priority" 20 "autheticatorFlow" false "userSetupAllowed" false)) -}}
{{- $_ := set $r "authenticationFlows" (concat ($r.authenticationFlows | default list) (list $top $forms $otp $setup $setupDefault)) -}}
{{- $_ := set $r "authenticatorConfig" (concat ($r.authenticatorConfig | default list) (list
  (dict "alias" "amr pwd" "config" (dict "default.reference.value" "pwd" "default.reference.maxAge" $maxAge))
  (dict "alias" "amr otp" "config" (dict "default.reference.value" "otp" "default.reference.maxAge" $maxAge))
  (dict "alias" "amr setup default" "config" (dict "default.reference.value" "otp" "default.reference.maxAge" $maxAge))
  (dict "alias" "no second factor used" "config" (dict "credentials" "otp" "included" "false")))) -}}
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
zeroray.kc.withAdminClient: the realm JSON (second argument) with a separate
OIDC client for admin login (section 5.2, ADR-0044), from
keycloak.bundled.adminClient of the root context (first argument). It is a
copy of the realm's zeroray-controlplane client, so it has the same protocol
mappers (groups, amr) and the same subject: the person identifier "sub" is
the same in the portal and admin ID tokens (ADR-0069). It differs in its
client ID, its generated secret (oidc-admin-client-secret) and its only
redirect URI, the admin callback under controlplane.identity.adminURL.
*/}}
{{- define "zeroray.kc.withAdminClient" -}}
{{- $root := index . 0 -}}
{{- $r := index . 1 | mustFromJson -}}
{{- $id := $root.Values.keycloak.bundled.adminClient.clientId | default "zeroray-admin" | toString -}}
{{- $origin := (($root.Values.controlplane.identity | default dict).adminURL | default "") | trimSuffix "/" -}}
{{- if not $origin -}}
{{- fail "keycloak.bundled.adminClient.enabled needs controlplane.identity.adminURL (the admin client's redirect URI)" -}}
{{- end -}}
{{- if eq $id "zeroray-controlplane" -}}
{{- fail "keycloak.bundled.adminClient.clientId must differ from the portal client zeroray-controlplane" -}}
{{- end -}}
{{- $base := dict -}}
{{- range $c := ($r.clients | default list) -}}
{{- if eq (toString $c.clientId) $id -}}
{{- fail (printf "the realm file already defines the client %s; set keycloak.bundled.adminClient.enabled=false or another keycloak.bundled.adminClient.clientId" $id) -}}
{{- end -}}
{{- if eq (toString $c.clientId) "zeroray-controlplane" }}{{ $base = $c }}{{ end -}}
{{- end -}}
{{- if not $base -}}
{{- fail "keycloak.bundled.adminClient needs the client zeroray-controlplane in the realm file to copy" -}}
{{- end -}}
{{- $c := mustDeepCopy $base -}}
{{- $_ := unset $c "id" -}}
{{- $_ := set $c "clientId" $id -}}
{{- $_ := set $c "name" "ZeroRay admin UI" -}}
{{- $_ := set $c "description" "OIDC client for admin login (section 5.2), added by the chart (keycloak.bundled.adminClient). Test dependency." -}}
{{- $_ := set $c "secret" (include "zeroray.generated" (list $root "oidc-admin-client-secret")) -}}
{{- $_ := set $c "redirectUris" (list (printf "%s/api/admin/v1/auth/callback" $origin)) -}}
{{- $_ := set $c "webOrigins" (list "+") -}}
{{- $attrs := $c.attributes | default dict -}}
{{- $_ := set $attrs "post.logout.redirect.uris" (printf "%s/*" $origin) -}}
{{- $_ := set $c "attributes" $attrs -}}
{{- $_ := set $r "clients" (append $r.clients $c) -}}
{{- $r | mustToJson -}}
{{- end -}}

{{/*
zeroray.kc.withSecondFactor: the realm JSON (first argument) with the second
factor of keycloak.bundled.secondFactor (second argument, "webauthn" or
"totp"; FR-IDN-04, issue #68). It writes into the imported realm what
keycloak_realm_mfa in deploy/single-node/install.sh, keycloak-realm-setup.sh
in deploy/kubernetes and configure_realm_mfa in test/fixtures/dev/dev.sh set
up through the admin CLI, with the same flow aliases, configuration aliases
and roles, so those scripts find everything in place and change nothing:
- the second step ("zeroray browser otp", for users with a second factor)
  accepts a security key (WebAuthn, amr "hwk") or a TOTP code (amr "otp");
  the default factor has the lower priority, "Try another way" offers the
  other;
- a login that used no second factor runs the setup subflow
  ("zeroray browser second factor setup"): the default factor is REQUIRED,
  so a user without it sets it up before the login completes; users with
  the alternative role (zeroray-totp with webauthn, zeroray-security-key
  with totp) set up the other factor instead; after the factor an
  allow-access step records its amr value (configs "amr setup default" and
  "amr setup alternative"), so the login that sets up a key or TOTP counts
  as a second factor (issue #169): Keycloak issues the code only after the
  required action has registered the key or accepted a code from the new
  authenticator, while a required action alone adds nothing to amr;
- enrolment comes from that flow, so no second-factor required action is a
  default action, and the realm's users lose a pending CONFIGURE_TOTP or
  webauthn-register (the realm attribute zeroraySecondFactor records the
  choice, as the scripts do);
- security keys are cross-platform with user verification discouraged
  (a touch, no PIN: the password is the first factor), and a first login
  with key registration gets 15 minutes per step;
- password grants are refused: the direct grant flow only denies, and no
  client allows direct access grants; a client with its own browser or
  direct grant flow binding is refused.
The realm must have the subflows "zeroray browser forms" and "zeroray
browser otp" (WS0's realm fixture, or keycloak.bundled.amr.enabled).
*/}}
{{- define "zeroray.kc.withSecondFactor" -}}
{{- $r := index . 0 | mustFromJson -}}
{{- $first := index . 1 | toString -}}
{{- if not (has $first (list "webauthn" "totp")) -}}
{{- fail (printf "keycloak.bundled.secondFactor must be webauthn, totp or realm, not %q" $first) -}}
{{- end -}}
{{- $maxAge := $r.ssoSessionMaxLifespan | default 36000 | int | toString -}}
{{- $altRole := "zeroray-totp" -}}
{{- $defaultAuth := "webauthn-authenticator" -}}
{{- $altAuth := "auth-otp-form" -}}
{{- $otpPrio := 20 -}}
{{- $keyPrio := 10 -}}
{{- $defaultRef := "hwk" -}}
{{- $altRef := "otp" -}}
{{- if eq $first "totp" -}}
{{- $defaultRef = "otp" -}}
{{- $altRef = "hwk" -}}
{{- $altRole = "zeroray-security-key" -}}
{{- $defaultAuth = "auth-otp-form" -}}
{{- $altAuth = "webauthn-authenticator" -}}
{{- $otpPrio = 10 -}}
{{- $keyPrio = 20 -}}
{{- end -}}
{{- $setup := "zeroray browser second factor setup" -}}
{{- $setupDefault := "zeroray second factor setup default" -}}
{{- $setupAlt := "zeroray second factor setup alternative" -}}
{{- $deny := "zeroray direct grant denied" -}}
{{- $own := list $setup $setupDefault $setupAlt $deny -}}
{{- $forms := dict -}}
{{- $otp := dict -}}
{{- $flows := list -}}
{{- range $f := ($r.authenticationFlows | default list) -}}
{{- if eq $f.alias "zeroray browser forms" }}{{ $forms = $f }}{{ end -}}
{{- if eq $f.alias "zeroray browser otp" }}{{ $otp = $f }}{{ end -}}
{{- if not (has $f.alias $own) }}{{ $flows = append $flows $f }}{{ end -}}
{{- end -}}
{{- if or (not $forms) (not $otp) -}}
{{- fail "keycloak.bundled.secondFactor needs the realm's browser subflows \"zeroray browser forms\" and \"zeroray browser otp\" (WS0's realm fixture or keycloak.bundled.amr.enabled); set keycloak.bundled.secondFactor=realm to keep the realm file's own flow" -}}
{{- end -}}
{{- /* Second step: the security key next to the TOTP code. */ -}}
{{- $hasKey := false -}}
{{- $hasOTP := false -}}
{{- range $e := ($otp.authenticationExecutions | default list) -}}
{{- if eq (toString $e.authenticator) "conditional-user-configured" -}}
{{- $_ := set $e "requirement" "REQUIRED" -}}
{{- $_ := set $e "priority" 0 -}}
{{- else if eq (toString $e.authenticator) "auth-otp-form" -}}
{{- $hasOTP = true -}}
{{- $_ := set $e "requirement" "ALTERNATIVE" -}}
{{- $_ := set $e "priority" $otpPrio -}}
{{- else if eq (toString $e.authenticator) "webauthn-authenticator" -}}
{{- $hasKey = true -}}
{{- $_ := set $e "requirement" "ALTERNATIVE" -}}
{{- $_ := set $e "priority" $keyPrio -}}
{{- $_ := set $e "authenticatorConfig" "amr hwk" -}}
{{- end -}}
{{- end -}}
{{- if not $hasOTP -}}
{{- fail "keycloak.bundled.secondFactor needs the OTP form (auth-otp-form) in the realm's subflow \"zeroray browser otp\"" -}}
{{- end -}}
{{- if not $hasKey -}}
{{- $_ := set $otp "authenticationExecutions" (append $otp.authenticationExecutions (dict "authenticator" "webauthn-authenticator" "authenticatorConfig" "amr hwk" "requirement" "ALTERNATIVE" "priority" $keyPrio "autheticatorFlow" false "userSetupAllowed" false)) -}}
{{- end -}}
{{- $_ := set $otp "description" "Second step for users with a second factor: a security key (amr hwk) or a TOTP code (amr otp), the default factor first." -}}
{{- /* The setup subflow after the second step. */ -}}
{{- $formExecs := list -}}
{{- range $e := ($forms.authenticationExecutions | default list) -}}
{{- if eq (toString $e.flowAlias) "zeroray browser otp" -}}
{{- $_ := set $e "requirement" "CONDITIONAL" -}}
{{- $_ := set $e "priority" 20 -}}
{{- end -}}
{{- if ne (toString $e.flowAlias) $setup }}{{ $formExecs = append $formExecs $e }}{{ end -}}
{{- end -}}
{{- $formExecs = append $formExecs (dict "flowAlias" $setup "requirement" "CONDITIONAL" "priority" 30 "autheticatorFlow" true "userSetupAllowed" false) -}}
{{- $_ := set $forms "authenticationExecutions" $formExecs -}}
{{- $_ := set $forms "description" "Username and password form, the second step for users with a second factor, and the setup of a second factor for a login that used none." -}}
{{- $flows = append $flows (dict "alias" $setup "description" "Runs when the login used no second factor: the user sets up the default factor, or the alternative with its role." "providerId" "basic-flow" "topLevel" false "builtIn" false "authenticationExecutions" (list
  (dict "authenticator" "conditional-credential" "authenticatorConfig" "no second factor used" "requirement" "REQUIRED" "priority" 0 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "flowAlias" $setupDefault "requirement" "CONDITIONAL" "priority" 10 "autheticatorFlow" true "userSetupAllowed" false)
  (dict "flowAlias" $setupAlt "requirement" "CONDITIONAL" "priority" 20 "autheticatorFlow" true "userSetupAllowed" false))) -}}
{{- $flows = append $flows (dict "alias" $setupDefault "description" (printf "Users without the role %s set up the default second factor." $altRole) "providerId" "basic-flow" "topLevel" false "builtIn" false "authenticationExecutions" (list
  (dict "authenticator" "conditional-user-role" "authenticatorConfig" "without the alternative role" "requirement" "REQUIRED" "priority" 0 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "authenticator" $defaultAuth "requirement" "REQUIRED" "priority" 10 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "authenticator" "allow-access-authenticator" "authenticatorConfig" "amr setup default" "requirement" "REQUIRED" "priority" 20 "autheticatorFlow" false "userSetupAllowed" false))) -}}
{{- $flows = append $flows (dict "alias" $setupAlt "description" (printf "Users with the role %s set up the alternative second factor." $altRole) "providerId" "basic-flow" "topLevel" false "builtIn" false "authenticationExecutions" (list
  (dict "authenticator" "conditional-user-role" "authenticatorConfig" "with the alternative role" "requirement" "REQUIRED" "priority" 0 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "authenticator" $altAuth "requirement" "REQUIRED" "priority" 10 "autheticatorFlow" false "userSetupAllowed" false)
  (dict "authenticator" "allow-access-authenticator" "authenticatorConfig" "amr setup alternative" "requirement" "REQUIRED" "priority" 20 "autheticatorFlow" false "userSetupAllowed" false))) -}}
{{- $flows = append $flows (dict "alias" $deny "description" "Password grants are refused; users log in through the browser with a second factor." "providerId" "basic-flow" "topLevel" true "builtIn" false "authenticationExecutions" (list
  (dict "authenticator" "deny-access-authenticator" "requirement" "REQUIRED" "priority" 0 "autheticatorFlow" false "userSetupAllowed" false))) -}}
{{- $_ := set $r "authenticationFlows" $flows -}}
{{- /* Authenticator configurations, replaced by alias. */ -}}
{{- $cfgs := dict
  "amr hwk" (dict "default.reference.value" "hwk" "default.reference.maxAge" $maxAge)
  "amr setup default" (dict "default.reference.value" $defaultRef "default.reference.maxAge" $maxAge)
  "amr setup alternative" (dict "default.reference.value" $altRef "default.reference.maxAge" $maxAge)
  "no second factor used" (dict "credentials" "otp##webauthn" "included" "false")
  "without the alternative role" (dict "condUserRole" $altRole "negate" "true")
  "with the alternative role" (dict "condUserRole" $altRole "negate" "false") -}}
{{- $configs := list -}}
{{- range $c := ($r.authenticatorConfig | default list) -}}
{{- if not (hasKey $cfgs (toString $c.alias)) }}{{ $configs = append $configs $c }}{{ end -}}
{{- end -}}
{{- range $alias := (keys $cfgs | sortAlpha) -}}
{{- $configs = append $configs (dict "alias" $alias "config" (get $cfgs $alias)) -}}
{{- end -}}
{{- $_ := set $r "authenticatorConfig" $configs -}}
{{- /* Required actions: enabled, none a default action. */ -}}
{{- $actions := $r.requiredActions | default list -}}
{{- range $i, $a := (list (list "CONFIGURE_TOTP" "Configure OTP") (list "webauthn-register" "Webauthn Register") (list "UPDATE_PASSWORD" "Update Password") (list "delete_credential" "Delete Credential")) -}}
{{- $id := index $a 0 -}}
{{- $found := false -}}
{{- range $actions -}}
{{- if or (eq (toString .alias) $id) (eq (toString .providerId) $id) -}}
{{- $found = true -}}
{{- $_ := set . "enabled" true -}}
{{- $_ := set . "defaultAction" false -}}
{{- end -}}
{{- end -}}
{{- if not $found -}}
{{- $actions = append $actions (dict "alias" $id "name" (index $a 1) "providerId" $id "enabled" true "defaultAction" false "priority" (mul (add $i 1) 10) "config" dict) -}}
{{- end -}}
{{- end -}}
{{- $_ := set $r "requiredActions" $actions -}}
{{- /* The roles that pick the alternative factor per user. */ -}}
{{- $roles := $r.roles | default dict -}}
{{- $realmRoles := $roles.realm | default list -}}
{{- range $role := (list
  (dict "name" "zeroray-totp" "description" "Sets up an authenticator app (TOTP) instead of a security key when security keys are the default.")
  (dict "name" "zeroray-security-key" "description" "Sets up a security key instead of an authenticator app when TOTP is the default.")) -}}
{{- $found := false -}}
{{- range $realmRoles }}{{ if eq (toString .name) $role.name }}{{ $found = true }}{{ end }}{{ end -}}
{{- if not $found }}{{ $realmRoles = append $realmRoles $role }}{{ end -}}
{{- end -}}
{{- $_ := set $roles "realm" $realmRoles -}}
{{- $_ := set $r "roles" $roles -}}
{{- /* Users without a second factor lose a pending second-factor action. */ -}}
{{- range $u := ($r.users | default list) -}}
{{- $has := false -}}
{{- range ($u.credentials | default list) }}{{ if has (toString .type) (list "otp" "webauthn") }}{{ $has = true }}{{ end }}{{ end -}}
{{- if not $has -}}
{{- $keep := list -}}
{{- range ($u.requiredActions | default list) }}{{ if not (has . (list "CONFIGURE_TOTP" "webauthn-register")) }}{{ $keep = append $keep . }}{{ end }}{{ end -}}
{{- $_ := set $u "requiredActions" $keep -}}
{{- end -}}
{{- end -}}
{{- /* Password grants refused on every client. A client with its own
browser or direct grant flow binding would bypass the setup subflow and the
deny flow, so such a realm file is refused (as keycloak-realm-setup.sh does). */ -}}
{{- range $c := ($r.clients | default list) -}}
{{- $over := $c.authenticationFlowBindingOverrides | default dict -}}
{{- if or $over.browser $over.direct_grant -}}
{{- fail (printf "keycloak.bundled.secondFactor: client %q in the realm file has its own browser or direct grant flow binding (authenticationFlowBindingOverrides), which would bypass the second factor and the password grant denial; remove it or set keycloak.bundled.secondFactor=realm" (toString $c.clientId)) -}}
{{- end -}}
{{- $_ := set $c "directAccessGrantsEnabled" false -}}
{{- end -}}
{{- $_ := set $r "directGrantFlow" $deny -}}
{{- $_ := set $r "webAuthnPolicyRpEntityName" "ZeroRay" -}}
{{- $_ := set $r "webAuthnPolicyRpId" "" -}}
{{- $_ := set $r "webAuthnPolicyAuthenticatorAttachment" "cross-platform" -}}
{{- $_ := set $r "webAuthnPolicyUserVerificationRequirement" "discouraged" -}}
{{- $_ := set $r "accessCodeLifespanUserAction" 900 -}}
{{- $attrs := $r.attributes | default dict -}}
{{- $_ := set $attrs "zeroraySecondFactor" $first -}}
{{- $_ := set $r "attributes" $attrs -}}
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

{{/*
zeroray.kc.withDisplayName: the realm JSON (first argument) with the display
name (second argument) that Keycloak's login and account pages show, from
keycloak.bundled.realmDisplayName (issue #167). An HTML display name in the
realm file goes, so the plain name is the one shown.
*/}}
{{- define "zeroray.kc.withDisplayName" -}}
{{- $r := index . 0 | mustFromJson -}}
{{- $_ := set $r "displayName" (index . 1 | toString) -}}
{{- $_ := unset $r "displayNameHtml" -}}
{{- $r | mustToJson -}}
{{- end -}}
