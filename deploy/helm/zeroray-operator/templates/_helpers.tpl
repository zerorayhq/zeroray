{{/*
Helpers of the ZeroRay operator chart (ADR-0085 decision 10).
The chart may run as the subchart "operator" of the zeroray chart, where
.Chart.Name is the alias; names therefore never derive from .Chart.Name.
*/}}

{{- define "zeroray-operator.fullname" -}}
{{- .Values.fullnameOverride | default "zeroray-operator" | trunc 63 | trimSuffix "-" -}}
{{- end }}

{{- define "zeroray-operator.namespace" -}}
{{- .Values.namespace | default .Release.Namespace -}}
{{- end }}

{{- define "zeroray-operator.labels" -}}
helm.sh/chart: zeroray-operator-{{ .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: zeroray-operator
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: zeroray
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/component: operator
{{- end }}

{{- define "zeroray-operator.selectorLabels" -}}
app.kubernetes.io/name: zeroray-operator
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: operator
{{- end }}

{{/* Image reference: repository:tag, plus @digest when one is pinned (ADR-0048). */}}
{{- define "zeroray-operator.image" -}}
{{- $tag := .Values.image.tag | default .Chart.AppVersion -}}
{{- $digest := .Values.image.digest | default "" -}}
{{- if and $digest (not (regexMatch "^sha256:[0-9a-f]{64}$" $digest)) -}}
{{- fail (printf "image.digest %q is not sha256:<64 hex>" $digest) -}}
{{- end -}}
{{ .Values.image.repository }}:{{ $tag }}{{ if $digest }}@{{ $digest }}{{ end }}
{{- end }}

{{/* Image of in-cluster rays (ADR-0085 decision 3.4), same rules as the operator image. */}}
{{- define "zeroray-operator.rayImage" -}}
{{- $tag := .Values.rays.image.tag | default .Chart.AppVersion -}}
{{- $digest := .Values.rays.image.digest | default "" -}}
{{- if and $digest (not (regexMatch "^sha256:[0-9a-f]{64}$" $digest)) -}}
{{- fail (printf "rays.image.digest %q is not sha256:<64 hex>" $digest) -}}
{{- end -}}
{{ .Values.rays.image.repository }}:{{ $tag }}{{ if $digest }}@{{ $digest }}{{ end }}
{{- end }}

{{/* The namespaces with a Role for the namespaced kinds (empty when clusterWide). */}}
{{- define "zeroray-operator.watchNamespaces" -}}
{{- if not .Values.clusterWide -}}
{{- .Values.watchNamespaces | uniq | toJson -}}
{{- else -}}
[]
{{- end -}}
{{- end }}

{{/* The token Secret names that are set. */}}
{{- define "zeroray-operator.tokenSecrets" -}}
{{- $names := list -}}
{{- with .Values.tokens.systemAdministrator.secret }}{{ $names = append $names . }}{{ end -}}
{{- with .Values.tokens.policyAdministrator.secret }}{{ $names = append $names . }}{{ end -}}
{{- $names | uniq | toJson -}}
{{- end }}

{{/*
Validation of the values; every template includes it, so a wrong value
fails the render with one message.
*/}}
{{- define "zeroray-operator.validate" -}}
{{- $dns := "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" -}}
{{- if not .Values.instance -}}
{{- fail "instance is required: a lowercase DNS label unique per cluster and installation (ADR-0085 owner decision 3); it becomes part of managed_by.id" -}}
{{- end -}}
{{- if not (regexMatch $dns .Values.instance) -}}
{{- fail (printf "instance %q must be a lowercase DNS label" .Values.instance) -}}
{{- end -}}
{{- $suffix := .Values.instanceSuffix | default "kube-system-uid" -}}
{{- if not (regexMatch $dns $suffix) -}}
{{- fail (printf "instanceSuffix %q must be kube-system-uid, none or a lowercase DNS label" $suffix) -}}
{{- end -}}
{{- if not .Values.adminApi.url -}}
{{- fail "adminApi.url is required: https://<control plane host>/api/admin/v1" -}}
{{- end -}}
{{- if not (hasPrefix "https://" .Values.adminApi.url) -}}
{{- fail (printf "adminApi.url %q must use https (NFR-SEC-01)" .Values.adminApi.url) -}}
{{- end -}}
{{- if and .Values.adminApi.ca.configMap .Values.adminApi.ca.secret -}}
{{- fail "adminApi.ca: set configMap or secret, not both" -}}
{{- end -}}
{{- if not (include "zeroray-operator.tokenSecrets" . | fromJsonArray) -}}
{{- fail "tokens: name at least one token Secret (systemAdministrator.secret or policyAdministrator.secret)" -}}
{{- end -}}
{{- if and .Values.clusterWide .Values.watchNamespaces -}}
{{- fail "set watchNamespaces or clusterWide=true, not both" -}}
{{- end -}}
{{- if and (not .Values.clusterWide) (not .Values.watchNamespaces) -}}
{{- fail "watchNamespaces is empty: list the namespaces the operator manages, or set clusterWide=true to watch every namespace (ADR-0085 decision 10)" -}}
{{- end -}}
{{- range .Values.watchNamespaces -}}
{{- if not (regexMatch $dns .) -}}
{{- fail (printf "watchNamespaces: %q is not a namespace name" .) -}}
{{- end -}}
{{- end -}}
{{- if .Values.ingress.enabled -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$" (.Values.ingress.className | default "")) -}}
{{- fail (printf "ingress.className %q must be a DNS name" .Values.ingress.className) -}}
{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$" (.Values.ingress.parameters | default "")) -}}
{{- fail (printf "ingress.parameters %q must name a ZeroRayIngressParameters" .Values.ingress.parameters) -}}
{{- end -}}
{{- end -}}
{{- if .Values.metrics.enabled -}}
{{- if not .Values.metrics.tlsSecret -}}
{{- fail "metrics.enabled needs metrics.tlsSecret: the listener serves TLS when it leaves the loopback address" -}}
{{- end -}}
{{- if and .Values.networkPolicy.enabled (not .Values.metrics.scrapeFrom) -}}
{{- fail "metrics.enabled needs metrics.scrapeFrom (NetworkPolicy from entries of the scrapers)" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.metrics.serviceMonitor.enabled (not .Values.metrics.enabled) -}}
{{- fail "metrics.serviceMonitor.enabled needs metrics.enabled" -}}
{{- end -}}
{{- end }}
