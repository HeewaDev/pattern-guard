{{- define "pattern-guard.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pattern-guard.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "pattern-guard.selectorLabels" -}}
app.kubernetes.io/name: {{ include "pattern-guard.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "pattern-guard.labels" -}}
{{ include "pattern-guard.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{/* gateway.toml: the config, and the [admin] table when the token comes from a Secret */}}
{{- define "pattern-guard.config" -}}
{{ .Values.config }}
{{- if .Values.adminToken.existingSecret }}

[admin]
token_env = "PATTERN_GUARD_ADMIN_TOKEN"
metrics_public = {{ .Values.adminToken.metricsPublic }}
{{- end }}
{{- end -}}
