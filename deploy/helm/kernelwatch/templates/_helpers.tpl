{{- define "kernelwatch.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "kernelwatch.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := include "kernelwatch.name" . -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "kernelwatch.selectorLabels" -}}
app.kubernetes.io/name: {{ include "kernelwatch.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "kernelwatch.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "kernelwatch.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "kernelwatch.rules" -}}
{{- $cfg := .Values.rules -}}
{{- $custom := $cfg.customRules | default list -}}
{{- $skip := dict -}}
{{- range ($cfg.disabledRules | default list) }}{{ $_ := set $skip . true }}{{ end -}}
{{- range $custom }}{{ $_ := set $skip (required "customRules: every rule needs an id" .id) true }}{{ end -}}
{{- $rules := list -}}
{{- if $cfg.defaultRules -}}
{{- range (.Files.Get "files/default-rules.yaml" | fromYaml).rules -}}
{{- if not (hasKey $skip .id) }}{{ $rules = append $rules . }}{{ end -}}
{{- end -}}
{{- end -}}
{{- $rules = concat $rules $custom -}}
{{- dict "dedup_window" (toString $cfg.dedupWindow) "rules" $rules | toYaml -}}
{{- end -}}
