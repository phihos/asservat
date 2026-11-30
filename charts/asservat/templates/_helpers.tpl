{{- define "asservat.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag }}
{{- end }}

{{- define "asservat.agentImage" -}}
{{ include "asservat.image" . }}-agent
{{- end }}

{{- define "asservat.labels" -}}
app.kubernetes.io/name: asservat
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/* A generated secret value that stays the same across upgrades. */}}
{{- define "asservat.kept" -}}
{{- $secret := lookup "v1" "Secret" .root.Release.Namespace .name -}}
{{- if and $secret (hasKey $secret.data .key) -}}
{{ index $secret.data .key }}
{{- else -}}
{{ .value | b64enc }}
{{- end -}}
{{- end }}

{{- define "asservat.agentSecret" -}}
{{ .Values.agent.existingSecret | default (printf "%s-agent" .Release.Name) }}
{{- end }}

{{/*
A time span as the hub reads one, or the installation fails here and says
why: a value it cannot read would leave the hub's pod restarting with a
parse error. Days are the usual mistake; the hub knows hours, minutes and
seconds, and 0 without a unit.
*/}}
{{- define "asservat.duration" -}}
{{- $value := toString .value -}}
{{- if not (regexMatch "^(0|([0-9]+(\\.[0-9]+)?(h|m|s|ms))+)$" $value) -}}
{{- fail (printf "%s: %q is not a time span the hub can read. Write a number with h, m or s, as 168h for a week: there is no d for days." .name $value) -}}
{{- end -}}
{{- $value -}}
{{- end }}
