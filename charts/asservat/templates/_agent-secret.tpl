{{- define "asservat.agentSecretManifest" -}}
{{- if and .Values.agent.enabled (not .Values.agent.existingSecret) }}
{{- if not (or .Values.agent.token (and .Values.hub.enabled .Values.hub.localCluster)) }}
{{- fail "agent.token or agent.existingSecret is required: create the cluster in the hub to get its join token" }}
{{- end }}
apiVersion: v1
kind: Secret
metadata:
  name: {{ .Release.Name }}-agent
  labels: {{- include "asservat.labels" . | nindent 4 }}
data:
  {{- if .Values.agent.token }}
  token: {{ .Values.agent.token | b64enc }}
  {{- else }}
  token: {{ include "asservat.kept" (dict "root" . "name" (printf "%s-agent" .Release.Name) "key" "token" "value" (randAlphaNum 48)) }}
  {{- end }}
  {{- if .Values.agent.caCert }}
  ca.crt: {{ .Values.agent.caCert | b64enc }}
  {{- end }}
{{- end }}
{{- end -}}
