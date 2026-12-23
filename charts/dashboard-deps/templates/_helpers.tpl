{{/* Call with (dict "root" $ "component" "postgresql"). */}}
{{- define "deps.selectorLabels" -}}
app.kubernetes.io/name: {{ .root.Chart.Name }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "deps.labels" -}}
{{ include "deps.selectorLabels" . }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .root.Chart.Name .root.Chart.Version }}
{{- end -}}

{{- define "deps.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: {{ . }}
runAsGroup: {{ . }}
fsGroup: {{ . }}
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "deps.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}

{{/* Call with a storage value ({size, className}). */}}
{{- define "deps.claimSpec" -}}
accessModes: [ReadWriteOnce]
{{- with .className }}
storageClassName: {{ . }}
{{- end }}
resources:
  requests:
    storage: {{ .size }}
{{- end -}}

{{/* NetworkPolicy: the dashboard chart's pods, and the cluster's DNS. */}}
{{- define "deps.dashboardPeer" -}}
namespaceSelector:
  matchLabels:
    kubernetes.io/metadata.name: {{ .Values.dashboard.namespace }}
podSelector:
  matchLabels:
    app.kubernetes.io/name: dashboard
{{- end -}}

{{- define "deps.dnsEgress" -}}
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
      podSelector:
        matchLabels:
          k8s-app: kube-dns
  ports:
    - {port: 53, protocol: UDP}
    - {port: 53, protocol: TCP}
{{- end -}}

{{- define "deps.keycloakUrl" -}}
{{- $url := required "keycloak.url is required: Keycloak's public address" .Values.keycloak.url | trimSuffix "/" -}}
{{- if not (hasPrefix "https://" $url) }}{{ fail "keycloak.url must start with https://" }}{{ end -}}
{{- $url -}}
{{- end -}}

{{- define "deps.dashboardUrl" -}}
{{- $url := required "dashboard.url is required: the address people open" .Values.dashboard.url | trimSuffix "/" -}}
{{- if not (hasPrefix "https://" $url) }}{{ fail "dashboard.url must start with https://" }}{{ end -}}
{{- $url -}}
{{- end -}}
