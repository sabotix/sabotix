{{- define "dashboard.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{/* Call with (dict "root" $ "component" "web"). */}}
{{- define "dashboard.selectorLabels" -}}
app.kubernetes.io/name: {{ .root.Chart.Name }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "dashboard.labels" -}}
{{ include "dashboard.selectorLabels" . }}
app.kubernetes.io/version: {{ .root.Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .root.Chart.Name .root.Chart.Version }}
{{- end -}}

{{- define "dashboard.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "dashboard.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "dashboard.image" -}}
{{- $repository := required "image.repository is required: the repository of the application image" .Values.image.repository -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" $repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{- define "dashboard.host" -}}
{{- (urlParse .Values.config.dashboardUrl).hostname -}}
{{- end -}}

{{/* What the web and the scheduler pod have in common. Call with (dict "root" $ "component" "web"). */}}
{{- define "dashboard.podMeta" -}}
annotations:
  checksum/config: {{ include (print .root.Template.BasePath "/configmap.yaml") .root | sha256sum }}
  {{- /* A changed Secret restarts the pods at the next `helm upgrade`. `helm template` cannot read it and writes nothing. */}}
  {{- with lookup "v1" "Secret" .root.Release.Namespace .root.Values.secretEnv.existingSecret }}
  checksum/secret-env: {{ .data | toJson | sha256sum }}
  {{- end }}
labels:
  {{- include "dashboard.labels" . | nindent 2 }}
{{- end -}}

{{- define "dashboard.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}

{{- define "dashboard.podSpec" -}}
serviceAccountName: {{ include "dashboard.serviceAccountName" . }}
# The application never calls the Kubernetes API: scans are handed to a scan runner that asks for them.
automountServiceAccountToken: false
enableServiceLinks: false
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  runAsGroup: 10001
  seccompProfile:
    type: RuntimeDefault
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.hostAliases }}
hostAliases:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- if .Values.extraCA.existingConfigMap }}
initContainers:
  # REQUESTS_CA_BUNDLE replaces the public certificates, so the bundle is theirs plus the extra ones.
  - name: ca-bundle
    image: {{ include "dashboard.image" . }}
    imagePullPolicy: {{ .Values.image.pullPolicy }}
    command:
      - python
      - -c
      - |
        import certifi, pathlib
        extra = pathlib.Path("/etc/extra-ca/extra.crt").read_text()
        if "BEGIN CERTIFICATE" not in extra:
            raise SystemExit("extraCA: the ConfigMap key holds no PEM certificate")
        pathlib.Path("/etc/ca-bundle/ca-bundle.crt").write_text(pathlib.Path(certifi.where()).read_text() + "\n" + extra)
    securityContext:
      {{- include "dashboard.containerSecurityContext" . | nindent 6 }}
    resources:
      requests: {cpu: 10m, memory: 32Mi}
      limits: {memory: 128Mi}
    volumeMounts:
      - {name: extra-ca, mountPath: /etc/extra-ca, readOnly: true}
      - {name: ca-bundle, mountPath: /etc/ca-bundle}
{{- end }}
volumes:
  # The image is immutable; HOME and the caches are in /tmp.
  - name: tmp
    emptyDir: {}
  {{- if .Values.extraCA.existingConfigMap }}
  - name: extra-ca
    configMap:
      name: {{ .Values.extraCA.existingConfigMap }}
      items:
        - key: {{ .Values.extraCA.key }}
          path: extra.crt
  - name: ca-bundle
    emptyDir: {}
  {{- end }}
{{- end -}}

{{- define "dashboard.containerCommon" -}}
image: {{ include "dashboard.image" . }}
imagePullPolicy: {{ .Values.image.pullPolicy }}
securityContext:
  {{- include "dashboard.containerSecurityContext" . | nindent 2 }}
# The ConfigMap is read last, so a name in both keeps the value of these values files.
envFrom:
  - secretRef:
      name: {{ .Values.secretEnv.existingSecret }}
  - configMapRef:
      name: {{ include "dashboard.fullname" . }}-config
ports:
  - name: http
    containerPort: 5000
volumeMounts:
  - name: tmp
    mountPath: /tmp
  {{- if .Values.extraCA.existingConfigMap }}
  - name: ca-bundle
    mountPath: /etc/ca-bundle
    readOnly: true
  {{- end }}
{{- end -}}
