{{- define "archerysec.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "archerysec.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "archerysec.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "archerysec.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "archerysec.selectorLabels" -}}
app.kubernetes.io/name: {{ include "archerysec.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "archerysec.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "archerysec.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "archerysec.env" -}}
- name: DJANGO_SETTINGS_MODULE
  value: {{ .Values.config.djangoSettingsModule | quote }}
- name: DJANGO_ALLOWED_HOSTS
  value: {{ .Values.config.djangoAllowedHosts | quote }}
- name: DJANGO_CSRF_TRUSTED_ORIGINS
  value: {{ .Values.config.djangoCsrfTrustedOrigins | quote }}
- name: DJANGO_SECURE_SSL_REDIRECT
  value: {{ .Values.config.djangoSecureSslRedirect | quote }}
- name: DJANGO_CORS_ALLOWED_ORIGINS
  value: {{ .Values.config.corsAllowedOrigins | quote }}
- name: ARCHERYSEC_ALLOW_PRIVATE_TARGETS
  value: {{ .Values.config.allowPrivateTargets | quote }}
- name: ARCHERYSEC_TARGET_ALLOWLIST
  value: {{ .Values.config.targetAllowlist | quote }}
- name: DB_NAME
  value: {{ .Values.config.dbName | quote }}
- name: DB_USER
  value: {{ .Values.config.dbUser | quote }}
- name: DB_HOST
  value: {{ .Values.config.dbHost | quote }}
- name: DB_PORT
  value: {{ .Values.config.dbPort | quote }}
- name: REDIS_URL
  value: {{ .Values.config.redisUrl | quote }}
- name: CELERY_BROKER_URL
  value: {{ .Values.config.celeryBrokerUrl | quote }}
- name: CELERY_RESULT_BACKEND
  value: {{ .Values.config.celeryResultBackend | quote }}
- name: FINDINGS_WEBHOOKS_ENABLED
  value: {{ .Values.config.findingsWebhooksEnabled | quote }}
- name: DJANGO_SECRET_KEY
  valueFrom:
    secretKeyRef:
      name: {{ .Values.existingSecret }}
      key: DJANGO_SECRET_KEY
- name: DB_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ .Values.existingSecret }}
      key: DB_PASSWORD
- name: ARCHERYSEC_SECRETS_KEY
  valueFrom:
    secretKeyRef:
      name: {{ .Values.existingSecret }}
      key: ARCHERYSEC_SECRETS_KEY
{{- end -}}

{{- define "archerysec.pod" -}}
serviceAccountName: {{ include "archerysec.serviceAccountName" . }}
securityContext:
  {{- toYaml .Values.podSecurityContext | nindent 2 }}
imagePullSecrets:
  {{- toYaml .Values.imagePullSecrets | nindent 2 }}
{{- end -}}
