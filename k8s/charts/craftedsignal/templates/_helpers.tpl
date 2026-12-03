{{/*
Expand the name of the chart.
*/}}
{{- define "craftedsignal.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "craftedsignal.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "craftedsignal.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "craftedsignal.labels" -}}
helm.sh/chart: {{ include "craftedsignal.chart" . }}
{{ include "craftedsignal.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "craftedsignal.selectorLabels" -}}
app.kubernetes.io/name: {{ include "craftedsignal.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "craftedsignal.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "craftedsignal.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Create the name of the worker service account. Fall back to the main service
account unless a worker-specific account is configured.
*/}}
{{- define "craftedsignal.workerServiceAccountName" -}}
{{- if .Values.worker.serviceAccount.create }}
{{- default (printf "%s-worker" (include "craftedsignal.fullname" .)) .Values.worker.serviceAccount.name }}
{{- else if .Values.worker.serviceAccount.name }}
{{- .Values.worker.serviceAccount.name }}
{{- else }}
{{- include "craftedsignal.serviceAccountName" . }}
{{- end }}
{{- end }}

{{/*
Create the Workload Identity annotation value
*/}}
{{- define "craftedsignal.workloadIdentityAnnotation" -}}
{{- if .Values.serviceAccount.gcpServiceAccount }}
iam.gke.io/gcp-service-account: {{ .Values.serviceAccount.gcpServiceAccount }}
{{- end }}
{{- end }}

{{/*
Pod labels including user-defined labels
*/}}
{{- define "craftedsignal.podLabels" -}}
{{ include "craftedsignal.selectorLabels" . }}
{{- if .Values.podLabels }}
{{ toYaml .Values.podLabels }}
{{- end }}
{{- end }}

{{/*
Server selector labels. With a worker deployment they include the component:
worker pods carry the same name/instance labels, and the web HPA reads pods
through the Deployment selector, so without it the worker's CPU counts toward
the web tier. A Deployment selector is immutable: changing it means deleting
the Deployment with --cascade=orphan before the upgrade recreates it.
*/}}
{{- define "craftedsignal.serverSelectorLabels" -}}
{{ include "craftedsignal.selectorLabels" . }}
{{- if .Values.worker.enabled }}
app.kubernetes.io/component: server
{{- end }}
{{- end }}

{{/*
Server pod labels including user-defined labels
*/}}
{{- define "craftedsignal.serverPodLabels" -}}
{{ include "craftedsignal.serverSelectorLabels" . }}
{{- if .Values.podLabels }}
{{ toYaml .Values.podLabels }}
{{- end }}
{{- end }}

{{/*
Worker selector labels
*/}}
{{- define "craftedsignal.workerSelectorLabels" -}}
{{ include "craftedsignal.selectorLabels" . }}
app.kubernetes.io/component: worker
{{- end }}

{{/*
Worker labels (common + component)
*/}}
{{- define "craftedsignal.workerLabels" -}}
{{ include "craftedsignal.labels" . }}
app.kubernetes.io/component: worker
{{- end }}

{{/*
Worker pod labels including user-defined labels
*/}}
{{- define "craftedsignal.workerPodLabels" -}}
{{ include "craftedsignal.workerSelectorLabels" . }}
{{- if .Values.podLabels }}
{{ toYaml .Values.podLabels }}
{{- end }}
{{- end }}

{{/*
Return the proper image name
*/}}
{{- define "craftedsignal.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- $tag := .Values.image.tag | default .Chart.AppVersion }}
{{- printf "%s:%s" .Values.image.repository $tag }}
{{- end }}
{{- end }}

{{/*
Migrate Job selector labels. The component differs from server and worker so the
Service, PDBs, PodMonitoring and HPAs (which select server/worker labels) never
match the short-lived migration pod. The deny-all/egress NetworkPolicies select
on name/instance only, so the Job pod gets the same egress as the server.
*/}}
{{- define "craftedsignal.migrateSelectorLabels" -}}
{{ include "craftedsignal.selectorLabels" . }}
app.kubernetes.io/component: migrate
{{- end }}

{{/*
Migrate Job labels (common + component)
*/}}
{{- define "craftedsignal.migrateLabels" -}}
{{ include "craftedsignal.labels" . }}
app.kubernetes.io/component: migrate
{{- end }}

{{/*
Migrate pod labels including user-defined labels
*/}}
{{- define "craftedsignal.migratePodLabels" -}}
{{ include "craftedsignal.migrateSelectorLabels" . }}
{{- if .Values.podLabels }}
{{ toYaml .Values.podLabels }}
{{- end }}
{{- end }}
