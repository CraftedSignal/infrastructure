# gcp-infrastructure/terraform/modules/monitoring/main.tf
terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 5.0"
    }
    time = {
      source  = "hashicorp/time"
      version = "~> 0.14"
    }
  }
}

locals {
  # A failed IAM authorization or Kubernetes admission/RBAC rejection. Keep
  # these records even where successful Data Access traffic is excluded.
  audit_access_denied_filter = trimspace(file("${path.module}/filters/audit_access_denied.filter"))
  # A registry read that carries no identity and is stopped by the service
  # perimeter. Registry clients send their first request without credentials,
  # so every image push logs a few. There is no principal whose access could
  # be corrected. This narrows the alert only; retention uses the filter above.
  audit_access_denied_anonymous_registry_read_filter = trimspace(file("${path.module}/filters/audit_access_denied_anonymous_registry_read.filter"))
  # A read of one threat-feed object, or a listing of the feed bucket, that
  # carries no identity and is stopped by the service perimeter. The feed
  # repository records the object links, so link scanners and readers without
  # credentials request them, and bucket scanners try the bucket they name.
  # There is no principal whose access could be corrected. Any other bucket and
  # every other method still alert. This narrows the alert only; retention
  # uses the first filter above. Empty without a feed bucket.
  audit_access_denied_anonymous_feed_object_read_clause = var.threat_feed_bundle_bucket == "" ? "" : "\nAND NOT ${trimspace(templatefile("${path.module}/filters/audit_access_denied_anonymous_feed_object_read.filter.tftpl", { bucket = var.threat_feed_bundle_bucket }))}"
  # GKE's managed GMP operator tries to delete this obsolete webhook object on
  # startup, although its managed role intentionally cannot modify cluster-wide
  # admission configuration. The object is absent and the operator continues.
  # Match all four stable audit fields so other GMP or webhook denials alert.
  audit_access_denied_gmp_webhook_cleanup_filter = trimspace(file("${path.module}/filters/audit_access_denied_gmp_webhook_cleanup.filter"))
  # Successful quality gates and optional enrichment no-ops stay in Logging.
  # Exclude them from operational alerts. Transport, storage, and publishing
  # failures do not match.
  ti_bot_content_decisions_filter = trimspace(file("${path.module}/filters/ti_bot_content_decisions.filter"))

  temporal_error_logs_filter = <<-EOT
    resource.type="k8s_container"
    AND resource.labels.namespace_name="temporal-system"
    AND severity>=ERROR
    AND NOT jsonPayload.error=~"context canceled"
    AND NOT (
      jsonPayload.msg="Failed to poll for task."
      AND (
        jsonPayload.error=~"graceful_stop"
        OR jsonPayload.error=~"max_age"
        OR jsonPayload.Error=~"graceful_stop"
        OR jsonPayload.Error=~"max_age"
      )
    )
    AND NOT jsonPayload.error=~"transaction has already been committed or rolled back"
    AND NOT jsonPayload.msg="transaction rollback error"
    AND NOT (
      resource.labels.container_name="temporal-matching"
      AND jsonPayload.msg="Persistent store operation failure"
      AND jsonPayload.error="task queue shutting down"
      AND jsonPayload."store-operation"="stop-task-queue"
    )
  EOT
}

# Uptime check for the application
resource "google_monitoring_uptime_check_config" "app" {
  display_name = "CraftedSignal App (${var.environment})"
  project      = var.project_id
  timeout      = "10s"
  period       = "60s"

  http_check {
    path         = "/health/live"
    port         = 443
    use_ssl      = true
    validate_ssl = true
  }

  monitored_resource {
    type = "uptime_url"
    labels = {
      project_id = var.project_id
      host       = var.app_domain
    }
  }
}

# Notification channel for Slack (native integration)
resource "google_monitoring_notification_channel" "slack" {
  display_name = "Slack (#alerts-${var.environment})"
  type         = "slack"
  project      = var.project_id

  labels = {
    channel_name = trimprefix(var.slack_channel, "#")
  }

  sensitive_labels {
    auth_token_wo         = var.slack_token
    auth_token_wo_version = var.slack_token_revision
  }
}

locals {
  critical_alert_channels = concat(
    length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name],
    var.critical_notification_channels,
  )
}

# Log-based metric: Authentication failures
resource "google_logging_metric" "auth_failures" {
  name    = "auth_failures_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    resource.type="k8s_container"
    AND resource.labels.namespace_name="craftedsignal"
    AND jsonPayload.msg=(
      "login attempt failed"
      OR "authentication attempt for non-existant user"
      OR "authentication attempt to locked account"
      OR "authentication attempt to inactive account"
      OR "account locked after too many failed login attempts"
      OR "password login rejected - user has passkeys"
      OR "duplicate registration attempt"
      OR "OIDC sign-in rejected: user not found"
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Log-based metric: bursts of structured application warnings. Individual
# expected denials stay non-paging; only an aggregate burst opens an incident.
resource "google_logging_metric" "warning_burst" {
  name    = "warning_burst_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    resource.type="k8s_container"
    AND resource.labels.namespace_name=("craftedsignal" OR "ti-bot")
    AND (severity=WARNING OR jsonPayload.level=("warning" OR "warn"))
    AND NOT (${local.ti_bot_content_decisions_filter})
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Preserve Temporal errors in Cloud Logging, but make the alert depend on a
# sustained five-minute cluster-wide error signal instead of a single startup
# log line. A node drain can restart one replica of each service together.
resource "google_logging_metric" "temporal_error_logs" {
  name    = "temporal_error_logs_${var.environment}"
  project = var.project_id
  filter  = local.temporal_error_logs_filter

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Cloud Armor denials are emitted as load-balancer warnings, not application
# logs. Keep a metric for dashboards and investigation, but don't page on
# requests the WAF has already blocked.
resource "google_logging_metric" "cloud_armor_blocks" {
  name    = "cloud_armor_blocks_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    resource.type="http_load_balancer"
    AND jsonPayload.enforcedSecurityPolicy.outcome="DENY"
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

################################################################################
# TI-BOT LOG-BASED METRICS
################################################################################

# Log-based metric: Threat Bot completed publications
# Counts completed publications for the no-briefs-in-24h alert. Threat Bot logs
# "segmented flush complete" for a segmented publication and "bundle flushed"
# for a single-bundle one. Both must match: the absence alert can only fire for
# a metric that has received points.
resource "google_logging_metric" "ti_bot_bundle_flush" {
  name    = "ti_bot_bundle_flush_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    resource.type="k8s_container"
    AND resource.labels.namespace_name="ti-bot"
    AND resource.labels.container_name="ti-bot"
    AND (jsonPayload.msg="segmented flush complete" OR jsonPayload.msg="bundle flushed")
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

################################################################################
# ADDITIONAL LOG-BASED METRICS
# Custom metrics extracted from logs for alerting
################################################################################

# Log-based metric: HTTP 5xx errors
# Counts 5xx status codes from application logs
resource "google_logging_metric" "http_5xx_errors" {
  name    = "http_5xx_errors_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    resource.type="k8s_container"
    AND resource.labels.namespace_name="craftedsignal"
    AND httpRequest.status>=500
    AND httpRequest.status<600
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# NOTE: http_requests and http_latency log-based metrics removed.
# High-volume HTTP traffic metrics should use GMP (Prometheus) via PodMonitoring,
# not log-based metrics which incur Cloud Logging ingestion costs.
# The 5xx error metric is kept because it only counts error events (low volume).

################################################################################
# DATABASE MIGRATION & THREAT-FEED SYNC METRICS
# These surfaced the recent production incident where migrations were skipped
# and the threat-feed upsert timed out.
################################################################################

# Log-based metric: Database migration startup failures
resource "google_logging_metric" "migration_failure" {
  name    = "migration_failure_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    resource.type="k8s_container"
    AND resource.labels.namespace_name="craftedsignal"
    AND (
      jsonPayload.msg="pre-migration safety checks failed"
      OR jsonPayload.msg="database migration failed"
      OR jsonPayload.msg="error migrating database"
      OR jsonPayload.msg="post-migration validation failed"
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Log-based metric: Threat feed sync failures
resource "google_logging_metric" "threat_feed_sync_failure" {
  name    = "threat_feed_sync_failure_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    resource.type="k8s_container"
    AND resource.labels.namespace_name="craftedsignal"
    AND resource.labels.container_name="craftedsignal-worker"
    AND (
      jsonPayload.msg="threat feed sync failed"
      OR jsonPayload.msg="scheduled threat feed sync failed"
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Log-based metric: Threat feed bulk upsert timeouts
resource "google_logging_metric" "threat_feed_upsert_timeout" {
  name    = "threat_feed_upsert_timeout_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    resource.type="k8s_container"
    AND resource.labels.namespace_name="craftedsignal"
    AND resource.labels.container_name="craftedsignal-worker"
    AND jsonPayload.msg="threat feed upsert timed out"
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Log-based metric: Temporal schedule-to-start latency
# Measures time from task scheduling to worker pickup
resource "google_logging_metric" "temporal_schedule_latency" {
  name    = "temporal_schedule_latency_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    resource.type="k8s_container"
    AND resource.labels.namespace_name="temporal-system"
    AND jsonPayload.msg="task started"
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "DISTRIBUTION"
    unit        = "ms"
  }

  value_extractor = "EXTRACT(jsonPayload.schedule_to_start_latency_ms)"

  bucket_options {
    exponential_buckets {
      num_finite_buckets = 64
      growth_factor      = 1.25
      scale              = 1
    }
  }
}

# Log-based metric: Temporal task queue backlog
# Counts pending tasks in Temporal task queues
resource "google_logging_metric" "temporal_task_backlog" {
  name    = "temporal_task_backlog_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    resource.type="k8s_container"
    AND resource.labels.namespace_name="temporal-system"
    AND jsonPayload.msg="task queue stats"
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Log-based metric: IAM policy changes
# Tracks any IAM policy modifications in audit logs
resource "google_logging_metric" "iam_changes" {
  name    = "iam_changes_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    protoPayload.@type="type.googleapis.com/google.cloud.audit.AuditLog"
    AND (
      protoPayload.methodName="SetIamPolicy"
      OR protoPayload.methodName="SetIAMPolicy"
      OR protoPayload.methodName=~"SetIamPolicy$"
      OR protoPayload.methodName=~"SetIAMPolicy$"
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Counts only non-enforcing VPC Service Controls violations. The monitored
# resource is constrained so the alert can aggregate all candidate-policy
# violations into a single operator signal.
resource "google_logging_metric" "vpc_sc_dry_run_violations" {
  count = var.enable_vpc_sc_dry_run_monitoring ? 1 : 0

  name    = "vpc_sc_dry_run_violations_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    resource.type="audited_resource"
    log_id("cloudaudit.googleapis.com/policy")
    severity=ERROR
    protoPayload.metadata."@type"="type.googleapis.com/google.cloud.audit.VpcServiceControlAuditMetadata"
    protoPayload.metadata.dryRun=true
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Preserve the payload behind each GKE upgrade/security signal. Topic publish
# metrics only prove that a notification existed; without a subscription the
# notification itself is immediately unavailable to operators.
resource "google_pubsub_subscription" "gke_notifications" {
  count = var.gke_notification_subscription_name != "" ? 1 : 0

  project = var.project_id
  name    = var.gke_notification_subscription_name
  topic   = "projects/${var.project_id}/topics/${var.gke_notification_topic_name}"

  ack_deadline_seconds       = 60
  message_retention_duration = "2678400s"
  retain_acked_messages      = true

  expiration_policy {
    ttl = ""
  }
}

resource "google_pubsub_subscription_iam_member" "gke_notification_operator" {
  count = var.gke_notification_subscription_name != "" && var.gke_notification_operator_member != "" ? 1 : 0

  project      = var.project_id
  subscription = google_pubsub_subscription.gke_notifications[0].name
  role         = "roles/pubsub.subscriber"
  member       = var.gke_notification_operator_member
}

################################################################################
# AUDIT LOG SINK
# Export audit logs to GCS for long-term retention and compliance
################################################################################

resource "google_storage_bucket" "audit_logs" {
  name          = "${var.project_id}-audit-logs"
  project       = var.project_id
  location      = var.region
  force_destroy = var.environment != "prod"

  uniform_bucket_level_access = true

  retention_policy {
    is_locked        = var.environment == "prod"
    retention_period = var.environment == "prod" ? 31536000 : 7776000 # 365 / 90 days
  }

  # Self-referencing logging block removed: the bucket was logging access to itself,
  # creating a recursive write loop. GCS access logs are already captured via
  # Cloud Audit Logs (data access logs enabled in security module).

  # Versioning omitted: retention_policy with is_locked=true already prevents
  # deletion/modification. Versioning on an append-only audit bucket is redundant
  # and doubles storage cost.

  encryption {
    default_kms_key_name = var.storage_kms_key_id
  }

  # Storage-class transitions are safe alongside the locked retention_policy
  # (they change class, not delete objects). The explicit Delete rule mirrors
  # the retention period so objects disappear immediately after expiry
  # instead of sitting in ARCHIVE storage forever.
  lifecycle_rule {
    action {
      type          = "SetStorageClass"
      storage_class = "COLDLINE"
    }
    condition {
      age                   = var.environment == "prod" ? 30 : 90
      matches_storage_class = ["STANDARD"]
    }
  }

  lifecycle_rule {
    action {
      type          = "SetStorageClass"
      storage_class = "ARCHIVE"
    }
    condition {
      age                   = 180
      matches_storage_class = ["COLDLINE"]
    }
  }

  lifecycle_rule {
    action {
      type = "Delete"
    }
    condition {
      age = var.environment == "prod" ? 365 : 90
    }
  }
}

# Production incidents can span several releases. Keep a month of application
# evidence so a two-week investigation does not lose its first half. Audit
# archives are separate and do not contain this application stdout/stderr.
resource "google_logging_project_bucket_config" "default" {
  project        = var.project_id
  location       = "global"
  bucket_id      = "_Default"
  retention_days = var.environment == "prod" ? 30 : 7
}

# GKE's own Data Access traffic is not archived: control-plane components,
# kubelets, GKE-managed namespaces and GKE's service agents reading the cluster
# and Compute APIs and writing node metrics. Measured 2026-10-17 in prod it was
# ~95% of the archive's 4.5 GiB/day. Anonymous requests, secret reads, and
# access by people or app workloads, and denied requests, are still archived.
resource "google_logging_project_sink" "audit_logs" {
  name        = "audit-log-sink-${var.environment}"
  project     = var.project_id
  destination = "storage.googleapis.com/${google_storage_bucket.audit_logs.name}"
  filter      = <<-EOT
    protoPayload.@type="type.googleapis.com/google.cloud.audit.AuditLog"
    AND NOT (
      protoPayload.serviceName="k8s.io"
      AND protoPayload.authenticationInfo.principalEmail=~"^system:"
      AND NOT (${local.audit_access_denied_filter})
      AND (
        protoPayload.methodName="io.k8s.coordination.v1.leases.update"
        OR protoPayload.methodName="io.k8s.coordination.v1.leases.create"
        OR protoPayload.methodName="io.k8s.core.v1.configmaps.update"
        OR protoPayload.methodName="io.k8s.core.v1.configmaps.patch"
      )
    )
    AND NOT (
      LOG_ID("cloudaudit.googleapis.com/data_access")
      AND NOT (${local.audit_access_denied_filter})
      AND NOT protoPayload.methodName:"secrets"
      AND (
        (
          protoPayload.authenticationInfo.principalEmail=~"^system:"
          AND NOT protoPayload.authenticationInfo.principalEmail=~"^system:(anonymous|unauthenticated|serviceaccount:)"
        )
        OR protoPayload.authenticationInfo.principalEmail=~"^system:serviceaccount:(kube-system|gke-gmp-system|gmp-system|gke-managed-[a-z0-9-]+):"
        OR protoPayload.authenticationInfo.principalEmail=~"^service-[0-9]+@(container-engine-robot|gcp-sa-gkenode)[.]iam[.]gserviceaccount[.]com$"
      )
    )
  EOT

  unique_writer_identity = true
}

resource "google_storage_bucket_iam_member" "audit_logs_writer" {
  bucket = google_storage_bucket.audit_logs.name
  role   = "roles/storage.objectCreator"
  member = google_logging_project_sink.audit_logs.writer_identity
}

# Keep Data Access audit logs out of the _Default bucket. The audit sink above
# archives the useful records to GCS, and the _Default view filters them out, so the
# bucket copy was paid ingestion that nobody could query. Measured 2026-10-17 in
# prod: ~100 GiB/month, almost all GKE control-plane reads (lease gets, master
# health checks) logged by the allServices ADMIN_READ audit config. Keep denied
# requests in _Default so log-based alerting can see them.
resource "google_logging_project_exclusion" "default_data_access" {
  name        = "data-access-archived-to-gcs"
  project     = var.project_id
  description = "Archive routine Data Access audit logs through ${google_logging_project_sink.audit_logs.name}; retain denied requests in the _Default bucket for alerting."
  filter      = "(LOG_ID(\"cloudaudit.googleapis.com/data_access\") OR LOG_ID(\"externalaudit.googleapis.com/data_access\")) AND NOT (${local.audit_access_denied_filter})"
}

# Log-based metric: Unexpected external egress from app workloads
#
# Rescoped 2026-06-18. The previous version counted DNS queries to non-allowlisted
# domains (resource.type="dns_query"). DNS query logs carry no workload identity,
# so Threat Bot's legitimate scraping of 50+ threat-intel feeds (~34k queries/day)
# could not be excluded and the backing alert sat permanently in violation,
# drowning any real signal.
#
# This version uses VPC Flow Logs, which DO carry the source pod namespace, to
# count egress from the app namespaces (craftedsignal, temporal-system) to
# genuinely-external destinations: not RFC1918, not the cluster/service ranges,
# and not Google/GCP infrastructure (35.191/16 GFE+health-checks, 35.235 IAP,
# 130.211 GFE, 199.36.153 Private Google Access, 34/8 GCP). Those namespaces
# should only reach internal services, Cloud SQL and Google APIs, so a non-zero
# value means an app workload reached the public internet unexpectedly (possible
# exfiltration / C2). The Threat Bot scraper namespace (`ti-bot`) is intentionally NOT monitored
# here, since reaching arbitrary feed domains is its job. Normal volume is ~0.
# Destination IP remains
# available in the underlying flow log instead of becoming a metric label.
resource "google_logging_metric" "egress_unknown_workloads" {
  name    = "egress_unknown_workloads_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    log_id("compute.googleapis.com/vpc_flows")
    AND jsonPayload.reporter="SRC"
    AND jsonPayload.src_gke_details.pod.pod_namespace=("craftedsignal" OR "temporal-system")
    AND NOT jsonPayload.connection.dest_ip=~"^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|35\.191\.|35\.235\.|130\.211\.|199\.36\.15|34\.)"
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"

    labels {
      key         = "namespace"
      value_type  = "STRING"
      description = "Source pod namespace"
    }
    labels {
      key         = "workload"
      value_type  = "STRING"
      description = "Source workload name"
    }
  }

  label_extractors = {
    "namespace" = "EXTRACT(jsonPayload.src_gke_details.pod.pod_namespace)"
    "workload"  = "EXTRACT(jsonPayload.src_gke_details.pod.workload.workload_name)"
  }
}

# Sampled byte volume by Kubernetes workload. Destination IP stays available
# in the underlying flow logs for investigations but is deliberately not a
# metric label, which keeps time-series cardinality and monitoring cost bounded.
# Production samples 1% of flows, so dashboards should scale this metric by 100
# when estimating total egress volume.
resource "google_logging_metric" "workload_external_egress_bytes" {
  name        = "workload_external_egress_bytes_${var.environment}"
  project     = var.project_id
  description = "Sampled bytes sent from GKE workloads to public destinations, attributed by namespace and workload."
  filter      = <<-EOT
    log_id("compute.googleapis.com/vpc_flows")
    AND jsonPayload.reporter="SRC"
    AND jsonPayload.src_gke_details.pod.pod_namespace:*
    AND jsonPayload.bytes_sent>0
    AND NOT jsonPayload.connection.dest_ip=~"^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)"
  EOT

  value_extractor = "EXTRACT(jsonPayload.bytes_sent)"

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "DISTRIBUTION"
    unit        = "By"

    labels {
      key         = "namespace"
      value_type  = "STRING"
      description = "Source pod namespace"
    }
    labels {
      key         = "workload"
      value_type  = "STRING"
      description = "Source workload name"
    }
  }

  bucket_options {
    exponential_buckets {
      num_finite_buckets = 20
      growth_factor      = 2
      scale              = 1024
    }
  }

  label_extractors = {
    "namespace" = "EXTRACT(jsonPayload.src_gke_details.pod.pod_namespace)"
    "workload"  = "EXTRACT(jsonPayload.src_gke_details.pod.workload.workload_name)"
  }
}

# Cloud Monitoring can take up to ten minutes to make a newly-created log
# metric available to alert policies. Recreate this one-time barrier whenever
# either metric identity changes so alert updates cannot race propagation.
resource "time_sleep" "egress_metric_propagation" {
  create_duration = "600s"

  triggers = {
    security_metric_id = google_logging_metric.egress_unknown_workloads.id
    volume_metric_id   = google_logging_metric.workload_external_egress_bytes.id
  }
}

# Log-based metric: Firewall rule changes
# Tracks any VPC firewall modifications in audit logs
resource "google_logging_metric" "firewall_changes" {
  name    = "firewall_changes_${var.environment}"
  project = var.project_id
  filter  = "resource.type=\"gce_firewall_rule\" AND (protoPayload.methodName:\"compute.firewalls.patch\" OR protoPayload.methodName:\"compute.firewalls.insert\" OR protoPayload.methodName:\"compute.firewalls.delete\")"

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

################################################################################
# CIS BENCHMARK LOG METRICS
# Required by CIS Google Cloud Platform Foundation Benchmark
################################################################################

# Log-based metric: Audit configuration changes
# CIS 2.1 - Ensure that Cloud Audit Logging is configured properly
resource "google_logging_metric" "audit_config_changes" {
  name    = "audit_config_changes_${var.environment}"
  project = var.project_id
  filter  = "protoPayload.methodName=\"SetIamPolicy\" AND protoPayload.serviceData.policyDelta.auditConfigDeltas:*"

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Log-based metric: Project ownership changes
# CIS 2.4 - Ensure log metric filter and alerts exist for project ownership assignments/changes
resource "google_logging_metric" "project_ownership_changes" {
  name    = "project_ownership_changes_${var.environment}"
  project = var.project_id
  filter  = "(protoPayload.serviceName=\"cloudresourcemanager.googleapis.com\") AND (ProjectOwnership OR projectOwnerInvitee) OR (protoPayload.serviceData.policyDelta.bindingDeltas.action=\"REMOVE\" AND protoPayload.serviceData.policyDelta.bindingDeltas.role=\"roles/owner\") OR (protoPayload.serviceData.policyDelta.bindingDeltas.action=\"ADD\" AND protoPayload.serviceData.policyDelta.bindingDeltas.role=\"roles/owner\")"

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Log-based metric: Custom role changes
# CIS 2.6 - Ensure log metric filter and alerts exist for custom role changes
resource "google_logging_metric" "custom_role_changes" {
  name    = "custom_role_changes_${var.environment}"
  project = var.project_id
  filter  = "resource.type=\"iam_role\" AND (protoPayload.methodName=\"google.iam.admin.v1.CreateRole\" OR protoPayload.methodName=\"google.iam.admin.v1.DeleteRole\" OR protoPayload.methodName=\"google.iam.admin.v1.UpdateRole\")"

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Log-based metric: VPC network changes
# CIS 2.9 - Ensure log metric filter and alerts exist for VPC network changes
resource "google_logging_metric" "vpc_network_changes" {
  name    = "vpc_network_changes_${var.environment}"
  project = var.project_id
  filter  = "resource.type=\"gce_network\" AND (protoPayload.methodName:\"compute.networks.insert\" OR protoPayload.methodName:\"compute.networks.patch\" OR protoPayload.methodName:\"compute.networks.delete\" OR protoPayload.methodName:\"compute.networks.removePeering\" OR protoPayload.methodName:\"compute.networks.addPeering\")"

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Log-based metric: VPC route changes
# CIS 2.8 - Ensure log metric filter and alerts exist for VPC network route changes
resource "google_logging_metric" "vpc_route_changes" {
  name    = "vpc_route_changes_${var.environment}"
  project = var.project_id
  filter  = "resource.type=\"gce_route\" AND (protoPayload.methodName:\"compute.routes.delete\" OR protoPayload.methodName:\"compute.routes.insert\")"

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Log-based metric: Cloud SQL configuration changes
# CIS 2.11 - Ensure log metric filter and alerts exist for SQL instance configuration changes
resource "google_logging_metric" "sql_config_changes" {
  name    = "sql_config_changes_${var.environment}"
  project = var.project_id
  filter  = "protoPayload.methodName=\"cloudsql.instances.update\""

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Log-based metric: Compute Engine configuration changes
# CIS 2.12 - Ensure log metric filter and alerts exist for Compute Engine configuration changes
resource "google_logging_metric" "compute_config_changes" {
  name    = "compute_config_changes_${var.environment}"
  project = var.project_id
  filter  = "resource.type=\"gce_instance\" AND (protoPayload.methodName:\"compute.instances.insert\" OR protoPayload.methodName:\"compute.instances.delete\" OR protoPayload.methodName:\"compute.instances.setMachineType\" OR protoPayload.methodName:\"compute.instances.start\" OR protoPayload.methodName:\"compute.instances.stop\")"

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Log-based metric: Bucket IAM permission changes
# CIS 2.10 - Ensure log metric filter and alerts exist for Cloud Storage IAM permission changes
resource "google_logging_metric" "bucket_permission_changes" {
  name    = "bucket_permission_changes_${var.environment}"
  project = var.project_id
  filter  = "resource.type=\"gcs_bucket\" AND protoPayload.methodName=\"storage.setIamPermissions\""

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

################################################################################
# CLOUD SQL QUERY PERFORMANCE METRICS
# Detect slow queries and lock waits surfaced by Postgres log_min_duration_statement
# and log_lock_waits database flags.
################################################################################

# Log-based metric: Cloud SQL slow queries
# Counts statements whose duration exceeded log_min_duration_statement (500 ms).
# The "statement:" suffix is required because log_duration also emits a bare
# "duration: X ms" line for every query; we only want the slow-query path.
resource "google_logging_metric" "cloudsql_slow_queries" {
  name    = "cloudsql_slow_queries_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    resource.type="cloudsql_database"
    AND log_id("cloudsql.googleapis.com/postgres.log")
    AND textPayload=~"duration:\\s+[0-9]+\\.[0-9]+\\s+ms\\s+statement:"
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"

    labels {
      key         = "database"
      value_type  = "STRING"
      description = "Cloud SQL database name"
    }
  }

  label_extractors = {
    "database" = "EXTRACT(resource.labels.database_id)"
  }
}

# Log-based metric: Cloud SQL lock waits
# Counts Postgres lock-wait log lines emitted when log_lock_waits is enabled.
resource "google_logging_metric" "cloudsql_lock_waits" {
  name    = "cloudsql_lock_waits_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    resource.type="cloudsql_database"
    AND log_id("cloudsql.googleapis.com/postgres.log")
    AND textPayload=~"still waiting for .*Lock"
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"

    labels {
      key         = "database"
      value_type  = "STRING"
      description = "Cloud SQL database name"
    }
  }

  label_extractors = {
    "database" = "EXTRACT(resource.labels.database_id)"
  }
}
