# gcp-infrastructure/terraform/modules/monitoring/alerts.tf
# Comprehensive production-grade alerting for CraftedSignal infrastructure

locals {
  cloudsql_automated_backup_failure_filter = <<-EOT
    resource.type="cloudsql_database"
    AND log_id("cloudaudit.googleapis.com/system_event")
    AND protoPayload.serviceName="cloudsql.googleapis.com"
    AND protoPayload.methodName="cloudsql.instances.automatedBackup"
    AND protoPayload.resourceName="projects/${var.project_id}/instances/craftedsignal-prod"
    AND protoPayload.metadata.windowStatus=("STATUS_FAILED" OR "STATUS_ATTEMPT_FAILED" OR "STATUS_SKIPPED")
  EOT

  cloudsql_backup_recency_check_filter = <<-EOT
    logName="projects/${var.project_id}/logs/cloudsql-backup-recency"
    AND jsonPayload.status=("stale" OR "check_error")
  EOT
}

################################################################################
# EXISTING ALERTS - GKE & Cloud SQL Basics
################################################################################

# Alert: Unexpected container restart (first occurrence)
# Fires on ANY in-place container restart. Deployments create new pods (restart_count=0),
# so this only catches crashes, OOM kills, liveness probe failures, etc.
resource "google_monitoring_alert_policy" "unexpected_restart" {
  display_name = "Unexpected Container Restart (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Container restarted (non-deployment)"
    condition_threshold {
      filter          = "resource.type=\"k8s_container\" AND metric.type=\"kubernetes.io/container/restart_count\" AND resource.labels.namespace_name=monitoring.regex.full_match(\"craftedsignal|temporal-system|ti-bot\")"
      duration        = "0s"
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_DELTA"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Unexpected Container Restart

      **Environment:** ${var.environment}

      A container restarted outside of a deployment. Possible causes:
      - Application crash / panic
      - OOM kill (check the OOM Kill alert)
      - Failed liveness probe

      ### Investigation Steps
      1. Check pod events: `kubectl describe pod <name> -n <namespace>`
      2. Check previous container logs: `kubectl logs <pod> -n <namespace> --previous`
      3. Check exit code: exit 137 = OOM/SIGKILL, exit 1 = app error
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Pod crash loop
resource "google_monitoring_alert_policy" "pod_crash_loop" {
  display_name = "Pod Crash Loop (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Container restarts > 3 in 10 min"
    condition_threshold {
      filter          = "resource.type=\"k8s_container\" AND metric.type=\"kubernetes.io/container/restart_count\" AND resource.labels.namespace_name=monitoring.regex.full_match(\"craftedsignal|ti-bot\")"
      duration        = "600s"
      comparison      = "COMPARISON_GT"
      threshold_value = 3

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_DELTA"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "3600s"
  }

  documentation {
    content   = "Pod crash loop detected in ${var.environment}. Check pod logs and events."
    mime_type = "text/markdown"
  }
}

# Alert: Cloud SQL high CPU
resource "google_monitoring_alert_policy" "cloudsql_cpu" {
  display_name = "Cloud SQL High CPU (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "CPU > 80% for 15 min"
    condition_threshold {
      filter          = "resource.type=\"cloudsql_database\" AND metric.type=\"cloudsql.googleapis.com/database/cpu/utilization\""
      duration        = "900s"
      comparison      = "COMPARISON_GT"
      threshold_value = 0.8

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_MEAN"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "86400s"
  }

  documentation {
    content   = "Cloud SQL CPU is high in ${var.environment}. Consider scaling up or optimizing queries."
    mime_type = "text/markdown"
  }
}

# Automated backup failures are emitted as Cloud SQL System Event audit logs.
resource "google_monitoring_alert_policy" "cloudsql_backup_failure" {
  display_name = "Cloud SQL Automated Backup Failed (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Automated backup did not succeed"
    condition_matched_log {
      filter = local.cloudsql_automated_backup_failure_filter
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_rate_limit {
      period = "3600s"
    }
    auto_close = "86400s"
  }

  documentation {
    content   = "Cloud SQL reported an automated backup status of FAILED, ATTEMPT_FAILED or SKIPPED in ${var.environment}. Review the Cloud SQL System Event audit log and restore readiness."
    mime_type = "text/markdown"
  }
}

# A separate scheduled checker queries Cloud SQL BackupRuns so a missing daily
# success is detected without using a metric-absence window that would page
# before the next backup window. The checker writes only status/age metadata.
resource "google_monitoring_alert_policy" "cloudsql_backup_recency" {
  display_name = "Cloud SQL Backup Is Stale (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Backup recency check reports stale or failed"
    condition_matched_log {
      filter = local.cloudsql_backup_recency_check_filter
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_rate_limit {
      period = "3600s"
    }
    auto_close = "86400s"
  }

  documentation {
    content   = "The scheduled Cloud SQL backup check found no successful automated backup within 36 hours, or could not query BackupRuns. Review the cloudsql-backup-recency log entry and restore readiness."
    mime_type = "text/markdown"
  }
}

# Alert: Cloud SQL connections near limit
resource "google_monitoring_alert_policy" "cloudsql_connections" {
  display_name = "Cloud SQL High Connections (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Connections > 80% of max"
    condition_threshold {
      filter          = "resource.type=\"cloudsql_database\" AND metric.type=\"cloudsql.googleapis.com/database/postgresql/num_backends\""
      duration        = "300s"
      comparison      = "COMPARISON_GT"
      threshold_value = var.cloudsql_max_connections * 0.8

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_MEAN"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "86400s"
  }

  documentation {
    content   = "Cloud SQL connections are near the limit in ${var.environment}."
    mime_type = "text/markdown"
  }
}

# Alert: Uptime check failure
resource "google_monitoring_alert_policy" "uptime_failure" {
  display_name = "Uptime Check Failed (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Uptime check failing"
    condition_threshold {
      filter          = "resource.type=\"uptime_url\" AND metric.type=\"monitoring.googleapis.com/uptime_check/check_passed\""
      duration        = "120s"
      comparison      = "COMPARISON_LT"
      threshold_value = 1

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_FRACTION_TRUE"
        cross_series_reducer = "REDUCE_MIN"
        group_by_fields      = ["resource.label.host"]
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = "Application is not responding in ${var.environment}. Check deployment status."
    mime_type = "text/markdown"
  }
}

################################################################################
# APPLICATION ALERTS
# Monitor application health through error rates and latency metrics
################################################################################

# Alert: High 5xx error count
# Triggers when 5xx errors exceed absolute threshold over 5 minutes
# Uses absolute count (not ratio) since http_requests log metric was removed in favour of GMP
resource "google_monitoring_alert_policy" "error_rate_5xx" {
  display_name = "High 5xx Error Count (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "5xx errors > ${var.error_count_5xx_threshold} in 5 min"
    condition_threshold {
      filter          = "resource.type=\"k8s_container\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.http_5xx_errors.name}\" AND resource.labels.namespace_name=\"craftedsignal\""
      duration        = "300s"
      comparison      = "COMPARISON_GT"
      threshold_value = var.error_count_5xx_threshold

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## 5xx Error Count Alert

      **Environment:** ${var.environment}
      **Threshold:** > ${var.error_count_5xx_threshold} errors in 5 minutes

      ### Investigation Steps
      1. Check application logs: `kubectl logs -n craftedsignal -l app=api --tail=100`
      2. Check recent deployments: `kubectl rollout history deployment/api -n craftedsignal`
      3. Check database connectivity and performance
      4. Review Cloud SQL metrics for any issues
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: High Go goroutine count
# A sustained spike in goroutines usually signals a leak (unclosed connections,
# missing WaitGroup waits, per-request goroutines) or runaway concurrency.
resource "google_monitoring_alert_policy" "go_goroutines" {
  display_name = "High Go Goroutine Count (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Goroutines > ${var.go_goroutines_threshold} per pod"
    condition_threshold {
      filter          = "resource.type=\"prometheus_target\" AND metric.type=\"prometheus.googleapis.com/go_goroutines/gauge\" AND resource.labels.namespace=\"craftedsignal\""
      duration        = "300s"
      comparison      = "COMPARISON_GT"
      threshold_value = var.go_goroutines_threshold

      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_MEAN"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## High Go Goroutine Count Alert

      **Environment:** ${var.environment}
      **Threshold:** > ${var.go_goroutines_threshold} goroutines per pod for 5 minutes

      The application has a sustained goroutine count well above normal. This often
      indicates a goroutine leak from unbounded per-request goroutines, missing
      `WaitGroup` waits, or unclosed iterators/channels.

      ### Investigation Steps
      1. Capture a goroutine profile from a local/dev reproduction if possible: `go tool pprof http://localhost:8080/debug/pprof/goroutine`
      2. Check application logs for stuck requests, retry storms, or unbounded queue growth
      3. Look for recent changes that spawn goroutines in request handlers or activities
      4. Review the goroutine guidance in `AGENTS.md`: goroutines must have bounded lifetimes and clean shutdown paths
    EOT
    mime_type = "text/markdown"
  }
}

# The app does not currently export HTTP latency histograms. Its external
# synthetic latency SLO and burn-rate alerts are defined in service_level_objectives.tf.

################################################################################
# GKE CLUSTER ALERTS
# Monitor Kubernetes cluster health and resource utilization
################################################################################

# Alert: Node memory pressure
# High memory utilization can lead to OOM kills and pod evictions
resource "google_monitoring_alert_policy" "node_memory_pressure" {
  display_name = "Node Memory Pressure (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Node memory utilization > ${var.node_memory_threshold * 100}%"
    condition_threshold {
      filter          = "resource.type=\"k8s_node\" AND metric.type=\"kubernetes.io/node/memory/allocatable_utilization\""
      duration        = "300s"
      comparison      = "COMPARISON_GT"
      threshold_value = var.node_memory_threshold

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_MEAN"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Node Memory Pressure Alert

      **Environment:** ${var.environment}
      **Threshold:** > ${var.node_memory_threshold * 100}% memory utilization

      ### Investigation Steps
      1. Check memory usage by pod: `kubectl top pods -A --sort-by=memory`
      2. Look for memory leaks in application pods
      3. Consider scaling up the node pool or adding more nodes
      4. Review pod memory requests and limits
    EOT
    mime_type = "text/markdown"
  }
}

################################################################################
# KUBERNETES EVENT ALERTS
# Monitor critical K8s events via Cloud Logging (works on Autopilot)
################################################################################

# Alert: Pod OOM kills
# Indicates memory limits are too low or the app has a memory leak
resource "google_monitoring_alert_policy" "pod_oom_kill" {
  display_name = "Pod OOM Kill (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Container killed by OOM"
    condition_matched_log {
      filter = <<-EOT
        resource.type="k8s_cluster"
        AND log_id("events")
        AND jsonPayload.reason="OOMKilling"
      EOT

      label_extractors = {
        "message"   = "EXTRACT(jsonPayload.message)"
        "object"    = "EXTRACT(jsonPayload.involvedObject.name)"
        "namespace" = "EXTRACT(jsonPayload.involvedObject.namespace)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Pod OOM Kill

      **Environment:** ${var.environment}
      **Severity:** High
      **Pod:** $${log.extracted_label.object} in $${log.extracted_label.namespace}
      **Message:** $${log.extracted_label.message}

      ### Investigation Steps
      1. Check memory usage: `kubectl top pods -n $${log.extracted_label.namespace}`
      2. Check previous logs: `kubectl logs $${log.extracted_label.object} -n $${log.extracted_label.namespace} --previous`
      3. Review memory limits in the deployment
      4. Profile the application for memory leaks
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Pod evictions
# Pods evicted due to node resource pressure (disk, memory, PID)
resource "google_monitoring_alert_policy" "pod_eviction" {
  display_name = "Pod Evicted (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Pod evicted by kubelet"
    condition_matched_log {
      filter = <<-EOT
        resource.type="k8s_cluster"
        AND log_id("events")
        AND jsonPayload.reason="Evicted"
      EOT

      label_extractors = {
        "message"   = "EXTRACT(jsonPayload.message)"
        "object"    = "EXTRACT(jsonPayload.involvedObject.name)"
        "namespace" = "EXTRACT(jsonPayload.involvedObject.namespace)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Pod Evicted

      **Environment:** ${var.environment}
      **Pod:** $${log.extracted_label.object} in $${log.extracted_label.namespace}
      **Message:** $${log.extracted_label.message}

      ### Investigation Steps
      1. Review node conditions: `kubectl describe nodes`
      2. Check resource requests vs actual usage
      3. Check pod status: `kubectl describe pod $${log.extracted_label.object} -n $${log.extracted_label.namespace}`
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Image pull failures
# Could indicate registry auth issues, deleted images, or supply chain problems
resource "google_monitoring_alert_policy" "image_pull_failure" {
  display_name = "Image Pull Failure (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Failed to pull container image"
    condition_matched_log {
      filter = <<-EOT
        resource.type="k8s_cluster"
        AND log_id("events")
        AND (jsonPayload.reason="Failed" OR jsonPayload.reason="InspectFailed")
        AND jsonPayload.message=~"(Failed to pull image|ImagePullBackOff|ErrImagePull)"
      EOT

      label_extractors = {
        "reason"    = "EXTRACT(jsonPayload.reason)"
        "message"   = "EXTRACT(jsonPayload.message)"
        "object"    = "EXTRACT(jsonPayload.involvedObject.name)"
        "namespace" = "EXTRACT(jsonPayload.involvedObject.namespace)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Image Pull Failure

      **Environment:** ${var.environment}
      **Severity:** High (potential security/supply chain issue)
      **Pod:** $${log.extracted_label.object} in $${log.extracted_label.namespace}
      **Message:** $${log.extracted_label.message}

      ### Investigation Steps
      1. Verify image exists in Artifact Registry
      2. Check Workload Identity and registry IAM permissions
      3. If unexpected image — investigate potential compromise
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Volume/secret mount failures
# Failed mounts on secrets or configmaps may indicate RBAC issues or missing resources
resource "google_monitoring_alert_policy" "volume_mount_failure" {
  display_name = "Volume Mount Failure (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Failed to mount volume or secret"
    condition_matched_log {
      filter = <<-EOT
        resource.type="k8s_cluster"
        AND log_id("events")
        AND (jsonPayload.reason="FailedMount" OR jsonPayload.reason="FailedAttachVolume")
      EOT

      label_extractors = {
        "reason"    = "EXTRACT(jsonPayload.reason)"
        "message"   = "EXTRACT(jsonPayload.message)"
        "object"    = "EXTRACT(jsonPayload.involvedObject.name)"
        "namespace" = "EXTRACT(jsonPayload.involvedObject.namespace)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Volume Mount Failure

      **Environment:** ${var.environment}
      **Severity:** High (possible RBAC or missing secret)
      **Pod:** $${log.extracted_label.object} in $${log.extracted_label.namespace}
      **Reason:** $${log.extracted_label.reason}
      **Message:** $${log.extracted_label.message}

      ### Investigation Steps
      1. Verify the Secret/ConfigMap exists in the namespace
      2. Check ServiceAccount RBAC permissions
      3. If secret was unexpectedly deleted — investigate potential compromise
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Failed scheduling
# Pods can't be placed — capacity or constraint issue
resource "google_monitoring_alert_policy" "failed_scheduling" {
  display_name = "Pod Scheduling Failure (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Pod cannot be scheduled"
    condition_matched_log {
      filter = <<-EOT
        resource.type="k8s_cluster"
        AND log_id("events")
        AND jsonPayload.reason="FailedScheduling"
      EOT

      label_extractors = {
        "message"   = "EXTRACT(jsonPayload.message)"
        "object"    = "EXTRACT(jsonPayload.involvedObject.name)"
        "namespace" = "EXTRACT(jsonPayload.involvedObject.namespace)"
        "kind"      = "EXTRACT(jsonPayload.involvedObject.kind)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Pod Scheduling Failure

      **Environment:** ${var.environment}
      **Pod:** $${log.extracted_label.object} in $${log.extracted_label.namespace}
      **Message:** $${log.extracted_label.message}

      On Autopilot this may indicate resource quota limits, unsatisfiable node
      selectors, or topology constraints.

      ### Investigation Steps
      1. Check pending pods: `kubectl get pods -A --field-selector status.phase=Pending`
      2. Describe the pod: `kubectl describe pod $${log.extracted_label.object} -n $${log.extracted_label.namespace}`
      3. Check resource quotas: `kubectl describe resourcequota -A`
    EOT
    mime_type = "text/markdown"
  }
}

################################################################################
# KUBERNETES SECURITY EVENT ALERTS
# Monitor for security-relevant K8s events and audit log entries
################################################################################

# Alert: Threat Bot publisher failure
# Catches failures after scraping/quality gates where briefs exist locally but
# cannot be written to the public threat-feed repository.
resource "google_monitoring_alert_policy" "ti_bot_publisher_failure" {
  display_name = "TI Bot Publisher Failure (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "ti-bot publish path emitted ERROR"
    condition_matched_log {
      filter = <<-EOT
resource.type="k8s_container"
AND resource.labels.namespace_name="ti-bot"
AND resource.labels.container_name="ti-bot"
AND severity>=ERROR
AND jsonPayload.msg=~"${local.ti_bot_publisher_failure_msgs}"
EOT

      label_extractors = {
        "message" = "EXTRACT(jsonPayload.msg)"
        "error"   = local.ti_bot_error_label_extractor
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "86400s"
  }

  documentation {
    content   = <<-EOT
## Threat Bot Publisher Failure

**Environment:** ${var.environment}
**Message:** $${log.extracted_label.message}
**Error:** $${log.extracted_label.error}

Threat Bot scraped and processed input, but the publish path failed. This can leave approved briefs in SQLite without a public feed commit.

### Investigation Steps
1. Check bot logs: `kubectl logs -n ti-bot deployment/ti-bot --since=2h`
2. Check GitHub API errors and token/App authentication.
3. Check `CraftedSignal/threat-feed` recent commits and Actions.
4. If error mentions file size, inspect `output/briefs/*.json` segment sizing.
EOT
    mime_type = "text/markdown"
  }
}

# Alert: Public feed stale
# A publication is missing after its grace period. Fetch failures have their
# own policy so notifications contain only evidence present for each failure.
resource "google_monitoring_alert_policy" "ti_bot_public_feed_stale" {
  display_name = "TI Bot Public Feed Stale (${var.environment})"
  project      = var.project_id
  combiner     = "OR"
  severity     = "ERROR"

  conditions {
    display_name = "public RSS missing a published brief"
    condition_matched_log {
      filter = <<-EOT
resource.type="k8s_container"
AND resource.labels.namespace_name="ti-bot"
AND resource.labels.container_name="ti-bot"
AND severity>=ERROR
AND jsonPayload.msg="public feed stale"
EOT

      label_extractors = {
        "message"          = "EXTRACT(jsonPayload.msg)"
        "url"              = "EXTRACT(jsonPayload.url)"
        "last_build_date"  = "EXTRACT(jsonPayload.last_build_date)"
        "newest_published" = "EXTRACT(jsonPayload.newest_published)"
        "pushed_at"        = "EXTRACT(jsonPayload.pushed_at)"
        "grace"            = "EXTRACT(jsonPayload.grace)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "900s"
    }
    auto_close = "86400s"
  }

  documentation {
    content   = <<-EOT
## Threat Bot Public Feed Stale

**Environment:** ${var.environment}
**URL:** $${log.extracted_label.url}
**Feed's newest brief:** $${log.extracted_label.last_build_date}
**Newest brief Threat Bot pushed:** $${log.extracted_label.newest_published} (pushed $${log.extracted_label.pushed_at}, grace $${log.extracted_label.grace})
A brief Threat Bot pushed is still missing from the public feed after the grace
period. The feed was fetched and parsed successfully. A quiet period with
nothing new to publish doesn't fire this.

### Investigation Steps
1. Check `CraftedSignal/threat-feed` Site Deploy runs after the push time:
   `gh run list -R CraftedSignal/threat-feed --workflow "Site Deploy" --limit 5`.
2. Inspect the first failed workflow step, including sitemap index/shard validation.
   Each sitemap must stay within 50,000 URLs and 50 MiB uncompressed; fix generation rather than relaxing the check.
3. Check the served feed's `lastBuildDate` and `last-modified`:
   `curl -sI https://feed.craftedsignal.io/feed.xml`.
4. If deploys succeed but the feed lags, check GitHub Pages and CDN caching.
EOT
    mime_type = "text/markdown"
  }
}

resource "google_monitoring_alert_policy" "ti_bot_public_feed_unreadable" {
  display_name = "TI Bot Public Feed Unreadable (${var.environment})"
  project      = var.project_id
  combiner     = "OR"
  severity     = "ERROR"

  conditions {
    display_name = "public RSS fetch or parse repeatedly failed"
    condition_matched_log {
      filter = <<-EOT
resource.type="k8s_container"
AND resource.labels.namespace_name="ti-bot"
AND resource.labels.container_name="ti-bot"
AND severity>=ERROR
AND jsonPayload.msg="public feed freshness check failed"
EOT
      label_extractors = {
        "url"      = "EXTRACT(jsonPayload.url)"
        "failures" = "EXTRACT(jsonPayload.consecutive_failures)"
        "error"    = local.ti_bot_error_label_extractor
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "900s"
    }
    auto_close = "86400s"
  }

  documentation {
    content   = <<-EOT
## Threat Bot Public Feed Unreadable

**Environment:** ${var.environment}
**URL:** $${log.extracted_label.url}
**Failed checks in a row:** $${log.extracted_label.failures}
**Error:** $${log.extracted_label.error}

Threat Bot could not fetch or parse the public feed for at least three consecutive
checks. Freshness is unknown until a fetch succeeds.

### Investigation Steps
1. Inspect the error and fetch `https://feed.craftedsignal.io/feed.xml` to check HTTP status, TLS, and RSS XML.
2. Compare the latest successful Pages deployment with the public response; inspect CDN behavior and network failures.
3. After recovery, verify a `public feed fresh` or `public feed update pending` log. The separate publication-lag policy detects successful reads that are behind.
EOT
    mime_type = "text/markdown"
  }
}

# Alert: Access denied in an audit record, including internal workloads.
resource "google_monitoring_alert_policy" "audit_access_denied" {
  display_name = "Audited Access Denied (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Permission or Kubernetes access denied"
    condition_matched_log {
      filter = <<-EOT
        protoPayload.@type="type.googleapis.com/google.cloud.audit.AuditLog"
        AND (${local.audit_access_denied_filter})
      EOT
      label_extractors = {
        "principal" = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "service"   = "EXTRACT(protoPayload.serviceName)"
        "method"    = "EXTRACT(protoPayload.methodName)"
        "resource"  = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit { period = "300s" }
    auto_close = "3600s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = <<-EOT
      ## Audited access denied

      **Environment:** ${var.environment}
      **Principal:** $${log.extracted_label.principal}
      **Service:** $${log.extracted_label.service}
      **Method:** $${log.extracted_label.method}
      **Resource:** $${log.extracted_label.resource}

      Inspect the audit log for the denial reason and determine whether a workload
      is broken or the attempt is unexpected. Do not grant access without review.
      The alert covers emitted audit logs; not every service emits every denied call.
    EOT
  }
}

# Alert: Binary Authorization image denial
# Fires when Binary Auth blocks an image from being deployed
resource "google_monitoring_alert_policy" "binary_auth_denial" {
  display_name = "Binary Auth Image Denied (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Image blocked by Binary Authorization"
    condition_matched_log {
      filter = <<-EOT
        resource.type="k8s_cluster"
        AND log_id("cloudaudit.googleapis.com%2Factivity")
        AND protoPayload.response.status="Failure"
        AND (
          protoPayload.methodName="io.k8s.core.v1.pods.create"
          OR protoPayload.methodName="io.k8s.core.v1.pods.update"
        )
        AND (
          protoPayload.response.message:"Binary Authorization"
          OR protoPayload.response.message:"imagepolicywebhook.image-policy.k8s.io"
          OR protoPayload.response.message:"image policy webhook backend denied"
        )
      EOT

      label_extractors = {
        "message"   = "EXTRACT(protoPayload.response.message)"
        "principal" = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "resource"  = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "86400s"
  }

  documentation {
    content   = <<-EOT
      ## Binary Authorization Image Denied

      **Environment:** ${var.environment}
      **Severity:** Critical (Security)
      **Actor:** $${log.extracted_label.principal}
      **Resource:** $${log.extracted_label.resource}
      **Message:** $${log.extracted_label.message}

      An image was denied by Binary Authorization policy.

      ### Investigation Steps
      1. If legitimate: create an attestation for the image
      2. If unauthorized: investigate potential supply chain attack
      3. Review Binary Auth policy: `gcloud container binauthz policy export`
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Denied K8s API access (RBAC and Warden denials on sensitive resources)
# Catches denied access to secrets, exec into pods, RBAC modifications
resource "google_monitoring_alert_policy" "k8s_forbidden_access" {
  display_name = "K8s Forbidden API Access (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Forbidden access to sensitive K8s resource"
    condition_matched_log {
      filter = <<-EOT
        resource.type="k8s_cluster"
        AND log_id("cloudaudit.googleapis.com%2Factivity")
        AND protoPayload.response.status="Failure"
        AND (
          protoPayload.response.reason="Forbidden"
          OR protoPayload.response.reason="GKE Warden constraints violations"
        )
        AND protoPayload.methodName=~"(secrets|exec|clusterrole|rolebinding|serviceaccount)"
      EOT

      label_extractors = {
        "principal" = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "method"    = "EXTRACT(protoPayload.methodName)"
        "resource"  = "EXTRACT(protoPayload.resourceName)"
        "message"   = "EXTRACT(protoPayload.response.message)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "86400s"
  }

  documentation {
    content   = <<-EOT
      ## Forbidden K8s API Access

      **Environment:** ${var.environment}
      **Severity:** High (Security)
      **Actor:** $${log.extracted_label.principal}
      **Method:** $${log.extracted_label.method}
      **Resource:** $${log.extracted_label.resource}
      **Message:** $${log.extracted_label.message}

      ### Investigation Steps
      1. Determine if this was a legitimate access attempt or a privilege escalation probe
      2. Check whether the message identifies an RBAC denial or a GKE Warden restriction
      3. For RBAC denials, review bindings: `kubectl get clusterrolebindings,rolebindings -A`
      4. If suspicious: check for compromised credentials or service accounts
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Pod exec sessions
# Any exec into a running pod should be audited (common post-exploitation step)
resource "google_monitoring_alert_policy" "pod_exec" {
  display_name = "Pod Exec Session (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "kubectl exec into pod"
    condition_matched_log {
      filter = <<-EOT
        resource.type="k8s_cluster"
        AND log_id("cloudaudit.googleapis.com%2Factivity")
        AND protoPayload.methodName=~"pods.exec.create"
        AND protoPayload.response.status!="Failure"
      EOT

      label_extractors = {
        "principal" = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "resource"  = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "86400s"
  }

  documentation {
    content   = <<-EOT
      ## Pod Exec Session

      **Environment:** ${var.environment}
      **Severity:** Medium (Security audit)
      **Actor:** $${log.extracted_label.principal}
      **Target:** $${log.extracted_label.resource}

      Someone exec'd into a running pod. This should always be reviewed.
      In production this should be rare and always justified.
    EOT
    mime_type = "text/markdown"
  }
}

################################################################################
# CLOUD SQL ALERTS (ADDITIONAL)
# Extended monitoring for database health beyond the basic CPU/connections
################################################################################

# Alert: Cloud SQL disk usage high
# Running out of disk space will cause database failures
resource "google_monitoring_alert_policy" "cloudsql_disk" {
  display_name = "Cloud SQL High Disk Usage (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Disk usage > ${var.cloudsql_disk_threshold * 100}%"
    condition_threshold {
      filter          = "resource.type=\"cloudsql_database\" AND metric.type=\"cloudsql.googleapis.com/database/disk/utilization\""
      duration        = "300s"
      comparison      = "COMPARISON_GT"
      threshold_value = var.cloudsql_disk_threshold

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_MEAN"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "86400s"
  }

  documentation {
    content   = <<-EOT
      ## Cloud SQL Disk Usage Alert

      **Environment:** ${var.environment}
      **Threshold:** > ${var.cloudsql_disk_threshold * 100}% disk utilization

      ### Investigation Steps
      1. Check current disk usage in Cloud SQL console
      2. Review table sizes and identify large tables
      3. Consider enabling automatic storage increase
      4. Look for old data that can be archived or deleted
      5. Review and optimize indexes
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Cloud SQL replication lag (for HA instances)
# High replication lag can cause data inconsistency during failover
resource "google_monitoring_alert_policy" "cloudsql_replication_lag" {
  display_name = "Cloud SQL Replication Lag (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Replication lag > 30 seconds"
    condition_threshold {
      filter     = "resource.type=\"cloudsql_database\" AND metric.type=\"cloudsql.googleapis.com/database/postgresql/replication/replica_byte_lag\""
      duration   = "300s"
      comparison = "COMPARISON_GT"
      # 30 seconds worth of bytes at ~1MB/s = 30MB
      threshold_value = 31457280

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_MEAN"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "86400s"
  }

  documentation {
    content   = <<-EOT
      ## Cloud SQL Replication Lag Alert

      **Environment:** ${var.environment}
      **Threshold:** > 30 seconds replication lag

      ### Investigation Steps
      1. Check replica status in Cloud SQL console
      2. Review primary instance CPU and I/O metrics
      3. Look for long-running transactions on primary
      4. Consider scaling up replica instance if write load is high
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Cloud SQL connection exhaustion (stricter threshold)
# At 90% of max connections, service degradation is imminent
resource "google_monitoring_alert_policy" "cloudsql_connection_exhaustion" {
  display_name = "Cloud SQL Connection Exhaustion Warning (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Connections > 90% of max"
    condition_threshold {
      filter          = "resource.type=\"cloudsql_database\" AND metric.type=\"cloudsql.googleapis.com/database/postgresql/num_backends\""
      duration        = "180s"
      comparison      = "COMPARISON_GT"
      threshold_value = var.cloudsql_max_connections * 0.9

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_MEAN"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Cloud SQL Connection Exhaustion Warning

      **Environment:** ${var.environment}
      **Threshold:** > 90% of max connections (${var.cloudsql_max_connections})

      ### URGENT - Immediate Investigation Required

      1. Check active connections: Run `SELECT * FROM pg_stat_activity;`
      2. Identify connection sources by application
      3. Look for connection leaks in application code
      4. Consider implementing connection pooling (PgBouncer)
      5. If legitimate load, scale up Cloud SQL instance
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Cloud SQL slow queries
# Fires when Postgres logs more than N statements exceeding log_min_duration_statement
# (500 ms) in a 5-minute window. This catches N+1, missing-index, and unbounded-scan
# regressions before users report page slowness.
resource "google_monitoring_alert_policy" "cloudsql_slow_queries" {
  display_name = "Cloud SQL Slow Queries (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Slow queries > ${var.cloudsql_slow_query_threshold} in 5 min"
    condition_threshold {
      filter          = "resource.type=\"cloudsql_database\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.cloudsql_slow_queries.name}\""
      duration        = "0s"
      comparison      = "COMPARISON_GT"
      threshold_value = var.cloudsql_slow_query_threshold

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Cloud SQL Slow Query Alert

      **Environment:** ${var.environment}
      **Threshold:** > ${var.cloudsql_slow_query_threshold} slow queries in 5 minutes

      Postgres `log_min_duration_statement` is set to 500 ms. Sustained slow queries
      usually mean a missing index, an N+1 loop, or an unbounded scan reached production.

      ### Investigation Steps
      1. Filter Cloud SQL logs: `resource.type="cloudsql_database" AND textPayload=~"duration:"`
      2. Identify the repeated statement and the page/workflow that triggers it (check the application `uri` label on `slow query detected` logs)
      3. Use Cloud SQL Query Insights to find the top query plans and wait times
      4. Add or update an index, bound the result set, or batch the work — do not just raise the threshold
      5. Verify the fix with `make testbed` against production-like data volumes
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Cloud SQL lock waits
# Fires when Postgres logs statements waiting on locks, which often correlate with
# long transactions, advisory-lock contention, or schema-migration races.
resource "google_monitoring_alert_policy" "cloudsql_lock_waits" {
  display_name = "Cloud SQL Lock Waits (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Lock waits > ${var.cloudsql_lock_wait_threshold} in 5 min"
    condition_threshold {
      filter          = "resource.type=\"cloudsql_database\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.cloudsql_lock_waits.name}\""
      duration        = "0s"
      comparison      = "COMPARISON_GT"
      threshold_value = var.cloudsql_lock_wait_threshold

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Cloud SQL Lock Wait Alert

      **Environment:** ${var.environment}
      **Threshold:** > ${var.cloudsql_lock_wait_threshold} lock waits in 5 minutes

      Postgres `log_lock_waits` is enabled. Lock waits can block requests, slow rolling
      deploys, and signal long-running transactions or advisory-lock misuse.

      ### Investigation Steps
      1. Filter Cloud SQL logs: `resource.type="cloudsql_database" AND textPayload=~"still waiting for"`
      2. Run `SELECT * FROM pg_locks WHERE NOT granted;` and `SELECT * FROM pg_stat_activity WHERE state='active'` to find blockers
      3. Check for long-running migrations, uncommitted transactions, or loops holding locks
      4. Review recent deployments for new advisory-lock or migration-boot paths
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Cloud SQL high disk read IOPS
# Sustained high read IOPS on Cloud SQL usually means the working set no longer
# fits in cache, a query is doing an unbounded sequential scan, or the instance is
# undersized for the I/O load.
resource "google_monitoring_alert_policy" "cloudsql_disk_read_iops" {
  display_name = "Cloud SQL High Disk Read IOPS (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Disk read IOPS > ${var.cloudsql_disk_read_iops_threshold}/min"
    condition_threshold {
      filter          = "resource.type=\"cloudsql_database\" AND metric.type=\"cloudsql.googleapis.com/database/disk/read_ops_count\""
      duration        = "300s"
      comparison      = "COMPARISON_GT"
      threshold_value = var.cloudsql_disk_read_iops_threshold

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Cloud SQL High Disk Read IOPS Alert

      **Environment:** ${var.environment}
      **Threshold:** > ${var.cloudsql_disk_read_iops_threshold} disk read operations per minute for 5 minutes

      Cloud SQL disk read IOPS is elevated. This is often a symptom of missing
      indexes, unbounded scans, or a working set that no longer fits in memory.

      ### Investigation Steps
      1. Correlate with the Cloud SQL slow-query and lock-wait alerts
      2. Use Cloud SQL Query Insights to find the top statements by I/O wait
      3. Check `pg_stat_statements` for sequential scans and high shared_blks_read
      4. Add missing indexes, bound result sets, or scale the instance if IOPS are genuinely saturated
    EOT
    mime_type = "text/markdown"
  }
}

################################################################################
# TEMPORAL ALERTS
# Monitor Temporal workflow engine health and performance
################################################################################

# Alert: Temporal schedule-to-start latency
# High latency indicates workers can't keep up with task volume
resource "google_monitoring_alert_policy" "temporal_schedule_latency" {
  display_name = "Temporal Schedule-to-Start Latency (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Schedule-to-start latency > ${var.temporal_schedule_latency_threshold_ms}ms average"
    condition_monitoring_query_language {
      query    = <<-EOT
        fetch k8s_container
        | metric 'logging.googleapis.com/user/${google_logging_metric.temporal_schedule_latency.name}'
        | filter resource.namespace_name == 'temporal-system'
        | align delta(5m)
        | every 5m
        | group_by [], [avg_latency: percentile(value.temporal_schedule_latency_${var.environment}, 50)]
        | condition avg_latency > cast_units(${var.temporal_schedule_latency_threshold_ms}, "ms")
      EOT
      duration = "300s"

      trigger {
        count = 1
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Temporal Schedule-to-Start Latency Alert

      **Environment:** ${var.environment}
      **Threshold:** > ${var.temporal_schedule_latency_threshold_ms}ms average

      ### Investigation Steps
      1. Check Temporal worker pod count and health
      2. Review task queue metrics in Temporal UI
      3. Scale up worker replicas if needed
      4. Look for workflows creating excessive tasks
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Temporal workflow failures
# Use Temporal's terminal workflow-failure counter. Server ERROR logs are
# monitored separately by temporal_error_logs below.
resource "google_monitoring_alert_policy" "temporal_workflow_failures" {
  display_name = "Temporal Workflow Failures (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Terminal workflow failures > 5 in 5 min"
    condition_prometheus_query_language {
      query               = "sum(increase(temporal_workflow_failed{namespace=\"craftedsignal\", exported_namespace=\"default\"}[5m])) > 5"
      duration            = "0s"
      evaluation_interval = "30s"
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Temporal Workflow Failures Alert

      **Environment:** ${var.environment}
      **Threshold:** > 5 terminal workflow failures in 5 minutes

      ### Investigation Steps
      1. Inspect failed executions through Temporal visibility
      2. Review workflow failure details and stack traces
      3. Check whether failures share a workflow type
      4. Review recent application deployments
      5. Check external service dependencies
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Database migration startup failure.
# A pending migration is normal during rollout; only failed startup checks,
# migration execution, or post-migration validation should page operators.
resource "google_monitoring_alert_policy" "migration_failure" {
  display_name = "Database Migration Failure (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Migration drift/failure detected"
    condition_threshold {
      filter          = "resource.type=\"k8s_container\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.migration_failure.name}\" AND resource.labels.namespace_name=\"craftedsignal\""
      duration        = "0s"
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Database Migration Failure Alert

      **Environment:** ${var.environment}

      A startup database connectivity check, migration, or post-migration
      validation failed. A log saying migrations are pending is normal during
      rollout and does not trigger this alert.

      ### Investigation Steps
      1. Check worker/app startup logs for the exact failed operation and error
      2. Check database connectivity and compare `bun_migrations` with the embedded migrations
      3. Repair the underlying error, then confirm startup validation succeeds
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Threat feed sync failure
# The sync workflow failed entirely (download/decrypt/upsert).
resource "google_monitoring_alert_policy" "threat_feed_sync_failure" {
  display_name = "Threat Feed Sync Failure (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Threat feed sync failed"
    condition_threshold {
      filter          = "resource.type=\"k8s_container\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.threat_feed_sync_failure.name}\" AND resource.labels.namespace_name=\"craftedsignal\""
      duration        = "0s"
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Threat Feed Sync Failure Alert

      **Environment:** ${var.environment}

      The threat-feed sync workflow failed. This may be a GitHub API issue,
      a bundle decryption problem, or the bulk upsert timing out.

      ### Investigation Steps
      1. Check worker logs for the specific error
      2. Look for `threat feed upsert timed out` — if present, the insert batch/timeout work needs more tuning
      3. Verify GitHub Releases are reachable and the public key is correct
      4. Check Temporal UI for the `ThreatFeedSyncWorkflow` / `scheduled-threat-feed-sync-*` runs
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Threat feed bulk upsert timeout
# The truncate-and-reload transaction exceeded its deadline.
resource "google_monitoring_alert_policy" "threat_feed_upsert_timeout" {
  display_name = "Threat Feed Upsert Timeout (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Threat feed upsert timed out"
    condition_threshold {
      filter          = "resource.type=\"k8s_container\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.threat_feed_upsert_timeout.name}\" AND resource.labels.namespace_name=\"craftedsignal\""
      duration        = "0s"
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Threat Feed Upsert Timeout Alert

      **Environment:** ${var.environment}

      `UpsertBriefs` hit its transaction deadline while inserting the threat
      feed bundle. This is the failure mode that caused the sync to retry and
      eventually appear stuck.

      ### Investigation Steps
      1. Check the brief/rule/IOC/TTP/CVE counts in the timeout log
      2. Look for lock contention from relevance scoring or TRS workflows
      3. Consider the next optimization: Postgres COPY or chunked transactions
      4. Verify the timeout/batch changes in `pkg/storage/repositories/threat_feed_repository.go` are deployed
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Temporal task queue backlog
# Large backlog indicates workers can't keep up with load
resource "google_monitoring_alert_policy" "temporal_task_backlog" {
  display_name = "Temporal Task Queue Backlog (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Task queue backlog > ${var.temporal_task_backlog_threshold} pending tasks"
    condition_monitoring_query_language {
      query    = <<-EOT
        fetch k8s_container
        | metric 'logging.googleapis.com/user/${google_logging_metric.temporal_task_backlog.name}'
        | filter resource.namespace_name == 'temporal-system'
        | align delta(1m)
        | every 1m
        | group_by [], [backlog: sum(value.temporal_task_backlog_${var.environment})]
        | condition backlog > ${var.temporal_task_backlog_threshold}
      EOT
      duration = "300s"

      trigger {
        count = 1
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Temporal Task Queue Backlog Alert

      **Environment:** ${var.environment}
      **Threshold:** > ${var.temporal_task_backlog_threshold} pending tasks

      ### Investigation Steps
      1. Review task queue metrics in Temporal UI
      2. Scale up worker replicas: `kubectl scale deployment temporal-worker -n temporal-system --replicas=N`
      3. Look for stuck or slow-running workflows
      4. Review task processing time for optimization opportunities
    EOT
    mime_type = "text/markdown"
  }
}

################################################################################
# ERROR LOG ALERTS
# Send error logs to Slack for immediate visibility
################################################################################

# Alert: Application error output that bypasses structured logging
# The app's structured warnings and errors already reach Slack through error
# reporting, with their attributes and surrounding log lines, so alerting on
# them here too posted every error twice. This covers
# what error reporting can't see: panics, runtime crashes and other unstructured
# stderr output from the app containers.
resource "google_monitoring_alert_policy" "app_error_logs" {
  display_name = "Application Error Output (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Unstructured error output from an app container"
    condition_matched_log {
      filter = <<-EOT
        resource.type="k8s_container"
        AND resource.labels.namespace_name="craftedsignal"
        AND resource.labels.container_name=("craftedsignal" OR "craftedsignal-worker")
        AND severity>=ERROR
        AND NOT jsonPayload.msg:*
        AND NOT textPayload=~"already exists, skipping"
      EOT

      label_extractors = {
        "output"    = "EXTRACT(textPayload)"
        "container" = "EXTRACT(resource.labels.container_name)"
        "pod"       = "EXTRACT(resource.labels.pod_name)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Application Error Output

      **Environment:** ${var.environment}
      **Container:** $${log.extracted_label.container} ($${log.extracted_label.pod})
      **Output:** $${log.extracted_label.output}

      An app container wrote unstructured output at error severity, usually a
      panic or runtime crash. Read the full stack in the container's logs around
      this time. Structured errors arrive separately through error reporting.
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Temporal warning/error logs
resource "google_monitoring_alert_policy" "temporal_error_logs" {
  display_name = "Temporal Warning/Error Logs (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Temporal errors sustained for 5 minutes"
    condition_threshold {
      filter          = "resource.type=\"k8s_container\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.temporal_error_logs.name}\""
      duration        = "300s"
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## Temporal Warning/Error Log

      **Environment:** ${var.environment}
      **Severity:** $${log.extracted_label.severity}
      **Container:** $${log.extracted_label.container} ($${log.extracted_label.pod})
      **Message:** $${log.extracted_label.msg}
      **Error:** $${log.extracted_label.error}

      This alert opens only when Temporal error logs persist across five
      consecutive minutes. Individual startup errors remain available in
      Cloud Logging but do not page on their own.
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: K8s cluster-level warning/error events
# Catches system-level issues: failed mounts, network errors, kubelet problems, etc.
resource "google_monitoring_alert_policy" "k8s_cluster_warnings" {
  display_name = "K8s Cluster Warning Events (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Cluster warning event"
    condition_matched_log {
      filter = <<-EOT
        resource.type="k8s_cluster"
        AND log_id("events")
        AND jsonPayload.type="Warning"
        AND jsonPayload.reason!="FailedScheduling"
        AND jsonPayload.reason!="Unhealthy"
        AND jsonPayload.reason!="BackOff"
        AND jsonPayload.reason!="FailedGetPodsMetric"
        AND jsonPayload.reason!="FailedGetResourceMetric"
        AND jsonPayload.reason!="FailedDaemonPod"
        AND NOT (
          jsonPayload.reason="FailedToCreateNodeGroup"
          AND jsonPayload.message:"CLUSTER_ALREADY_HAS_OPERATION"
        )
        AND NOT (
          jsonPayload.reason="FailedCreate"
          AND jsonPayload.involvedObject.kind="DaemonSet"
          AND jsonPayload.involvedObject.namespace="kube-system"
          AND jsonPayload.message:"Operation cannot be fulfilled on resourcequotas"
          AND jsonPayload.message:"the object has been modified"
        )
      EOT

      label_extractors = {
        "reason"    = "EXTRACT(jsonPayload.reason)"
        "message"   = "EXTRACT(jsonPayload.message)"
        "object"    = "EXTRACT(jsonPayload.involvedObject.name)"
        "namespace" = "EXTRACT(jsonPayload.involvedObject.namespace)"
        "kind"      = "EXTRACT(jsonPayload.involvedObject.kind)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## K8s Cluster Warning Event

      **Environment:** ${var.environment}
      **Reason:** $${log.extracted_label.reason}
      **Object:** $${log.extracted_label.kind}/$${log.extracted_label.object} in $${log.extracted_label.namespace}
      **Message:** $${log.extracted_label.message}
    EOT
    mime_type = "text/markdown"
  }
}

################################################################################
# SECURITY ALERTS (LOG-BASED)
# Monitor for security-relevant events in audit logs
################################################################################

# Alert: IAM policy changes
# Any IAM modification should be reviewed for unauthorized access. Google's
# system identities (service-agent-manager@system.gserviceaccount.com granting
# service agents their roles) are left out: those grants aren't ours to review.
# Note: google_logging_metric.iam_changes still exists for CIS benchmark compliance
resource "google_monitoring_alert_policy" "iam_changes" {
  display_name = "IAM Policy Changes (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "IAM policy modification detected"
    condition_matched_log {
      filter = <<-EOT
        protoPayload.@type="type.googleapis.com/google.cloud.audit.AuditLog"
        AND (
          protoPayload.methodName="SetIamPolicy"
          OR protoPayload.methodName="SetIAMPolicy"
          OR protoPayload.methodName=~"SetIamPolicy$"
          OR protoPayload.methodName=~"SetIAMPolicy$"
        )
        AND NOT protoPayload.authenticationInfo.principalEmail=~"@system[.]gserviceaccount[.]com$"
      EOT

      label_extractors = {
        "actor"    = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "method"   = "EXTRACT(protoPayload.methodName)"
        "resource" = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "86400s" # 24 hours - security alerts need human review

    notification_rate_limit {
      period = "300s"
    }
  }

  documentation {
    content   = <<-EOT
      ## IAM Policy Change Alert

      **Environment:** ${var.environment}
      **Severity:** High (Security)

      **Actor:** $${log.extracted_label.actor}
      **Method:** $${log.extracted_label.method}
      **Resource:** $${log.extracted_label.resource}

      ### Investigation Steps
      1. Verify the actor and change were authorized
      2. If unauthorized, investigate potential compromise
      3. Consider reverting unauthorized changes immediately
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Firewall rule changes
# Network security changes should be audited
# Note: google_logging_metric.firewall_changes still exists for CIS benchmark compliance
resource "google_monitoring_alert_policy" "firewall_changes" {
  display_name = "Firewall Rule Changes (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Firewall rule modification detected"
    condition_matched_log {
      filter = <<-EOT
        resource.type="gce_firewall_rule"
        AND (
          protoPayload.methodName:"compute.firewalls.patch"
          OR protoPayload.methodName:"compute.firewalls.insert"
          OR protoPayload.methodName:"compute.firewalls.delete"
        )
      EOT

      label_extractors = {
        "actor"    = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "method"   = "EXTRACT(protoPayload.methodName)"
        "resource" = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "86400s" # 24 hours - security alerts need human review

    notification_rate_limit {
      period = "300s"
    }
  }

  documentation {
    content   = <<-EOT
      ## Firewall Rule Change Alert

      **Environment:** ${var.environment}
      **Severity:** High (Security)

      **Actor:** $${log.extracted_label.actor}
      **Method:** $${log.extracted_label.method}
      **Resource:** $${log.extracted_label.resource}

      ### Investigation Steps
      1. Verify the change was authorized
      2. Check if any new ports were exposed to the internet
      3. Revert unauthorized changes immediately
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Audit configuration changes
# CIS 2.1 - Changes to audit logging configuration should be reviewed
# Note: google_logging_metric.audit_config_changes still exists for CIS benchmark compliance
resource "google_monitoring_alert_policy" "audit_config_changes" {
  display_name = "Audit Config Changes (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Audit configuration modification detected"
    condition_matched_log {
      filter = "protoPayload.methodName=\"SetIamPolicy\" AND protoPayload.serviceData.policyDelta.auditConfigDeltas:*"

      label_extractors = {
        "actor"    = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "method"   = "EXTRACT(protoPayload.methodName)"
        "resource" = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "86400s"

    notification_rate_limit {
      period = "300s"
    }
  }

  documentation {
    content   = <<-EOT
      ## Audit Configuration Change Alert

      **Environment:** ${var.environment}
      **Severity:** High (Security)

      **Actor:** $${log.extracted_label.actor}
      **Method:** $${log.extracted_label.method}
      **Resource:** $${log.extracted_label.resource}

      ### Investigation Steps
      1. Verify the change was authorized
      2. Ensure audit logging is still comprehensive
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Project ownership changes
# CIS 2.4 - Project owner changes should be closely monitored
# Note: google_logging_metric.project_ownership_changes still exists for CIS benchmark compliance
resource "google_monitoring_alert_policy" "project_ownership_changes" {
  display_name = "Project Ownership Changes (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Project ownership modification detected"
    condition_matched_log {
      filter = <<-EOT
        (protoPayload.serviceName="cloudresourcemanager.googleapis.com")
        AND (
          ProjectOwnership OR projectOwnerInvitee
          OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="REMOVE" AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")
          OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD" AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")
        )
      EOT

      label_extractors = {
        "actor"    = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "method"   = "EXTRACT(protoPayload.methodName)"
        "resource" = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "86400s"

    notification_rate_limit {
      period = "300s"
    }
  }

  documentation {
    content   = <<-EOT
      ## Project Ownership Change Alert

      **Environment:** ${var.environment}
      **Severity:** Critical (Security)

      **Actor:** $${log.extracted_label.actor}
      **Method:** $${log.extracted_label.method}
      **Resource:** $${log.extracted_label.resource}

      ### Investigation Steps
      1. Verify the change was authorized by an existing owner
      2. If unauthorized, revoke access immediately
      3. Review audit logs for other suspicious activity by the actor
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Custom role changes
# CIS 2.6 - Custom IAM role modifications should be audited
# Note: google_logging_metric.custom_role_changes still exists for CIS benchmark compliance
resource "google_monitoring_alert_policy" "custom_role_changes" {
  display_name = "Custom Role Changes (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Custom IAM role modification detected"
    condition_matched_log {
      filter = <<-EOT
        resource.type="iam_role"
        AND (
          protoPayload.methodName="google.iam.admin.v1.CreateRole"
          OR protoPayload.methodName="google.iam.admin.v1.DeleteRole"
          OR protoPayload.methodName="google.iam.admin.v1.UpdateRole"
        )
      EOT

      label_extractors = {
        "actor"    = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "method"   = "EXTRACT(protoPayload.methodName)"
        "resource" = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "86400s"

    notification_rate_limit {
      period = "300s"
    }
  }

  documentation {
    content   = <<-EOT
      ## Custom Role Change Alert

      **Environment:** ${var.environment}
      **Severity:** High (Security)

      **Actor:** $${log.extracted_label.actor}
      **Method:** $${log.extracted_label.method}
      **Resource:** $${log.extracted_label.resource}

      ### Investigation Steps
      1. Review the permissions included in the role
      2. Verify the change was authorized
      3. Check for overly permissive roles
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: VPC network changes
# CIS 2.9 - Network changes can expose infrastructure
# Note: google_logging_metric.vpc_network_changes still exists for CIS benchmark compliance
resource "google_monitoring_alert_policy" "vpc_network_changes" {
  display_name = "VPC Network Changes (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "VPC network modification detected"
    condition_matched_log {
      filter = <<-EOT
        resource.type="gce_network"
        AND (
          protoPayload.methodName:"compute.networks.insert"
          OR protoPayload.methodName:"compute.networks.patch"
          OR protoPayload.methodName:"compute.networks.delete"
          OR protoPayload.methodName:"compute.networks.removePeering"
          OR protoPayload.methodName:"compute.networks.addPeering"
        )
      EOT

      label_extractors = {
        "actor"    = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "method"   = "EXTRACT(protoPayload.methodName)"
        "resource" = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "86400s"

    notification_rate_limit {
      period = "300s"
    }
  }

  documentation {
    content   = <<-EOT
      ## VPC Network Change Alert

      **Environment:** ${var.environment}
      **Severity:** High (Security)

      **Actor:** $${log.extracted_label.actor}
      **Method:** $${log.extracted_label.method}
      **Resource:** $${log.extracted_label.resource}

      ### Investigation Steps
      1. Check for new peering connections to unknown networks
      2. Verify the change was authorized and matches Terraform state
      3. Review network topology for unintended exposure
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: VPC route changes
# CIS 2.8 - Route changes can redirect traffic
# Note: google_logging_metric.vpc_route_changes still exists for CIS benchmark compliance
resource "google_monitoring_alert_policy" "vpc_route_changes" {
  display_name = "VPC Route Changes (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "VPC route modification detected"
    condition_matched_log {
      filter = <<-EOT
        resource.type="gce_route"
        AND (
          protoPayload.methodName:"compute.routes.delete"
          OR protoPayload.methodName:"compute.routes.insert"
        )
      EOT

      label_extractors = {
        "actor"    = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "method"   = "EXTRACT(protoPayload.methodName)"
        "resource" = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "86400s"

    notification_rate_limit {
      period = "300s"
    }
  }

  documentation {
    content   = <<-EOT
      ## VPC Route Change Alert

      **Environment:** ${var.environment}
      **Severity:** High (Security)

      **Actor:** $${log.extracted_label.actor}
      **Method:** $${log.extracted_label.method}
      **Resource:** $${log.extracted_label.resource}

      ### Investigation Steps
      1. Verify the route change was authorized
      2. Check for routes that redirect traffic to unexpected destinations
      3. Ensure the change matches Terraform state
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Cloud SQL configuration changes
# CIS 2.11 - SQL config changes may weaken security posture
# Note: google_logging_metric.sql_config_changes still exists for CIS benchmark compliance
resource "google_monitoring_alert_policy" "sql_config_changes" {
  display_name = "Cloud SQL Config Changes (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Cloud SQL configuration modification detected"
    condition_matched_log {
      filter = "protoPayload.methodName=\"cloudsql.instances.update\""

      label_extractors = {
        "actor"    = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "method"   = "EXTRACT(protoPayload.methodName)"
        "resource" = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "86400s"

    notification_rate_limit {
      period = "300s"
    }
  }

  documentation {
    content   = <<-EOT
      ## Cloud SQL Configuration Change Alert

      **Environment:** ${var.environment}
      **Severity:** High (Security)

      **Actor:** $${log.extracted_label.actor}
      **Method:** $${log.extracted_label.method}
      **Resource:** $${log.extracted_label.resource}

      ### Investigation Steps
      1. Check if SSL, backup, or network settings were weakened
      2. Verify the change was authorized and matches Terraform state
      3. Review database flags for security-relevant changes
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Bucket IAM permission changes
# CIS 2.10 - Storage permission changes may expose sensitive data
# Note: google_logging_metric.bucket_permission_changes still exists for CIS benchmark compliance
resource "google_monitoring_alert_policy" "bucket_permission_changes" {
  display_name = "Bucket Permission Changes (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Bucket IAM permission modification detected"
    condition_matched_log {
      filter = "resource.type=\"gcs_bucket\" AND protoPayload.methodName=\"storage.setIamPermissions\""

      label_extractors = {
        "actor"    = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "method"   = "EXTRACT(protoPayload.methodName)"
        "resource" = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "86400s"

    notification_rate_limit {
      period = "300s"
    }
  }

  documentation {
    content   = <<-EOT
      ## Bucket Permission Change Alert

      **Environment:** ${var.environment}
      **Severity:** High (Security)

      **Actor:** $${log.extracted_label.actor}
      **Method:** $${log.extracted_label.method}
      **Resource:** $${log.extracted_label.resource}

      ### Investigation Steps
      1. Check if public access was granted (allUsers, allAuthenticatedUsers)
      2. Verify the change was authorized
      3. Review bucket contents for sensitive data exposure risk
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Compute Engine configuration changes
# CIS 2.12 - Compute instance changes should be audited
# Note: google_logging_metric.compute_config_changes still exists for CIS benchmark compliance
resource "google_monitoring_alert_policy" "compute_config_changes" {
  display_name = "Compute Engine Config Changes (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Compute Engine configuration modification detected"
    condition_matched_log {
      filter = <<-EOT
        resource.type="gce_instance"
        AND (
          protoPayload.methodName:"compute.instances.insert"
          OR protoPayload.methodName:"compute.instances.delete"
          OR protoPayload.methodName:"compute.instances.setMachineType"
          OR protoPayload.methodName:"compute.instances.start"
          OR protoPayload.methodName:"compute.instances.stop"
        )
        AND NOT protoPayload.authenticationInfo.principalEmail=~"container-engine-robot"
        AND NOT (
          protoPayload.methodName="v1.compute.instances.insert"
          AND protoPayload.authenticationInfo.principalEmail="cloud-kubernetes-cluster-server@system.gserviceaccount.com"
          AND protoPayload.metadata.isKubernetesControlPlaneVM="true"
          AND protoPayload.metadata.parentResource.parentResourceType="gke_cluster"
        )
      EOT

      label_extractors = {
        "actor"    = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "method"   = "EXTRACT(protoPayload.methodName)"
        "resource" = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "86400s"

    notification_rate_limit {
      period = "300s"
    }
  }

  documentation {
    content   = <<-EOT
      ## Compute Engine Configuration Change Alert

      **Environment:** ${var.environment}
      **Severity:** Medium (Security)

      **Actor:** $${log.extracted_label.actor}
      **Method:** $${log.extracted_label.method}
      **Resource:** $${log.extracted_label.resource}

      ### Investigation Steps
      1. Verify the change was authorized
      2. Check if the change matches Terraform state
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Authentication failure spike
# Spike in auth failures may indicate brute force attack
resource "google_monitoring_alert_policy" "auth_failure_spike" {
  display_name = "Authentication Failure Spike (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Auth failures > ${var.auth_failure_threshold} in 5 min"
    condition_threshold {
      filter          = "resource.type=\"k8s_container\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.auth_failures.name}\""
      duration        = "0s"
      comparison      = "COMPARISON_GT"
      threshold_value = var.auth_failure_threshold

      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_SUM"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "3600s"
  }

  documentation {
    content   = <<-EOT
      ## Authentication Failure Spike Alert

      **Environment:** ${var.environment}
      **Threshold:** > ${var.auth_failure_threshold} failures in 5 minutes

      ### Investigation Steps
      1. Check application logs for auth failure details
      2. Identify source IPs of failed attempts
      3. Look for patterns indicating brute force attack
      4. Consider implementing rate limiting if not present
      5. Review if legitimate users are having issues
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: structured application warning burst. Cloud Armor-denied requests
# remain visible in logs and metrics, but blocked probes do not page.
resource "google_monitoring_alert_policy" "warning_burst" {
  display_name = "Application Warning Burst (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Application warnings > ${var.warning_burst_threshold} in 5 min for 10 min"
    condition_threshold {
      filter          = "resource.type=\"k8s_container\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.warning_burst.name}\""
      duration        = "600s"
      comparison      = "COMPARISON_GT"
      threshold_value = var.warning_burst_threshold

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "3600s"
  }

  documentation {
    content   = <<-EOT
      ## Application Warning Burst

      Structured application warnings exceeded ${var.warning_burst_threshold} per five-minute window for at least ten minutes.

      Threat Bot content rejections, editorial holds, and optional enrichment no-ops remain in Cloud Logging and do not page. Feed freshness and publishing failures have dedicated alerts.

      1. Group recent logs by message, component, and request context.
      2. Investigate database or dependency warnings for a sustained application issue.
      3. Review Cloud Armor denials separately in logs and metrics; denied probes do not trigger this alert.
    EOT
    mime_type = "text/markdown"
  }
}

################################################################################
# GKE UPGRADE & MAINTENANCE ALERTS
# Notify when GKE publishes upgrade/security notifications to Pub/Sub
################################################################################

# Alert: GKE security bulletin received. Routine UpgradeAvailableEvent and
# UpgradeEvent payloads remain retained for review without paging Slack.
resource "google_monitoring_alert_policy" "gke_upgrade_notification" {
  count        = var.gke_notification_subscription_name != "" ? 1 : 0
  display_name = "GKE Security Bulletin (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "GKE published a security bulletin"
    condition_matched_log {
      filter = <<-EOT
        resource.type="gke_cluster"
        AND log_id("container.googleapis.com/notifications")
        AND jsonPayload."@type"="type.googleapis.com/google.container.v1beta1.SecurityBulletinEvent"
      EOT
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "3600s"
    }
    auto_close = "86400s" # 24h — requires human review
  }

  documentation {
    content   = <<-EOT
      ## GKE security bulletin

      **Environment:** ${var.environment}

      GKE has published a security bulletin affecting a cluster. Routine
      upgrade availability and lifecycle notices are retained without paging.

      ### Investigation Steps
      1. Pull the retained payload without acknowledging it: `gcloud pubsub subscriptions pull ${var.gke_notification_subscription_name} --project=${var.project_id} --limit=10 --format=json`
      2. Record the event type, resource, versions, operation, and published timestamp in the incident.
      3. Check cluster version: `gcloud container clusters describe craftedsignal-${var.environment} --region <region> --format="value(currentMasterVersion)"`
      4. Review https://cloud.google.com/anthos/clusters/docs/security-bulletins
      5. After review is recorded, acknowledge the message using its `ackId`.

      Full procedure: [GKE notification review runbook](https://github.com/CraftedSignal/infrastructure/blob/main/docs/operations.md#cluster-notifications).
    EOT
    mime_type = "text/markdown"
  }
}

################################################################################
# EGRESS DNS MONITORING
# Alert when pods query domains outside the known allowlist
################################################################################

# Alert: Unexpected app egress (possible exfiltration / C2)
# Fires when an app-namespace workload (craftedsignal/temporal-system) opens a
# connection to a genuinely-external destination. The Threat Bot scraper namespace (`ti-bot`)
# is intentionally excluded; see the egress_unknown_workloads metric in main.tf.
resource "google_monitoring_alert_policy" "unknown_egress_domain" {
  display_name = "Unexpected App Egress (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  depends_on = [time_sleep.egress_metric_propagation]

  conditions {
    display_name = "Unexpected external egress from app workloads"
    condition_threshold {
      filter          = "resource.type=\"gce_subnetwork\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.egress_unknown_workloads.name}\""
      duration        = "0s"
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        # Normal volume is ~0 (app workloads should not reach the public
        # internet), so any sustained non-zero value is the signal. Single
        # series; a real incident persists until reviewed.
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "86400s"
  }

  documentation {
    content   = <<-EOT
      ## Unexpected App Egress

      **Environment:** ${var.environment}
      **Severity:** High (Security: possible exfiltration / C2)

      A workload in the `craftedsignal` or `temporal-system` namespace opened a
      connection to a public destination that is not Google/GCP infrastructure.
      These namespaces should only reach internal services, Cloud SQL and Google
      APIs, so external egress is unexpected. The Threat Bot scraper namespace (`ti-bot`) is
      intentionally excluded (reaching arbitrary threat-intel feeds is its job).

      ### Investigation Steps
      1. Identify the source workload and destination:
         `gcloud logging read 'log_id("compute.googleapis.com/vpc_flows") AND jsonPayload.reporter="SRC" AND jsonPayload.src_gke_details.pod.pod_namespace=("craftedsignal" OR "temporal-system")' --freshness=1h --format='value(jsonPayload.src_gke_details.pod.workload.workload_name, jsonPayload.connection.dest_ip)'`
      2. Determine if the destination is a newly-onboarded legitimate dependency (SIEM, OIDC, webhook) or unexpected.
      3. If legitimate: add its IP range to the metric exclusion in the monitoring module (egress_unknown_workloads filter).
      4. If unexpected: treat as possible compromise — isolate the workload and investigate its image.
    EOT
    mime_type = "text/markdown"
  }
}

################################################################################
# TI-BOT ALERTS
# Monitor the threat intelligence bot for availability and errors
################################################################################

# Alert: Threat Bot pod not running
# Uses metric-absence detection to catch when Threat Bot has no running containers.
# This catches spot node evictions, crashes without restart, and silent deaths.
resource "google_monitoring_alert_policy" "ti_bot_unavailable" {
  display_name = "TI-Bot Unavailable (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "ti-bot container uptime absent for 10 min"
    condition_absent {
      filter   = "resource.type=\"k8s_container\" AND metric.type=\"kubernetes.io/container/uptime\" AND resource.labels.namespace_name=\"ti-bot\" AND resource.labels.container_name=\"ti-bot\""
      duration = "600s"

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_MEAN"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "3600s"
  }

  documentation {
    content   = <<-EOT
      ## Threat Bot Unavailable

      **Environment:** ${var.environment}
      **Severity:** High

      The Threat Bot collector has no running pods. This means
      threat briefs are not being generated. Common causes on Spot nodes:
      - Node preemption without successful reschedule
      - OOM kill or application crash
      - PVC mount failure after node migration

      ### Investigation Steps
      1. Check pod status: `kubectl get pods -n ti-bot`
      2. Check events: `kubectl get events -n ti-bot --sort-by='.lastTimestamp'`
      3. Check previous logs: `kubectl logs -n ti-bot -l app.kubernetes.io/name=ti-bot --previous`
      4. Verify PVC is bound: `kubectl get pvc -n ti-bot`
      5. Force reschedule if needed: `kubectl rollout restart deployment/ti-bot -n ti-bot`
    EOT
    mime_type = "text/markdown"
  }
}

locals {
  # Threat Bot messages that have a dedicated policy below, with its own runbook.
  ti_bot_publisher_failure_msgs = "(auto-publish failed|auto-publish updated brief failed|auto-publish assembled merged brief failed|roundup auto-publish failed|campaign auto-publish failed|bundle flush failed|daily digest publish failed|weekly digest publish failed|catch-up daily digest failed|catch-up weekly digest failed|public markdown emission failed|stix bundle publish failed|failed re-publish correlated brief)"
  ti_bot_feed_stale_msgs        = "^(public feed stale|public feed freshness check failed)$"
  # Slack omits notifications above 3,000 characters. Preserve the useful
  # prefix without copying arbitrary upstream HTML/model output into alerts.
  ti_bot_error_label_extractor = "REGEXP_EXTRACT(jsonPayload.error, \"(?s)^(.{0,1000})\")"
}

# Alert: Threat Bot errors (log-based)
# Fires on each Threat Bot error that has no dedicated policy, with the message
# and error in the notification.
resource "google_monitoring_alert_policy" "ti_bot_errors" {
  display_name = "TI-Bot Errors (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "ti-bot error log"
    condition_matched_log {
      filter = <<-EOT
        resource.type="k8s_container"
        AND resource.labels.namespace_name="ti-bot"
        AND resource.labels.container_name="ti-bot"
        AND (severity>=ERROR OR jsonPayload.level="ERROR")
        AND NOT (${local.ti_bot_content_decisions_filter})
        AND NOT jsonPayload.msg=~"${local.ti_bot_publisher_failure_msgs}"
        AND NOT jsonPayload.msg=~"${local.ti_bot_feed_stale_msgs}"
        AND NOT (
          jsonPayload.msg="scraper error"
          AND (
            jsonPayload.error=~"http error: (403 Forbidden|429 Too Many Requests|5(00|02|03|04|21|22|23|24))"
            OR jsonPayload.error=~"Failed to detect feed type"
          )
        )
      EOT

      label_extractors = {
        "message"     = "EXTRACT(jsonPayload.msg)"
        "source"      = "EXTRACT(jsonPayload.source)"
        "error_class" = "EXTRACT(jsonPayload.error_class)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "900s"
    }
    auto_close = "3600s"
  }

  documentation {
    content   = <<-EOT
      ## Threat Bot Error

      **Environment:** ${var.environment}
      **Message:** $${log.extracted_label.message}
      **Source:** $${log.extracted_label.source}
      **Failure class:** $${log.extracted_label.error_class}

      Open the matched Cloud Logging entries for the full `error` and item details.
      Repeated errors share an incident by message, source, and failure class;
      per-item model evidence and retry URLs do not create separate incidents.

      Common causes:
      - Missing or invalid source credentials (for example abuse.ch or Brave Search)
      - LLM endpoint (Vertex AI) connectivity issues
      - Invalid or retired LLM model configuration
      - GitHub App authentication failures
      - Source feed changes or outages
      - Database corruption

      ### Investigation Steps
      1. Check logs: `kubectl logs -n ti-bot -l app.kubernetes.io/name=ti-bot --tail=100`
      2. Inspect source and GitHub secret key names/sizes only:
         `kubectl describe secret -n ti-bot ti-bot-secrets`
         `kubectl describe secret -n ti-bot ti-bot-github-token`
         Never print or decode secret values during routine investigation.
      3. For `abuse.ch Auth-Key is required`, ensure `ti-bot-secrets` contains a non-empty `abusech-auth-key` issued at https://auth.abuse.ch/.
      4. For Brave authentication failures, ensure `ti-bot-secrets` contains a non-empty `brave-search-api-key` issued by the Brave Search API dashboard.
      5. After adding or rotating either source credential, reload the environment and wait for readiness:
         `kubectl rollout restart deployment/ti-bot -n ti-bot`
         `kubectl rollout status deployment/ti-bot -n ti-bot --timeout=12m`
      6. For LLM errors, check Vertex AI status and the configured model in GCP Console.
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: Threat Bot no new briefs published in 24h
# Fires when no "bundle flushed" log entry is seen for 24h, indicating
# the pipeline is not producing actionable threat intelligence.
resource "google_monitoring_alert_policy" "ti_bot_no_briefs" {
  display_name = "TI-Bot No New Briefs in 24h (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "No bundle flush log in 24h"
    condition_absent {
      filter   = "resource.type=\"k8s_container\" AND resource.labels.namespace_name=\"ti-bot\" AND resource.labels.container_name=\"ti-bot\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.ti_bot_bundle_flush.name}\""
      duration = "84600s"

      aggregations {
        alignment_period     = "3600s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "86400s"
  }

  documentation {
    content   = <<-EOT
      ## Threat Bot No New Briefs in 24h

      **Environment:** ${var.environment}
      **Severity:** High

      Threat Bot has not published any new threat briefs in the last 24 hours.
      This may indicate:
      - All sources returning stale/duplicate content
      - Quality gate rejecting everything
      - LLM failures during brief assembly
      - Publisher/encryption issues preventing bundle flush

      ### Investigation Steps
      1. Check pod is running: `kubectl get pods -n ti-bot`
      2. Check recent logs: `kubectl logs -n ti-bot -l app.kubernetes.io/name=ti-bot --tail=200`
      3. Look for errors: `kubectl logs -n ti-bot -l app.kubernetes.io/name=ti-bot | grep -i error | tail -20`
      4. Check draft counts through approved private operator access: the retained legacy image uses `ti-bot drafts list`; the canonical image uses `threat-bot drafts list`. Release CI has no pod-exec permission.
      5. Treat republishing as an owner-approved recovery action. Follow the Threat Bot release/storage runbook and inspect the deployed command help and expected publication effects before running it.
    EOT
    mime_type = "text/markdown"
  }
}

# Alert only on first-party images that Binary Authorization would reject.
# Third-party Temporal/proxy images are intentionally excluded until their
# mirror/scan/attestation path is complete; including them now would turn the
# staged rollout into a permanent noisy alert.
resource "google_monitoring_alert_policy" "binary_authorization_first_party_dry_run" {
  display_name = "Binary Authorization First-Party Dry-Run Violation (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Unattested first-party image admitted in dry-run mode"
    condition_matched_log {
      filter = <<-EOT
        resource.type="k8s_cluster"
        AND labels."imagepolicywebhook.image-policy.k8s.io/dry-run"="true"
        AND (
          protoPayload.request.spec.containers.image:"europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/"
          OR protoPayload.request.spec.initContainers.image:"europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/"
          OR protoPayload.request.spec.ephemeralContainers.image:"europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/"
        )
      EOT

      label_extractors = {
        "resource" = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "21600s"
    }
    auto_close = "3600s"
  }

  documentation {
    content = <<-EOT
      ## Binary Authorization first-party violation

      A CraftedSignal image was admitted only because the project policy is in
      dry-run mode. Do not switch the project policy to blocking until this
      path is clean.

      1. Resolve the pod and immutable image digest from `$${log.extracted_label.resource}`.
      2. Confirm the digest was scanned and approved.
      3. Verify an occurrence exists for the `craftedsignal-prod-build` attestor.
      4. Roll forward with an attested digest; do not add a broad exemption.
    EOT

    mime_type = "text/markdown"
  }
}

################################################################################
# OBSERVABILITY ALERTS — wired to the OpenTelemetry / GMP signals already
# emitted by the platform binary. These complement the dashboard in
# dashboards.tf so on-call gets paged, not just a chart.
################################################################################

# HTTP latency / 5xx alerts already covered by `error_rate_5xx` (log-based)
# in this same file; OpenTelemetry HTTP histograms aren't exported as
# Prometheus metrics by the platform yet, so a metric-based latency alert
# would fire on a missing time series. Revisit once we wire promhttp
# instrumentation through the gorilla/chi routes.

# Cloud SQL Auth Proxy in temporal-system — fails ⇒ Temporal loses DB.
resource "google_monitoring_alert_policy" "cloudsql_proxy_unhealthy" {
  display_name = "CloudSQL proxy unhealthy (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "all cloudsql-proxy containers absent for 5m"
    condition_absent {
      filter   = "metric.type=\"kubernetes.io/container/uptime\" AND resource.type=\"k8s_container\" AND resource.labels.namespace_name=\"temporal-system\" AND resource.labels.container_name=\"cloud-sql-proxy\""
      duration = "300s"

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_MEAN"
        cross_series_reducer = "REDUCE_COUNT"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  documentation {
    content   = <<-EOT
      ## Cloud SQL Auth Proxy unhealthy

      **Environment:** ${var.environment}

      The Auth Proxy sits between Temporal and Cloud SQL. This alert fires when
      no proxy container has reported uptime for five minutes; Temporal then
      loses persistence and the workflow engine stalls.

      ### First 5 minutes
      1. `kubectl get pods -n temporal-system -l app.kubernetes.io/name=cloudsql-proxy`
      2. `kubectl logs -n temporal-system -l app.kubernetes.io/name=cloudsql-proxy --tail=100`
      3. Confirm WI: `kubectl exec -n temporal-system deploy/cloudsql-proxy -- ...`
         (if the proxy can't fetch a metadata token, it dies on startup)
    EOT
    mime_type = "text/markdown"
  }
}

# Alert: a filtered SECRET_ROTATE event is awaiting operator action.
resource "google_monitoring_alert_policy" "secret_rotation_due" {
  count = var.secret_rotation_subscription_name != "" ? 1 : 0

  display_name = "Secret Rotation Due (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Unacknowledged secret rotation event"
    condition_threshold {
      filter          = "resource.type=\"pubsub_subscription\" AND metric.type=\"pubsub.googleapis.com/subscription/num_undelivered_messages\" AND resource.labels.subscription_id=\"${var.secret_rotation_subscription_name}\""
      duration        = "0s"
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_MAX"
      }

      trigger {
        count = 1
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "86400s"
  }

  documentation {
    content = <<-EOT
      ## Secret rotation due

      An unacknowledged `SECRET_ROTATE` event is waiting on `${var.secret_rotation_subscription_name}`.
      Follow the [secret rotation runbook](https://github.com/CraftedSignal/infrastructure/blob/main/docs/operations.md#credential-rotation), rotate the named provider credential with overlap, verify every consumer, and acknowledge the message only after the workflow is recorded.
    EOT

    mime_type = "text/markdown"
  }
}

# Alert on any VPC Service Controls dry-run violation. This remains
# non-enforcing and exists to collect the evidence needed for a later,
# separately approved perimeter-enforcement decision.
resource "google_monitoring_alert_policy" "vpc_sc_dry_run_violations" {
  count = var.enable_vpc_sc_dry_run_alerting ? 1 : 0

  display_name = "VPC SC Dry-Run Violation (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "VPC Service Controls candidate policy denied a request"
    condition_threshold {
      filter          = "resource.type=\"audited_resource\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.vpc_sc_dry_run_violations[0].name}\""
      duration        = "0s"
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }

      trigger {
        count = 1
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    auto_close = "86400s"
  }

  documentation {
    content = <<-EOT
      ## VPC Service Controls dry-run violation

      The candidate perimeter would have denied one or more requests, but no
      access was blocked because the perimeter remains in explicit dry-run.

      Follow the [VPC Service Controls observation runbook](https://github.com/CraftedSignal/infrastructure/blob/main/docs/operations.md#service-perimeter-reviews). Group violations by principal, service, method, source project, and target resource before proposing any ingress or egress rule.
    EOT

    mime_type = "text/markdown"
  }
}
