# terraform/modules/downloads/monitoring.tf
#
# The service writes JSON to stdout with `severity` and `message`, which Cloud
# Logging maps to the entry severity. Same two signals as the notifier: the
# share of 5xx responses, and any ERROR log line.

locals {
  request_count_filter = <<-EOT
    resource.type="cloud_run_revision"
    AND resource.labels.service_name="${local.service_name}"
    AND metric.type="run.googleapis.com/request_count"
  EOT
}

resource "google_monitoring_alert_policy" "service_5xx" {
  count        = local.deploy_service ? 1 : 0
  project      = var.project_id
  display_name = "Download gate 5xx ratio (${var.environment})"
  severity     = "CRITICAL"
  combiner     = "OR"

  conditions {
    display_name = "5xx responses exceed 5% for 5 minutes"

    condition_threshold {
      filter             = "${local.request_count_filter} AND metric.labels.response_code_class=\"5xx\""
      denominator_filter = local.request_count_filter
      comparison         = "COMPARISON_GT"
      threshold_value    = 0.05
      duration           = "300s"

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_RATE"
        cross_series_reducer = "REDUCE_SUM"
      }

      denominator_aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_RATE"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = var.notification_channels

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "3600s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = "The download gate (${var.environment}) returned 5xx responses for more than 5 minutes. Check the Cloud Run revision logs, Firestore access, the two GitHub App credentials, and recent deployments."
  }
}

resource "google_monitoring_alert_policy" "service_error_logs" {
  count        = local.deploy_service ? 1 : 0
  project      = var.project_id
  display_name = "Download gate error logs (${var.environment})"
  severity     = "WARNING"
  combiner     = "OR"

  conditions {
    display_name = "Cloud Run emitted an ERROR log"

    condition_matched_log {
      filter = <<-EOT
        resource.type="cloud_run_revision"
        AND resource.labels.service_name="${local.service_name}"
        AND severity>=ERROR
      EOT
    }
  }

  notification_channels = var.notification_channels

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "3600s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = "The download gate (${var.environment}) emitted an ERROR log. Inspect the matching Cloud Run revision entry, then check Firestore, the GitHub API responses, and the license list it reads."
  }
}
