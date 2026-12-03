# --- Cloud Monitoring: notify Slack when the ingestor errors or deployments fail

resource "google_project_service" "monitoring" {
  project            = var.project_id
  service            = "monitoring.googleapis.com"
  disable_on_destroy = false
}

# Re-use the same Slack webhook as the ingestor for infra alerts.
resource "google_monitoring_notification_channel" "slack" {
  project      = var.project_id
  display_name = "Error reporting Slack (${var.environment})"
  type         = "slack"

  labels = {
    channel_name = var.slack_channel != "" ? var.slack_channel : "#alerts"
  }

  sensitive_labels {
    auth_token_wo         = var.slack_webhook_url
    auth_token_wo_version = var.slack_webhook_token_revision
  }

  depends_on = [google_project_service.monitoring]
}

# Alert when the Cloud Run service returns 5xx responses.
resource "google_monitoring_alert_policy" "service_5xx" {
  project      = var.project_id
  display_name = "error-reporting ${var.environment} 5xx rate"
  combiner     = "OR"

  conditions {
    display_name = "5xx response rate > 0"

    condition_threshold {
      filter = <<-EOT
        resource.type="cloud_run_revision"
        resource.labels.service_name="${local.service_name}"
        metric.type="run.googleapis.com/request_count"
        metric.labels.response_code_class="5xx"
      EOT
      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_RATE"
      }
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"

      trigger {
        count = 1
      }
    }
  }

  notification_channels = [google_monitoring_notification_channel.slack.id]

  alert_strategy {
    auto_close = "86400s"
  }

  depends_on = [google_monitoring_notification_channel.slack]
}

# Log-based metric for severity-ERROR (or worse) logs from the service.
resource "google_logging_metric" "service_errors" {
  project = var.project_id
  name    = "error-reporting-service-errors-${var.environment}"
  filter  = <<-EOT
    resource.type="cloud_run_revision"
    resource.labels.service_name="${local.service_name}"
    severity>=ERROR
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Alert when any severity-ERROR log line is emitted.
resource "google_monitoring_alert_policy" "service_error_logs" {
  project      = var.project_id
  display_name = "error-reporting ${var.environment} error logs"
  combiner     = "OR"

  conditions {
    display_name = "Any ERROR log line"

    condition_threshold {
      filter = <<-EOT
        resource.type="cloud_run_revision"
        metric.type="logging.googleapis.com/user/${google_logging_metric.service_errors.name}"
      EOT
      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_SUM"
      }
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"

      trigger {
        count = 1
      }
    }
  }

  notification_channels = [google_monitoring_notification_channel.slack.id]

  alert_strategy {
    auto_close = "86400s"
  }

  depends_on = [
    google_monitoring_notification_channel.slack,
    google_logging_metric.service_errors,
  ]
}
