locals {
  feed_notifier_request_count_filter = <<-EOT
    resource.type="cloud_run_revision"
    AND resource.labels.service_name="${var.feed_notifier_service_name}"
    AND metric.type="run.googleapis.com/request_count"
  EOT
}

resource "google_monitoring_uptime_check_config" "feed_notifier" {
  count        = var.enable_feed_notifier_uptime_check && var.feed_notifier_domain != "" ? 1 : 0
  display_name = "Feed Notifier (${var.environment})"
  project      = var.project_id
  timeout      = "10s"
  period       = "60s"

  http_check {
    path         = "/healthz"
    port         = 443
    use_ssl      = true
    validate_ssl = true
  }

  monitored_resource {
    type = "uptime_url"
    labels = {
      project_id = var.project_id
      host       = var.feed_notifier_domain
    }
  }
}

resource "google_monitoring_alert_policy" "feed_notifier_5xx" {
  count        = var.feed_notifier_service_name != "" ? 1 : 0
  project      = var.project_id
  display_name = "Feed Notifier 5xx ratio (${var.environment})"
  severity     = "CRITICAL"
  combiner     = "OR"

  conditions {
    display_name = "5xx responses exceed 5% for 5 minutes"

    condition_threshold {
      filter             = "${local.feed_notifier_request_count_filter} AND metric.labels.response_code_class=\"5xx\""
      denominator_filter = local.feed_notifier_request_count_filter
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

  notification_channels = local.critical_alert_channels

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "3600s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = "Feed Notifier ${var.environment} returned 5xx responses for more than 5 minutes. Check the Cloud Run revision logs, Firestore access, Gmail API status, and recent deployments."
  }
}

resource "google_monitoring_alert_policy" "feed_notifier_latency" {
  count        = var.feed_notifier_service_name != "" ? 1 : 0
  project      = var.project_id
  display_name = "Feed Notifier p95 latency (${var.environment})"
  severity     = "WARNING"
  combiner     = "OR"

  conditions {
    display_name = "p95 request latency exceeds 5 seconds for 5 minutes"

    condition_threshold {
      filter          = <<-EOT
        resource.type="cloud_run_revision"
        AND resource.labels.service_name="${var.feed_notifier_service_name}"
        AND metric.type="run.googleapis.com/request_latencies"
      EOT
      comparison      = "COMPARISON_GT"
      threshold_value = 5000
      duration        = "300s"

      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_PERCENTILE_95"
      }
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "3600s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = "Feed Notifier ${var.environment} Cloud Run p95 request latency exceeded 5 seconds. Check revision startup, Firestore, and outbound Gmail API calls before increasing concurrency or instances."
  }
}

resource "google_monitoring_alert_policy" "feed_notifier_error_logs" {
  count        = var.feed_notifier_service_name != "" ? 1 : 0
  project      = var.project_id
  display_name = "Feed Notifier error logs (${var.environment})"
  severity     = "WARNING"
  combiner     = "OR"

  conditions {
    display_name = "Cloud Run emitted an ERROR log"

    condition_matched_log {
      # The notifier writes slog JSON to stdout. Cloud Logging does not
      # promote its "level" field to LogEntry severity automatically.
      filter = <<-EOT
        resource.type="cloud_run_revision"
        AND resource.labels.service_name="${var.feed_notifier_service_name}"
        AND (severity>=ERROR OR jsonPayload.level="ERROR")
      EOT
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "3600s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = "Feed Notifier ${var.environment} emitted an ERROR log. Inspect the matching Cloud Run revision entry, then check Firestore, Gmail API delivery, webhook responses, and the Cloud Scheduler flush job. Webhook delivery failures retain pending briefs for retry; do not delete subscriptions or queues while investigating."
  }
}
