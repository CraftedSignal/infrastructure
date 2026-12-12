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

# Native Cloud Run latency histograms mix the scheduled batch sweep into public
# form latency. At low traffic, their coarse buckets can also report p95 >5s
# for a single request that actually completed below 5s. Extract exact request
# durations for public subscription routes, retaining startup/network time.
resource "google_logging_metric" "feed_notifier_user_latency" {
  count   = var.feed_notifier_service_name != "" ? 1 : 0
  name    = "feed_notifier_user_request_latency_${var.environment}"
  project = var.project_id
  filter  = <<-EOT
    resource.type="cloud_run_revision"
    AND resource.labels.service_name="${var.feed_notifier_service_name}"
    AND log_id("run.googleapis.com/requests")
    AND httpRequest.requestUrl=~"^https://[^/]+/(subscribe|verify|unsubscribe)([?].*)?$"
  EOT
  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "DISTRIBUTION"
    unit        = "s"
  }
  value_extractor = "REGEXP_EXTRACT(httpRequest.latency, \"^([0-9]+[.]?[0-9]*)s$\")"
  bucket_options {
    explicit_buckets {
      bounds = [0, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 90]
    }
  }
}

resource "time_sleep" "feed_notifier_metric_propagation" {
  count           = var.feed_notifier_service_name != "" ? 1 : 0
  create_duration = "30s"
  triggers = {
    metric = google_logging_metric.feed_notifier_user_latency[0].id
  }
}

resource "google_monitoring_alert_policy" "feed_notifier_latency" {
  count        = var.feed_notifier_service_name != "" ? 1 : 0
  project      = var.project_id
  display_name = "Feed Notifier public request p95 latency (${var.environment})"
  severity     = "WARNING"
  combiner     = "OR"

  conditions {
    display_name = "Public subscription request p95 exceeds 5 seconds for 5 minutes"

    condition_threshold {
      filter          = <<-EOT
        resource.type="cloud_run_revision"
        AND resource.labels.service_name="${var.feed_notifier_service_name}"
        AND metric.type="logging.googleapis.com/user/${google_logging_metric.feed_notifier_user_latency[0].name}"
      EOT
      comparison      = "COMPARISON_GT"
      threshold_value = 5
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
    content   = "Feed Notifier ${var.environment} public subscription request p95 exceeded 5 seconds. This metric uses exact Cloud Run request-log durations for /subscribe, /verify and /unsubscribe, including startup; the scheduled /flush-pending batch has a separate 90-second SLA. Check startup, Firestore and Gmail API timing before changing resources."
  }

  depends_on = [time_sleep.feed_notifier_metric_propagation]
}

resource "google_monitoring_alert_policy" "feed_notifier_flush_sla" {
  count        = var.feed_notifier_service_name != "" ? 1 : 0
  project      = var.project_id
  display_name = "Feed Notifier scheduled flush SLA (${var.environment})"
  severity     = "WARNING"
  combiner     = "OR"
  conditions {
    display_name = "Scheduled flush exceeded 90 seconds or returned 5xx"
    condition_matched_log {
      filter = <<-EOT
        resource.type="cloud_run_revision"
        AND resource.labels.service_name="${var.feed_notifier_service_name}"
        AND log_id("run.googleapis.com/requests")
        AND httpRequest.requestUrl=~"^https://[^/]+/flush-pending([?].*)?$"
        AND (httpRequest.latency>="90s" OR httpRequest.status>=500)
      EOT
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
    content   = "The scheduled Feed Notifier flush exceeded its bounded 90-second handler budget or returned 5xx. Inspect scheduler execution and notifier Firestore, Gmail and webhook errors. Structured delivery errors remain covered by the notifier error-log alert, including failed deliveries that return an HTTP 200 sweep response. Pending queues are retained for retry."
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
