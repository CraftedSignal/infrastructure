locals {
  vertex_publisher_invocations_filter = <<-EOT
    resource.type="aiplatform.googleapis.com/PublisherModel"
    AND metric.type="aiplatform.googleapis.com/publisher/online_serving/model_invocation_count"
  EOT

  vertex_publisher_errors_filter = <<-EOT
    ${local.vertex_publisher_invocations_filter}
    AND metric.labels.response_code=monitoring.regex.full_match("4..|5..")
  EOT
}

resource "google_monitoring_alert_policy" "vertex_ai_request_errors" {
  project      = var.project_id
  display_name = "Vertex AI publisher model request errors (${var.environment})"
  severity     = "WARNING"
  combiner     = "OR"

  # Vertex AI records a request that its client closed as HTTP 499. The bot
  # closes the request it has in flight when a deploy restarts it, so one 499
  # says nothing about the model: 3 of 3 in six weeks up to 2026-12-23 were
  # single requests. A client that keeps abandoning requests is still reported.
  conditions {
    display_name = "Any 4xx or 5xx model response other than 429 and 499 in 5 minutes"

    condition_threshold {
      filter          = "${local.vertex_publisher_errors_filter} AND metric.labels.response_code!=\"429\" AND metric.labels.response_code!=\"499\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  conditions {
    display_name = "At least five client-closed (HTTP 499) model requests in 15 minutes"

    condition_threshold {
      filter          = "${local.vertex_publisher_invocations_filter} AND metric.labels.response_code=\"499\""
      comparison      = "COMPARISON_GT"
      threshold_value = 4
      duration        = "0s"

      aggregations {
        alignment_period     = "900s"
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
    mime_type = "text/markdown"
    content   = "Vertex AI foundation-model invocations returned an HTTP 4xx/5xx response, or the client closed five or more of its own requests in 15 minutes. Inspect the response_code label of the model invocations in Cloud Monitoring; the Vertex AI Model observability dashboard tells invalid requests (400) from capacity errors and service failures (5xx). HTTP 429 responses have a separate throttling alert. HTTP 499 means the caller closed the request: the bot does that to the request in flight when a deploy restarts it, so a single 499 does not alert. Five in 15 minutes mean the caller is abandoning requests: check the bot for restarts and for `llm usage` entries with an `error_kind`."
  }
}

resource "google_monitoring_alert_policy" "vertex_ai_throttling" {
  project      = var.project_id
  display_name = "Vertex AI publisher model throttling (${var.environment})"
  severity     = "WARNING"
  combiner     = "OR"

  conditions {
    display_name = "At least five HTTP 429 model responses in 15 minutes"

    condition_threshold {
      filter          = "${local.vertex_publisher_invocations_filter} AND metric.labels.response_code=\"429\""
      comparison      = "COMPARISON_GT"
      threshold_value = 4
      duration        = "0s"

      aggregations {
        alignment_period     = "900s"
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
    mime_type = "text/markdown"
    content   = "Vertex AI returned at least five HTTP 429 responses in 15 minutes. Check model and project quotas, regional availability, and request concurrency; apply client backoff and review Vertex AI Model observability. A separate alert reports TI-bot requests that still return 429 after their retries."
  }
}

resource "google_monitoring_alert_policy" "ti_bot_vertex_retry_exhausted" {
  project      = var.project_id
  display_name = "TI-bot Vertex AI throttling after retries (${var.environment})"
  severity     = "ERROR"
  combiner     = "OR"

  conditions {
    display_name = "TI-bot online request returned 429 after retries"

    condition_matched_log {
      filter = <<-EOT
        resource.type="k8s_container"
        AND resource.labels.namespace_name="ti-bot"
        AND resource.labels.container_name="ti-bot"
        AND jsonPayload.msg="llm usage"
        AND jsonPayload.mode="online"
        AND jsonPayload.http_status=429
      EOT
    }
  }

  notification_channels = local.critical_alert_channels

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "3600s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = "A TI-bot online Vertex AI request still returned HTTP 429 after client retries. Check the matching llm usage log for the model and stage, then review quota, regional capacity, concurrency, and backoff. Do not retry failed work without reviewing retained checkpoints."
  }
}

locals {
  vertex_latency       = "aiplatform_googleapis_com:publisher_online_serving_model_invocation_latencies"
  vertex_latency_total = "{monitored_resource=\"aiplatform.googleapis.com/PublisherModel\", latency_type=\"total\"}"
}

resource "google_monitoring_alert_policy" "vertex_ai_latency" {
  project      = var.project_id
  display_name = "Vertex AI publisher model latency (${var.environment})"
  severity     = "WARNING"
  combiner     = "OR"

  # A review model that thinks takes over a minute for 1.6% of its answers. The
  # p95 of five minutes, which Google computes for each size of question and
  # answer, was the slowest of a few answers and alerted on nearly each of them.
  conditions {
    display_name = "A quarter of the model invocations exceeds 60 seconds over 30 minutes"

    condition_prometheus_query_language {
      query = join(" and ", [
        "(histogram_quantile(0.75, sum by (le, location, model_user_id) (increase(${local.vertex_latency}_bucket${local.vertex_latency_total}[30m]))) > 60000)",
        "(sum by (location, model_user_id) (increase(${local.vertex_latency}_count${local.vertex_latency_total}[30m])) >= 5)",
      ])
      duration            = "0s"
      evaluation_interval = "60s"
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "3600s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = "At least a quarter of the invocations of one Vertex AI publisher model took over 60 seconds during 30 minutes, with five or more invocations. Check model, location, request type, and recent provider incidents in Cloud Monitoring and the Vertex AI Model observability dashboard."
  }
}

resource "google_monitoring_dashboard" "vertex_ai" {
  project = var.project_id

  dashboard_json = jsonencode({
    displayName = "Vertex AI Model Observability — ${var.environment}"
    mosaicLayout = {
      columns = 12
      tiles = [
        {
          width  = 6
          height = 4
          widget = {
            title = "Publisher model invocation rate"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  timeSeriesFilter = {
                    filter = local.vertex_publisher_invocations_filter
                    aggregation = {
                      alignmentPeriod    = "300s"
                      perSeriesAligner   = "ALIGN_RATE"
                      crossSeriesReducer = "REDUCE_SUM"
                    }
                  }
                }
                plotType   = "LINE"
                targetAxis = "Y1"
              }]
              yAxis = { label = "invocations/s", scale = "LINEAR" }
            }
          }
        },
        {
          width  = 6
          height = 4
          xPos   = 6
          widget = {
            title = "Publisher model total invocation p95 latency"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  timeSeriesFilter = {
                    filter = "resource.type=\"aiplatform.googleapis.com/PublisherModel\" AND metric.type=\"aiplatform.googleapis.com/publisher/online_serving/model_invocation_latencies\" AND metric.labels.latency_type=\"total\""
                    aggregation = {
                      alignmentPeriod    = "300s"
                      perSeriesAligner   = "ALIGN_PERCENTILE_95"
                      crossSeriesReducer = "REDUCE_MAX"
                    }
                  }
                }
                plotType   = "LINE"
                targetAxis = "Y1"
              }]
              yAxis = { label = "milliseconds", scale = "LINEAR" }
            }
          }
        },
        {
          width  = 6
          height = 4
          yPos   = 4
          widget = {
            title = "Publisher model 4xx/5xx invocation rate"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  timeSeriesFilter = {
                    filter = local.vertex_publisher_errors_filter
                    aggregation = {
                      alignmentPeriod    = "300s"
                      perSeriesAligner   = "ALIGN_RATE"
                      crossSeriesReducer = "REDUCE_SUM"
                    }
                  }
                }
                plotType   = "LINE"
                targetAxis = "Y1"
              }]
              yAxis = { label = "errors/s", scale = "LINEAR" }
            }
          }
        },
        {
          width  = 6
          height = 4
          xPos   = 6
          yPos   = 4
          widget = {
            title = "Publisher model token throughput by type"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  timeSeriesFilter = {
                    filter = "resource.type=\"aiplatform.googleapis.com/PublisherModel\" AND metric.type=\"aiplatform.googleapis.com/publisher/online_serving/token_count\""
                    aggregation = {
                      alignmentPeriod    = "300s"
                      perSeriesAligner   = "ALIGN_RATE"
                      crossSeriesReducer = "REDUCE_SUM"
                      groupByFields      = ["metric.label.type"]
                    }
                  }
                }
                plotType   = "LINE"
                targetAxis = "Y1"
              }]
              yAxis = { label = "tokens/s", scale = "LINEAR" }
            }
          }
        }
      ]
    }
  })
}

resource "google_monitoring_alert_policy" "ti_bot_batch_job_failures" {
  project      = var.project_id
  display_name = "TI-Bot Vertex AI batch job failure or timeout (${var.environment})"
  severity     = "WARNING"
  combiner     = "OR"

  conditions {
    display_name = "Batch job failed, expired, or exceeded its wait limit"

    condition_matched_log {
      filter = <<-EOT
        resource.type="k8s_container"
        AND resource.labels.namespace_name="ti-bot"
        AND resource.labels.container_name="ti-bot"
        AND (
          (
            jsonPayload.msg="batch job cancelled"
            AND (severity>=WARNING OR jsonPayload.level="WARN")
          )
          OR (
            (severity>=ERROR OR jsonPayload.level="ERROR")
            AND jsonPayload.error=~"batch job"
          )
        )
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
    content   = <<-EOT
      A Threat Bot Vertex AI batch prediction job failed or was cancelled after
      its configured wait limit. Inspect the matching log entry for the job
      name, state, and error details.

      Inspect the matching TI-Bot log entry and Vertex AI batch job in the
      configured EU location. Successful and expected shutdown cancellations
      are not included.
    EOT
  }
}
