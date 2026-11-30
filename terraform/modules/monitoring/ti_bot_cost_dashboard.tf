locals {
  # sum_from converts each distribution to its numeric sum. delta_gauge allows
  # the one-hour window to slide at five-minute intervals; delta requires the
  # window and alignment period to match. ALIGN_SUM alone merges histograms.
  ti_bot_token_total_queries = {
    for field, metric in google_logging_metric.ti_bot_llm_tokens : field => <<-EOT
      fetch k8s_container
      | metric 'logging.googleapis.com/user/${metric.name}'
      | filter resource.namespace_name == 'ti-bot'
      | value [tokens: sum_from(val())]
      | align delta_gauge(1h)
      | every 5m
      | group_by [metric.stage, metric.mode], [tokens: sum(val())]
    EOT
  }
}

resource "google_monitoring_dashboard" "ti_bot_paid_work" {
  project = var.project_id

  dashboard_json = jsonencode({
    displayName = "TI-bot Paid Work — ${var.environment}"
    mosaicLayout = {
      columns = 12
      # The API omits zero positions, supplies Y1 axes and an empty text style.
      # Match that representation while keeping all dashboard content managed.
      tiles = [for tile in concat([
        {
          width = 12, height = 2, xPos = 0, yPos = 0
          widget = {
            title = "Paid-work signals from existing TI-bot logs"
            text = {
              format  = "MARKDOWN"
              style   = {}
              content = "Calls are provider usage log events; tokens are reported usage, not currency. Token charts show rolling one-hour totals by stage/mode. Cached tokens are already included in input tokens. Empty stage means unknown or unattributed. Metrics collect future logs after creation; no historical backfill or usage_event_id deduplication. Retained outcomes indicate retry pressure. Use Logging/DB for exact repeated-source/request analysis."
            }
          }
        },
        {
          width = 6, height = 4, xPos = 0, yPos = 2
          widget = {
            title = "Provider calls by stage and mode"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  timeSeriesFilter = {
                    filter = local.ti_bot_llm_calls_metric_filter
                    aggregation = {
                      alignmentPeriod    = "300s"
                      perSeriesAligner   = "ALIGN_RATE"
                      crossSeriesReducer = "REDUCE_SUM"
                      groupByFields      = ["metric.label.stage", "metric.label.mode"]
                    }
                  }
                }
                plotType   = "LINE"
                targetAxis = "Y1"
              }]
              yAxis = { label = "calls/s", scale = "LINEAR" }
            }
          }
        },
        {
          width = 6, height = 4, xPos = 6, yPos = 2
          widget = {
            title = "Repair/recheck share of grounding calls"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  timeSeriesFilterRatio = {
                    numerator = {
                      filter = local.ti_bot_grounding_repair_filter
                      aggregation = {
                        alignmentPeriod    = "1800s"
                        perSeriesAligner   = "ALIGN_SUM"
                        crossSeriesReducer = "REDUCE_SUM"
                      }
                    }
                    denominator = {
                      filter = local.ti_bot_grounding_all_filter
                      aggregation = {
                        alignmentPeriod    = "1800s"
                        perSeriesAligner   = "ALIGN_SUM"
                        crossSeriesReducer = "REDUCE_SUM"
                      }
                    }
                  }
                }
                plotType   = "LINE"
                targetAxis = "Y1"
              }]
              yAxis      = { label = "fraction (0–1)", scale = "LINEAR" }
              thresholds = [{ value = 0.5, label = "Cost warning share" }]
            }
          }
        }
        ], [for index, field in ["input_tokens", "output_tokens", "thinking_tokens", "cached_tokens"] : {
          width = 6, height = 4, xPos = (index % 2) * 6, yPos = 6 + floor(index / 2) * 4
          widget = {
            title = "${replace(field, "_", " ")} — rolling 1h total"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = { timeSeriesQueryLanguage = local.ti_bot_token_total_queries[field] }
                plotType        = "LINE"
                targetAxis      = "Y1"
              }]
              yAxis = { label = "tokens / rolling hour", scale = "LINEAR" }
            }
          }
        }], [
        {
          width = 12, height = 4, xPos = 0, yPos = 14
          widget = {
            title = "Retained retry outcomes (repeated grounding is a subset)"
            xyChart = {
              dataSets = [for kind, metric in google_logging_metric.ti_bot_retry_loops : {
                timeSeriesQuery = {
                  timeSeriesFilter = {
                    filter = "resource.type=\"k8s_container\" AND metric.type=\"logging.googleapis.com/user/${metric.name}\""
                    aggregation = {
                      alignmentPeriod    = "1800s"
                      perSeriesAligner   = "ALIGN_SUM"
                      crossSeriesReducer = "REDUCE_SUM"
                    }
                  }
                }
                legendTemplate = kind
                plotType       = "LINE"
                targetAxis     = "Y1"
              }]
              yAxis = { label = "outcomes / 30 min", scale = "LINEAR" }
            }
          }
        }
        ]) : {
        for key, value in tile : key => value
        if !contains(["xPos", "yPos"], key) || value != 0
      }]
    }
  })
}
