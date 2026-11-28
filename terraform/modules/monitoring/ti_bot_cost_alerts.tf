locals {
  ti_bot_llm_calls_metric_filter = "resource.type=\"k8s_container\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.ti_bot_llm_calls.name}\""
  ti_bot_grounding_repair_filter = "${local.ti_bot_llm_calls_metric_filter} AND metric.labels.stage=monitoring.regex.full_match(\"grounding_repair|grounding_recheck\")"
  ti_bot_grounding_all_filter    = "${local.ti_bot_llm_calls_metric_filter} AND metric.labels.stage=monitoring.regex.full_match(\"grounding|grounding_repair|grounding_recheck\")"

  ti_bot_retained_retry_thresholds = {
    retained           = 20
    repeated_grounding = 10
  }
}

# Individual grounding refusals are expected content decisions. Warn only when
# repair/recheck dominates grounding work at a material, sustained call volume.
resource "google_monitoring_alert_policy" "ti_bot_grounding_cost" {
  project      = var.project_id
  display_name = "TI-bot sustained grounding repair cost (${var.environment})"
  severity     = "WARNING"
  combiner     = "AND"

  depends_on = [time_sleep.ti_bot_cost_metric_propagation]

  conditions {
    display_name = "Repair/recheck exceeds half of grounding calls"
    condition_threshold {
      filter             = local.ti_bot_grounding_repair_filter
      denominator_filter = local.ti_bot_grounding_all_filter
      comparison         = "COMPARISON_GT"
      threshold_value    = 0.5
      duration           = "1800s"

      aggregations {
        alignment_period     = "1800s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
      denominator_aggregations {
        alignment_period     = "1800s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
      evaluation_missing_data = "EVALUATION_MISSING_DATA_INACTIVE"
    }
  }

  conditions {
    display_name = "More than 30 repair/recheck calls per thirty minutes"
    condition_threshold {
      filter          = local.ti_bot_grounding_repair_filter
      comparison      = "COMPARISON_GT"
      threshold_value = 30
      duration        = "1800s"

      aggregations {
        alignment_period     = "1800s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
      evaluation_missing_data = "EVALUATION_MISSING_DATA_INACTIVE"
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "3600s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = <<-EOT
      TI-bot repair/recheck calls exceeded 50% of grounding work and 30 calls
      per rolling 30 minutes, with both conditions persisting for 30 minutes.
      This is a cost warning about aggregate repeated model work.

      1. Open the **TI-bot Paid Work — ${var.environment}** dashboard. Compare
         stage/mode call rates and input/output/thinking token totals.
      2. In Logs Explorer use resource.type="k8s_container",
         resource.labels.namespace_name="ti-bot", jsonPayload.msg="llm usage".
         Inspect grounding_repair/grounding_recheck, request_key, source_id and
         usage_event_id there to distinguish repeated identical requests from
         new sources. These identifiers deliberately are not metric labels.
      3. Inspect retained retry outcomes and checkpoint/cache policy. Reuse
         successful assembly and corrected evidence before repeating paid work.
         Preserve grounding checks and publication quality gates.

      Call counts are log events. Token totals use reported provider usage;
      cached tokens are a subset of input tokens. No currency estimate is made.
      Batch completion can produce bursts; the sustained volume guard reduces
      burst noise and keeps isolated content decisions quiet.
    EOT
  }
}

resource "google_monitoring_alert_policy" "ti_bot_retained_retry_cost" {
  for_each = local.ti_bot_retained_retry_thresholds

  project      = var.project_id
  display_name = "TI-bot sustained ${each.key} retry loop (${var.environment})"
  severity     = "WARNING"
  combiner     = "OR"

  depends_on = [time_sleep.ti_bot_cost_metric_propagation]

  conditions {
    display_name = "More than ${each.value} ${each.key} outcomes per thirty minutes"
    condition_threshold {
      filter          = "resource.type=\"k8s_container\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.ti_bot_retry_loops[each.key].name}\""
      comparison      = "COMPARISON_GT"
      threshold_value = each.value
      duration        = "1800s"

      aggregations {
        alignment_period     = "1800s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
      evaluation_missing_data = "EVALUATION_MISSING_DATA_INACTIVE"
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "3600s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = <<-EOT
      TI-bot emitted more than ${each.value} ${each.key} retry outcomes in a
      rolling 30-minute window, sustained for 30 minutes. A retained outcome
      indicates future retry work, not a measured bill or unique source count.
      repeated_grounding counts only retention after attempt > 1.

      Open **TI-bot Paid Work — ${var.environment}** and compare paid call/token
      volume. In Logs Explorer, filter namespace ti-bot and messages containing
      "retaining" and "retry" (or errors containing "retaining source for retry").
      Inspect source_id, attempt, request_key and usage_event_id in the logs.
      Check retry backoff, saved candidates and exact-request cache reuse; keep
      quality gates enabled. A single content refusal does not trigger this alert.
    EOT
  }
}
