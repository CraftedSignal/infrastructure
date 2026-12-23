locals {
  ti_bot_llm_calls_metric_filter = "resource.type=\"k8s_container\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.ti_bot_llm_calls.name}\""
  ti_bot_grounding_repair_filter = "${local.ti_bot_llm_calls_metric_filter} AND metric.labels.stage=monitoring.regex.full_match(\"grounding_repair|grounding_recheck\")"
  ti_bot_grounding_all_filter    = "${local.ti_bot_llm_calls_metric_filter} AND metric.labels.stage=monitoring.regex.full_match(\"grounding|grounding_repair|grounding_recheck\")"

  # One repair round per rejected brief keeps repair/recheck at or below two
  # thirds of grounding calls. From 2026-11-15 to 2026-12-23 a normal day ran
  # at 0.50 to 0.60. The three periods above 0.65 over a day were a repair
  # loop, a writer/checker conflict and a backlog of retried items.
  ti_bot_grounding_cost_window = "86400s"
  ti_bot_grounding_cost_share  = 0.65
  ti_bot_grounding_cost_calls  = 600

  ti_bot_retained_retry_thresholds = {
    retained           = 20
    repeated_grounding = 10
  }
}

# Individual grounding refusals are expected content decisions, and one poll
# can reject most of its items. Warn only when repair/recheck dominates
# grounding work over a full day at a material call volume.
resource "google_monitoring_alert_policy" "ti_bot_grounding_cost" {
  project      = var.project_id
  display_name = "TI-bot sustained grounding repair cost (${var.environment})"
  severity     = "WARNING"
  combiner     = "AND"

  depends_on = [time_sleep.ti_bot_cost_metric_propagation]

  conditions {
    display_name = "Repair/recheck exceeds ${local.ti_bot_grounding_cost_share * 100}% of grounding calls over a day"
    condition_threshold {
      filter             = local.ti_bot_grounding_repair_filter
      denominator_filter = local.ti_bot_grounding_all_filter
      comparison         = "COMPARISON_GT"
      threshold_value    = local.ti_bot_grounding_cost_share
      duration           = "1800s"

      aggregations {
        alignment_period     = local.ti_bot_grounding_cost_window
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
      denominator_aggregations {
        alignment_period     = local.ti_bot_grounding_cost_window
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
      evaluation_missing_data = "EVALUATION_MISSING_DATA_INACTIVE"
    }
  }

  conditions {
    display_name = "More than ${local.ti_bot_grounding_cost_calls} repair/recheck calls in a day"
    condition_threshold {
      filter          = local.ti_bot_grounding_repair_filter
      comparison      = "COMPARISON_GT"
      threshold_value = local.ti_bot_grounding_cost_calls
      duration        = "1800s"

      aggregations {
        alignment_period     = local.ti_bot_grounding_cost_window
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
      TI-bot spent an abnormal share of its grounding work on repair for a
      full day. Over a rolling 24 hours, repair and re-check calls were more
      than ${local.ti_bot_grounding_cost_share * 100}% of all grounding calls and more than ${local.ti_bot_grounding_cost_calls}.

      One repair round per rejected brief cannot pass 67%, and a normal day
      runs at 50 to 60%. At this level nearly every first check was rejected,
      or items went through several repair rounds. One busy poll cannot cause it.

      1. Find the finding class that drives it. In Logs Explorer use
         resource.labels.namespace_name="ti-bot",
         jsonPayload.msg="grounding initial assessment" and
         jsonPayload.grounded=false, then compare finding_categories (field
         and kind). One class far above the rest is a writer/checker conflict
         or a rendering defect to fix in the bot.
      2. Look for repeated rounds: jsonPayload.msg="retaining ungrounded item for retry"
         and "quarantined ungrounded brief". Their issues show what the
         re-check kept rejecting. Many lines with attempt 2 are a retried backlog.
      3. Open the **TI-bot Paid Work — ${var.environment}** dashboard for call
         and token totals by stage.

      Keep the grounding checks and publication quality gates as they are.
      Call counts are log events; no currency estimate is made.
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
