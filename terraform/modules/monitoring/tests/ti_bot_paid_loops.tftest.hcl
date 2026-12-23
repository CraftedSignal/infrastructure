mock_provider "google" {
  override_during = plan
}

variables {
  project_id            = "craftedsignal-test"
  region                = "europe-west1"
  storage_kms_key_id    = "projects/craftedsignal-test/locations/europe-west1/keyRings/test/cryptoKeys/test"
  environment           = "prod"
  app_domain            = "app.example.com"
  slack_channel         = "#alerts-prod"
  slack_token           = "test-token"
  slack_token_revision  = "1"
  notification_channels = ["projects/craftedsignal-test/notificationChannels/existing"]
}

run "paid_usage_has_bounded_attribution_and_numeric_token_distributions" {
  command = plan

  assert {
    condition = (
      google_logging_metric.ti_bot_llm_calls.metric_descriptor[0].value_type == "INT64" &&
      (google_logging_metric.ti_bot_llm_calls.value_extractor == null || google_logging_metric.ti_bot_llm_calls.value_extractor == "") &&
      strcontains(google_logging_metric.ti_bot_llm_calls.filter, "resource.labels.namespace_name=\"ti-bot\"") &&
      strcontains(google_logging_metric.ti_bot_llm_calls.filter, "jsonPayload.msg=\"llm usage\"") &&
      toset(keys(google_logging_metric.ti_bot_llm_calls.label_extractors)) == toset(["stage", "mode"])
    )
    error_message = "Provider calls must count existing TI-bot usage events without treating numeric extraction as an INT64 sum or adding per-source labels."
  }

  assert {
    condition = alltrue([for field in ["input_tokens", "output_tokens", "thinking_tokens", "cached_tokens"] : (
      google_logging_metric.ti_bot_llm_tokens[field].metric_descriptor[0].metric_kind == "DELTA" &&
      google_logging_metric.ti_bot_llm_tokens[field].metric_descriptor[0].value_type == "DISTRIBUTION" &&
      google_logging_metric.ti_bot_llm_tokens[field].value_extractor == "EXTRACT(jsonPayload.${field})" &&
      strcontains(google_logging_metric.ti_bot_llm_tokens[field].filter, "jsonPayload.usage_present=true") &&
      strcontains(google_logging_metric.ti_bot_llm_tokens[field].filter, "jsonPayload.${field}>=0") &&
      toset(keys(google_logging_metric.ti_bot_llm_tokens[field].label_extractors)) == toset(["stage", "mode"])
    )])
    error_message = "Each reported token category must retain numeric distribution sums and bounded attribution, excluding absent or invalid usage."
  }

  assert {
    condition = (
      can(regex(local.ti_bot_llm_stage_pattern, "grounding_recheck")) &&
      !can(regex(local.ti_bot_llm_stage_pattern, "source:CVE-2026-1234")) &&
      !can(regex(local.ti_bot_llm_stage_pattern, "grounding_source_123")) &&
      can(regex(local.ti_bot_llm_mode_pattern, "batch")) &&
      !can(regex(local.ti_bot_llm_mode_pattern, "online-source-123"))
    )
    error_message = "Metric extraction must allow only enumerated stages and online/batch modes, collapsing unknown values to the empty label."
  }
}

run "retained_retry_signals_distinguish_repeated_grounding" {
  command = plan

  assert {
    condition = (
      strcontains(google_logging_metric.ti_bot_retry_loops["retained"].filter, "retaining ungrounded item for retry") &&
      strcontains(google_logging_metric.ti_bot_retry_loops["retained"].filter, "retaining source for retry") &&
      strcontains(google_logging_metric.ti_bot_retry_loops["repeated_grounding"].filter, "jsonPayload.attempt>1") &&
      length(coalesce(google_logging_metric.ti_bot_retry_loops["retained"].label_extractors, {})) == 0 &&
      length(coalesce(google_logging_metric.ti_bot_retry_loops["repeated_grounding"].label_extractors, {})) == 0
    )
    error_message = "Retained retries must remain observable separately from a second or later grounding attempt, without per-source metric labels."
  }
}

run "cost_warnings_require_sustained_volume_and_reuse_existing_channels" {
  command = plan

  assert {
    condition = (
      google_monitoring_alert_policy.ti_bot_grounding_cost.severity == "WARNING" &&
      google_monitoring_alert_policy.ti_bot_grounding_cost.combiner == "AND" &&
      length(google_monitoring_alert_policy.ti_bot_grounding_cost.conditions) == 2 &&
      alltrue([for c in google_monitoring_alert_policy.ti_bot_grounding_cost.conditions : c.condition_threshold[0].duration == "1800s"]) &&
      google_monitoring_alert_policy.ti_bot_grounding_cost.conditions[0].condition_threshold[0].denominator_filter != ""
    )
    error_message = "A single grounding rejection must not notify: repair share and a material call volume must both hold."
  }

  # A half-hour window measured one poll burst, and half of grounding calls is
  # the normal share: the policy opened about once a day on ordinary work.
  assert {
    condition = (
      alltrue([for c in google_monitoring_alert_policy.ti_bot_grounding_cost.conditions : c.condition_threshold[0].aggregations[0].alignment_period == "86400s"]) &&
      google_monitoring_alert_policy.ti_bot_grounding_cost.conditions[0].condition_threshold[0].denominator_aggregations[0].alignment_period == "86400s" &&
      google_monitoring_alert_policy.ti_bot_grounding_cost.conditions[0].condition_threshold[0].threshold_value == 0.65 &&
      google_monitoring_alert_policy.ti_bot_grounding_cost.conditions[1].condition_threshold[0].threshold_value == 600
    )
    error_message = "The repair cost warning must measure a full day: a share one repair round per rejected brief cannot reach in normal work (two thirds is its ceiling), at a material daily volume."
  }

  assert {
    condition = alltrue([
      for text in ["grounding initial assessment", "finding_categories", "retaining ungrounded item for retry", "than 65% of all grounding calls and more than 600."] :
      strcontains(google_monitoring_alert_policy.ti_bot_grounding_cost.documentation[0].content, text)
    ])
    error_message = "The warning must state its measured thresholds and say how to find the finding class that drives the repair work."
  }

  assert {
    condition = [for c in google_monitoring_alert_policy.ti_bot_grounding_cost.conditions : c.display_name] == [
      "Repair/recheck exceeds 65% of grounding calls over a day",
      "More than 600 repair/recheck calls in a day",
    ]
    error_message = "Each condition must name the threshold it applies."
  }

  assert {
    condition = alltrue([for policy in concat(
      [google_monitoring_alert_policy.ti_bot_grounding_cost],
      values(google_monitoring_alert_policy.ti_bot_retained_retry_cost)
      ) : (
      policy.severity == "WARNING" &&
      policy.notification_channels == var.notification_channels &&
      toset(policy.alert_strategy[0].notification_prompts) == toset(["OPENED"]) &&
      length(policy.alert_strategy[0].notification_rate_limit) == 0
    )])
    error_message = "Paid-loop warnings must use existing channels, notify only when opening, and avoid the log-alert-only rate-limit field."
  }

  assert {
    condition = alltrue([for policy in values(google_monitoring_alert_policy.ti_bot_retained_retry_cost) : (
      policy.conditions[0].condition_threshold[0].duration == "1800s" &&
      policy.conditions[0].condition_threshold[0].aggregations[0].alignment_period == "1800s" &&
      policy.conditions[0].condition_threshold[0].aggregations[0].cross_series_reducer == "REDUCE_SUM"
    )])
    error_message = "Retained retry warnings must use sustained cluster-wide counts rather than firing on one content decision."
  }
}

run "dashboard_uses_distribution_sums_instead_of_token_averages" {
  command = plan

  assert {
    condition = alltrue([for field in ["input_tokens", "output_tokens", "thinking_tokens", "cached_tokens"] : (
      strcontains(local.ti_bot_token_total_queries[field], "sum_from(val())") &&
      strcontains(local.ti_bot_token_total_queries[field], "align delta_gauge(1h)") &&
      strcontains(local.ti_bot_token_total_queries[field], "every 5m") &&
      !strcontains(local.ti_bot_token_total_queries[field], "align delta(1h)") &&
      !strcontains(local.ti_bot_token_total_queries[field], "mean_from") &&
      strcontains(google_monitoring_dashboard.ti_bot_paid_work.dashboard_json, google_logging_metric.ti_bot_llm_tokens[field].name)
    )])
    error_message = "The cost dashboard must show actual one-hour token sums for every category, rather than means or histogram sample counts."
  }
}

run "dashboard_matches_the_api_representation_without_hiding_changes" {
  command = plan

  assert {
    condition = alltrue([for tile in jsondecode(google_monitoring_dashboard.ti_bot_paid_work.dashboard_json).mosaicLayout.tiles : (
      try(tile.xPos != 0, true) && try(tile.yPos != 0, true) &&
      (can(tile.widget.xyChart) ? alltrue([for dataset in tile.widget.xyChart.dataSets : try(dataset.targetAxis == "Y1", false)]) : true) &&
      (can(tile.widget.text) ? try(length(keys(tile.widget.text.style)) == 0, false) : true)
    )])
    error_message = "Match API omission of zero positions, explicit Y1 axes and empty text style so full plans detect real dashboard drift without perpetual updates."
  }
}
