mock_provider "google" { override_during = plan }

variables {
  project_id           = "craftedsignal-test"
  region               = "europe-west1"
  storage_kms_key_id   = "projects/craftedsignal-test/locations/europe-west1/keyRings/test/cryptoKeys/test"
  environment          = "prod"
  app_domain           = "app.example.com"
  slack_channel        = "#alerts-test"
  slack_token          = "test-token"
  slack_token_revision = "1"
}

run "throttling_warns_on_sustained_volume_and_exhausted_retries" {
  command = plan

  assert {
    condition = (
      google_monitoring_alert_policy.vertex_ai_throttling.conditions[0].condition_threshold[0].threshold_value == 4 &&
      google_monitoring_alert_policy.vertex_ai_throttling.conditions[0].condition_threshold[0].aggregations[0].alignment_period == "900s" &&
      strcontains(google_monitoring_alert_policy.vertex_ai_throttling.conditions[0].condition_threshold[0].filter, "response_code=\"429\"")
    )
    error_message = "Warn on five or more HTTP 429 responses in a 15-minute window."
  }

  assert {
    condition = (
      google_monitoring_alert_policy.ti_bot_vertex_retry_exhausted.severity == "ERROR" &&
      strcontains(google_monitoring_alert_policy.ti_bot_vertex_retry_exhausted.conditions[0].condition_matched_log[0].filter, "jsonPayload.msg=\"llm usage\"") &&
      strcontains(google_monitoring_alert_policy.ti_bot_vertex_retry_exhausted.conditions[0].condition_matched_log[0].filter, "jsonPayload.mode=\"online\"") &&
      strcontains(google_monitoring_alert_policy.ti_bot_vertex_retry_exhausted.conditions[0].condition_matched_log[0].filter, "jsonPayload.http_status=429")
    )
    error_message = "A TI-bot online request that ultimately returns 429 must alert immediately."
  }
}

# A client that closes its own request is recorded by Vertex AI as HTTP 499.
# The bot does that to the request in flight when a deploy restarts it, so one
# such response says nothing about the model. The ways this could go wrong:
# one 499 opens the alert again, another error class stops alerting on its
# first response, or a client that keeps abandoning requests goes unreported.
run "request_errors_alert_on_model_errors_not_on_one_client_cancel" {
  command = plan

  assert {
    condition = (
      length(google_monitoring_alert_policy.vertex_ai_request_errors.conditions) == 2 &&
      google_monitoring_alert_policy.vertex_ai_request_errors.conditions[0].condition_threshold[0].threshold_value == 0 &&
      google_monitoring_alert_policy.vertex_ai_request_errors.conditions[0].condition_threshold[0].aggregations[0].alignment_period == "300s" &&
      strcontains(google_monitoring_alert_policy.vertex_ai_request_errors.conditions[0].condition_threshold[0].filter, "response_code=monitoring.regex.full_match(\"4..|5..\")") &&
      strcontains(google_monitoring_alert_policy.vertex_ai_request_errors.conditions[0].condition_threshold[0].filter, "response_code!=\"429\"") &&
      strcontains(google_monitoring_alert_policy.vertex_ai_request_errors.conditions[0].condition_threshold[0].filter, "response_code!=\"499\"")
    )
    error_message = "Any single 4xx or 5xx model response must alert, except throttling (429) and a request the client closed (499)."
  }

  assert {
    condition = (
      google_monitoring_alert_policy.vertex_ai_request_errors.conditions[1].condition_threshold[0].threshold_value == 4 &&
      google_monitoring_alert_policy.vertex_ai_request_errors.conditions[1].condition_threshold[0].aggregations[0].alignment_period == "900s" &&
      google_monitoring_alert_policy.vertex_ai_request_errors.conditions[1].condition_threshold[0].aggregations[0].per_series_aligner == "ALIGN_SUM" &&
      google_monitoring_alert_policy.vertex_ai_request_errors.conditions[1].condition_threshold[0].aggregations[0].cross_series_reducer == "REDUCE_SUM" &&
      strcontains(google_monitoring_alert_policy.vertex_ai_request_errors.conditions[1].condition_threshold[0].filter, "model_invocation_count") &&
      strcontains(google_monitoring_alert_policy.vertex_ai_request_errors.conditions[1].condition_threshold[0].filter, "response_code=\"499\"")
    )
    error_message = "Five or more client-closed requests in 15 minutes must still alert: a restart closes the one or two requests in flight, not five."
  }

  assert {
    condition = (
      strcontains(google_monitoring_alert_policy.vertex_ai_request_errors.documentation[0].content, "499") &&
      google_monitoring_alert_policy.vertex_ai_request_errors.alert_strategy[0].auto_close == "3600s"
    )
    error_message = "The notification must say what a 499 is, and the policy must keep closing by itself."
  }
}

# A review model that thinks before it answers takes over a minute now and
# then. The ways this could go wrong: one slow answer alerts again, because
# Google keeps a series for each size of question and answer or because few
# calls fill the window, or a model that is slow for everybody goes unreported,
# also when it is so slow that only one answer arrives in five minutes, where
# the bot gives up.
run "latency_alerts_when_many_answers_are_slow" {
  command = plan

  assert {
    condition = alltrue([
      for part in [
        "histogram_quantile(0.75, sum by (le, location, model_user_id) (",
        "sum by (location, model_user_id) (",
        "latency_type=\"total\"}[30m]",
        "> 60000) and (",
        ">= 5)",
      ] : strcontains(google_monitoring_alert_policy.vertex_ai_latency.conditions[0].condition_prometheus_query_language[0].query, part)
    ])
    error_message = "Alert when a quarter of at least five answers of one model take over 60 seconds, all sizes together."
  }

  assert {
    condition = (
      google_monitoring_alert_policy.vertex_ai_latency.conditions[0].condition_prometheus_query_language[0].duration == "0s" &&
      google_monitoring_alert_policy.vertex_ai_latency.conditions[0].condition_prometheus_query_language[0].evaluation_interval == "60s"
    )
    error_message = "The window is the waiting time; a further one would hide a slow model with few calls."
  }
}
