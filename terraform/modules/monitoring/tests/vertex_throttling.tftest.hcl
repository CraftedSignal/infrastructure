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
