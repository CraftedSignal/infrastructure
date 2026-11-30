mock_provider "google" {
  override_during = plan
}

variables {
  project_id           = "craftedsignal-test"
  region               = "europe-west1"
  storage_kms_key_id   = "projects/craftedsignal-test/locations/europe-west1/keyRings/test/cryptoKeys/test"
  environment          = "prod"
  app_domain           = "app.example.com"
  slack_channel        = "#alerts-prod"
  slack_token          = "test-token"
  slack_token_revision = "1"
  notification_channels = [
    "projects/craftedsignal-test/notificationChannels/existing",
  ]
}

run "ti_bot_error_runbook_covers_source_credentials_safely" {
  command = plan

  assert {
    condition = (
      strcontains(google_monitoring_alert_policy.ti_bot_errors.documentation[0].content, "ti-bot-secrets") &&
      strcontains(google_monitoring_alert_policy.ti_bot_errors.documentation[0].content, "abusech-auth-key") &&
      strcontains(google_monitoring_alert_policy.ti_bot_errors.documentation[0].content, "brave-search-api-key") &&
      strcontains(google_monitoring_alert_policy.ti_bot_errors.documentation[0].content, "kubectl rollout restart deployment/ti-bot -n ti-bot") &&
      strcontains(google_monitoring_alert_policy.ti_bot_errors.documentation[0].content, "Never print or decode secret values")
    )
    error_message = "The TI-Bot error runbook must identify source credential keys, preserve secret-handling guidance, and explain how to reload rotated values."
  }
}

run "ti_bot_repeated_errors_share_a_bounded_incident_identity" {
  command = plan

  assert {
    condition = (
      toset(keys(google_monitoring_alert_policy.ti_bot_errors.conditions[0].condition_matched_log[0].label_extractors)) == toset(["message", "source", "error_class"]) &&
      google_monitoring_alert_policy.ti_bot_errors.conditions[0].condition_matched_log[0].label_extractors["source"] == "EXTRACT(jsonPayload.source)" &&
      google_monitoring_alert_policy.ti_bot_errors.conditions[0].condition_matched_log[0].label_extractors["error_class"] == "EXTRACT(jsonPayload.error_class)"
    )
    error_message = "Raw per-item errors must not create distinct incidents until the daily log-alert incident limit is exhausted; group by stable message, source, and failure class."
  }

  assert {
    condition = (
      strcontains(google_monitoring_alert_policy.ti_bot_errors.documentation[0].content, "log.extracted_label.source") &&
      strcontains(google_monitoring_alert_policy.ti_bot_errors.documentation[0].content, "log.extracted_label.error_class") &&
      !strcontains(google_monitoring_alert_policy.ti_bot_errors.documentation[0].content, "log.extracted_label.error}")
    )
    error_message = "Source health notifications must show their stable source/class identity and direct operators to full diagnostics in matched logs."
  }
}
