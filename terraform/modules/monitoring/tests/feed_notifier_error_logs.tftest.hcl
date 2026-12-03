mock_provider "google" {
  override_during = plan
}

variables {
  project_id                 = "craftedsignal-test"
  region                     = "europe-west1"
  storage_kms_key_id         = "projects/craftedsignal-test/locations/europe-west1/keyRings/test/cryptoKeys/test"
  environment                = "prod"
  app_domain                 = "app.example.com"
  slack_channel              = "#alerts-test"
  slack_token                = "test-token"
  slack_token_revision       = "1"
  feed_notifier_service_name = "feed-notifier-prod"
  notification_channels      = ["projects/craftedsignal-test/notificationChannels/existing"]
}

run "notifier_structured_and_native_errors_are_both_alerted" {
  command = plan

  assert {
    condition = alltrue([
      strcontains(google_monitoring_alert_policy.feed_notifier_error_logs[0].conditions[0].condition_matched_log[0].filter, "resource.labels.service_name=\"feed-notifier-prod\""),
      strcontains(google_monitoring_alert_policy.feed_notifier_error_logs[0].conditions[0].condition_matched_log[0].filter, "(severity>=ERROR OR jsonPayload.level=\"ERROR\")"),
    ])
    error_message = "The notifier alert must detect native Cloud Logging errors and structured slog errors for the notifier service."
  }
}
