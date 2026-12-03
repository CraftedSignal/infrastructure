mock_provider "google" {
  override_during = plan
}

run "read_failure_alert_preserves_error_evidence_without_publication_fields" {
  command = plan

  assert {
    condition = (
      google_monitoring_alert_policy.ti_bot_public_feed_unreadable.severity == "ERROR" &&
      strcontains(google_monitoring_alert_policy.ti_bot_public_feed_unreadable.conditions[0].condition_matched_log[0].filter, "jsonPayload.msg=\"public feed freshness check failed\"") &&
      strcontains(google_monitoring_alert_policy.ti_bot_public_feed_unreadable.documentation[0].content, "log.extracted_label.failures") &&
      strcontains(google_monitoring_alert_policy.ti_bot_public_feed_unreadable.documentation[0].content, "log.extracted_label.error") &&
      !strcontains(google_monitoring_alert_policy.ti_bot_public_feed_unreadable.documentation[0].content, "log.extracted_label.last_build_date") &&
      google_monitoring_alert_policy.ti_bot_public_feed_unreadable.notification_channels == google_monitoring_alert_policy.ti_bot_public_feed_stale.notification_channels
    )
    error_message = "Read failures must keep their count/error and notification channels, without pretending a last-build timestamp was read."
  }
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

run "publication_lag_alert_has_specific_evidence_and_severity" {
  command = plan

  assert {
    condition = (
      google_monitoring_alert_policy.ti_bot_public_feed_stale.severity == "ERROR" &&
      strcontains(google_monitoring_alert_policy.ti_bot_public_feed_stale.conditions[0].condition_matched_log[0].filter, "jsonPayload.msg=\"public feed stale\"") &&
      !strcontains(google_monitoring_alert_policy.ti_bot_public_feed_stale.documentation[0].content, "log.extracted_label.failures") &&
      !strcontains(google_monitoring_alert_policy.ti_bot_public_feed_stale.documentation[0].content, "log.extracted_label.error") &&
      strcontains(google_monitoring_alert_policy.ti_bot_public_feed_stale.documentation[0].content, "sitemap")
    )
    error_message = "Publication lag must page at ERROR with publication evidence, actionable build guidance, and no unrelated null fetch-failure fields."
  }
}
