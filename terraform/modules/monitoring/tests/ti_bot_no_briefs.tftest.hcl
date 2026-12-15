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

# The absence alert only works while its metric receives points. Threat Bot
# logs "segmented flush complete" for a segmented publication and "bundle
# flushed" for a single-bundle one; a filter that knows only one of them leaves
# the alert without data, and an alert without data never fires.
run "no_briefs_metric_counts_every_completed_publication" {
  command = plan

  assert {
    condition = (
      strcontains(google_logging_metric.ti_bot_bundle_flush.filter, "resource.labels.namespace_name=\"ti-bot\"") &&
      strcontains(google_logging_metric.ti_bot_bundle_flush.filter, "resource.labels.container_name=\"ti-bot\"") &&
      strcontains(google_logging_metric.ti_bot_bundle_flush.filter, "jsonPayload.msg=\"segmented flush complete\"") &&
      strcontains(google_logging_metric.ti_bot_bundle_flush.filter, "jsonPayload.msg=\"bundle flushed\"")
    )
    error_message = "The publication metric must count both completion messages Threat Bot can log."
  }

  assert {
    condition = (
      google_logging_metric.ti_bot_bundle_flush.name == "ti_bot_bundle_flush_prod" &&
      strcontains(google_monitoring_alert_policy.ti_bot_no_briefs.conditions[0].condition_absent[0].filter, "logging.googleapis.com/user/ti_bot_bundle_flush_prod") &&
      google_monitoring_alert_policy.ti_bot_no_briefs.conditions[0].condition_absent[0].duration == "84600s"
    )
    error_message = "The no-new-briefs alert must watch the publication metric for absence."
  }
}
