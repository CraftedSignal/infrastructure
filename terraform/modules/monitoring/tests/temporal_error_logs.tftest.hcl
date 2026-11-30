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

run "matching_shutdown_noise_does_not_page" {
  command = plan

  assert {
    condition     = strcontains(google_logging_metric.temporal_error_logs.filter, "AND NOT jsonPayload.msg=\"transaction rollback error\"")
    error_message = "The Temporal error metric must retain the existing transaction rollback noise suppression."
  }

  assert {
    condition = strcontains(
      replace(google_logging_metric.temporal_error_logs.filter, "/\\s+/", " "),
      "AND NOT ( resource.labels.container_name=\"temporal-matching\" AND jsonPayload.msg=\"Persistent store operation failure\" AND jsonPayload.error=\"task queue shutting down\" AND jsonPayload.\"store-operation\"=\"stop-task-queue\" )",
    )
    error_message = "The Temporal error metric must exclude only the complete matching-service stop-task-queue shutdown signature."
  }

  assert {
    condition     = strcontains(google_logging_metric.temporal_error_logs.filter, "jsonPayload.msg=\"Failed to poll for task.\"") && strcontains(google_logging_metric.temporal_error_logs.filter, "jsonPayload.Error=~\"graceful_stop\"") && strcontains(google_logging_metric.temporal_error_logs.filter, "max_age")
    error_message = "The Temporal error metric must exclude only poll warnings caused by graceful shutdown or max-age GOAWAY connection rotation."
  }

  assert {
    condition     = google_monitoring_alert_policy.temporal_error_logs.conditions[0].condition_threshold[0].duration == "300s"
    error_message = "Temporal error notifications must require five minutes of sustained errors."
  }

  assert {
    condition     = strcontains(google_monitoring_alert_policy.temporal_error_logs.conditions[0].condition_threshold[0].filter, "logging.googleapis.com/user/temporal_error_logs_prod")
    error_message = "Temporal error notifications must be driven by the retained log-based metric."
  }

  assert {
    condition     = length(google_monitoring_alert_policy.temporal_error_logs.alert_strategy[0].notification_rate_limit) == 0
    error_message = "Metric-threshold Temporal alerts must not set log-alert-only notification rate limits."
  }
}
