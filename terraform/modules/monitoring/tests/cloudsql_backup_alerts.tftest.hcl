mock_provider "google" {
  override_during = plan
}

variables {
  project_id           = "craftedsignal-prod-test"
  region               = "europe-west1"
  storage_kms_key_id   = "projects/craftedsignal-prod-test/locations/europe-west1/keyRings/test/cryptoKeys/storage"
  environment          = "prod"
  app_domain           = "app.example.test"
  slack_channel        = "#alerts-test"
  slack_token          = "test-only-not-a-token"
  slack_token_revision = "1"
}

run "alerts_cover_automated_backup_failures_and_recency" {
  command = plan

  plan_options {
    target = [
      google_monitoring_alert_policy.cloudsql_backup_failure,
      google_monitoring_alert_policy.cloudsql_backup_recency,
    ]
  }

  assert {
    condition = alltrue([
      strcontains(google_monitoring_alert_policy.cloudsql_backup_failure.conditions[0].condition_matched_log[0].filter, "cloudaudit.googleapis.com/system_event"),
      strcontains(google_monitoring_alert_policy.cloudsql_backup_failure.conditions[0].condition_matched_log[0].filter, "STATUS_FAILED"),
      strcontains(google_monitoring_alert_policy.cloudsql_backup_failure.conditions[0].condition_matched_log[0].filter, "STATUS_ATTEMPT_FAILED"),
      strcontains(google_monitoring_alert_policy.cloudsql_backup_failure.conditions[0].condition_matched_log[0].filter, "STATUS_SKIPPED"),
      strcontains(google_monitoring_alert_policy.cloudsql_backup_recency.conditions[0].condition_matched_log[0].filter, "cloudsql-backup-recency"),
      strcontains(google_monitoring_alert_policy.cloudsql_backup_recency.conditions[0].condition_matched_log[0].filter, "check_error"),
      length(google_monitoring_alert_policy.cloudsql_backup_failure.notification_channels) == 1,
      length(google_monitoring_alert_policy.cloudsql_backup_recency.notification_channels) == 1,
      google_monitoring_alert_policy.cloudsql_backup_failure.alert_strategy[0].notification_rate_limit[0].period == "3600s",
      google_monitoring_alert_policy.cloudsql_backup_recency.alert_strategy[0].notification_rate_limit[0].period == "3600s",
    ])
    error_message = "Cloud SQL must alert on failed automated backups and stale or failed scheduled freshness checks."
  }
}
