mock_provider "google" {
  override_during = plan
}

run "default_does_not_add_a_channel" {
  command = plan

  variables {
    critical_notification_channels = []
  }

  assert {
    condition     = toset(google_monitoring_alert_policy.uptime_failure.notification_channels) == toset(var.notification_channels)
    error_message = "Without an additional critical contact, existing routes must remain unchanged."
  }
}

variables {
  project_id                     = "craftedsignal-test"
  region                         = "europe-west1"
  storage_kms_key_id             = "projects/craftedsignal-test/locations/europe-west1/keyRings/test/cryptoKeys/test"
  environment                    = "prod"
  app_domain                     = "app.example.com"
  feed_notifier_service_name     = "feed-notifier"
  slack_channel                  = "#alerts-prod"
  slack_token                    = "test-token"
  slack_token_revision           = "1"
  notification_channels          = ["projects/craftedsignal-test/notificationChannels/slack"]
  critical_notification_channels = ["projects/craftedsignal-test/notificationChannels/email"]
}

run "critical_incidents_preserve_slack_and_add_email" {
  command = plan

  assert {
    condition = (
      google_monitoring_alert_policy.uptime_failure.severity == "CRITICAL" &&
      google_monitoring_alert_policy.error_rate_5xx.severity == "ERROR" &&
      google_monitoring_alert_policy.cloudsql_backup_failure.severity == "ERROR" &&
      google_monitoring_alert_policy.cloudsql_backup_recency.severity == "ERROR" &&
      google_monitoring_alert_policy.cloudsql_proxy_unhealthy.severity == "ERROR" &&
      google_monitoring_alert_policy.ti_bot_unavailable.severity == "ERROR"
    )
    error_message = "Availability and backup incidents must have an actionable severity."
  }

  assert {
    condition = alltrue([
      for channels in [
        google_monitoring_alert_policy.uptime_failure.notification_channels,
        google_monitoring_alert_policy.error_rate_5xx.notification_channels,
        google_monitoring_alert_policy.cloudsql_backup_failure.notification_channels,
        google_monitoring_alert_policy.cloudsql_backup_recency.notification_channels,
        google_monitoring_alert_policy.cloudsql_disk.notification_channels,
        google_monitoring_alert_policy.cloudsql_connection_exhaustion.notification_channels,
        google_monitoring_alert_policy.cloudsql_proxy_unhealthy.notification_channels,
        google_monitoring_alert_policy.temporal_workflow_failures.notification_channels,
        google_monitoring_alert_policy.temporal_task_backlog.notification_channels,
        module.change_alerts.policies["project_ownership_changes"].notification_channels,
        module.change_alerts.policies["audit_config_changes"].notification_channels,
        google_monitoring_alert_policy.ti_bot_public_feed_stale.notification_channels,
        google_monitoring_alert_policy.ti_bot_public_feed_unreadable.notification_channels,
        google_monitoring_alert_policy.ti_bot_unavailable.notification_channels,
        google_monitoring_alert_policy.feed_notifier_5xx[0].notification_channels,
        google_monitoring_alert_policy.app_slo_burn_rate["availability-fast"].notification_channels,
      ] : toset(channels) == toset(concat(var.notification_channels, var.critical_notification_channels))
    ])
    error_message = "Critical incidents must retain the existing route and add the independent contact."
  }

  assert {
    condition = (
      toset(google_monitoring_alert_policy.vertex_ai_request_errors.notification_channels) == toset(var.notification_channels) &&
      toset(google_monitoring_alert_policy.app_slo_burn_rate["availability-slow"].notification_channels) == toset(var.notification_channels)
    )
    error_message = "Warnings must retain their existing route without paging the incident mailbox."
  }
}
