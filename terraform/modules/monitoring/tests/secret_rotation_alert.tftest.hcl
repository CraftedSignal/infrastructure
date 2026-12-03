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

run "rotation_alert_is_opt_in" {
  command = plan

  assert {
    condition     = length(google_monitoring_alert_policy.secret_rotation_due) == 0
    error_message = "The rotation alert must remain disabled when no subscription is configured."
  }
}

run "undelivered_rotation_events_page_the_existing_channel" {
  command = plan

  variables {
    secret_rotation_subscription_name = "secret-rotation-ops-prod"
  }

  assert {
    condition = (
      strcontains(google_monitoring_alert_policy.secret_rotation_due[0].conditions[0].condition_threshold[0].filter, "pubsub.googleapis.com/subscription/num_undelivered_messages") &&
      strcontains(google_monitoring_alert_policy.secret_rotation_due[0].conditions[0].condition_threshold[0].filter, "secret-rotation-ops-prod")
    )
    error_message = "The alert must watch only the production rotation subscription backlog."
  }

  assert {
    condition = (
      google_monitoring_alert_policy.secret_rotation_due[0].conditions[0].condition_threshold[0].threshold_value == 0 &&
      google_monitoring_alert_policy.secret_rotation_due[0].conditions[0].condition_threshold[0].comparison == "COMPARISON_GT" &&
      google_monitoring_alert_policy.secret_rotation_due[0].conditions[0].condition_threshold[0].aggregations[0].alignment_period == "300s" &&
      google_monitoring_alert_policy.secret_rotation_due[0].conditions[0].condition_threshold[0].aggregations[0].per_series_aligner == "ALIGN_MAX"
    )
    error_message = "Any five-minute maximum backlog above zero must open the alert."
  }

  assert {
    condition     = toset(google_monitoring_alert_policy.secret_rotation_due[0].notification_channels) == toset(["projects/craftedsignal-test/notificationChannels/existing"])
    error_message = "The rotation alert must reuse the caller's existing notification channels."
  }
}
