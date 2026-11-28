mock_provider "google" {
  override_during = plan
}

variables {
  project_id            = "craftedsignal-test"
  project_number        = "123456789"
  key_ring_id           = "projects/craftedsignal-test/locations/europe-west1/keyRings/test"
  image                 = "example.invalid/cleanup@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  notification_channels = ["projects/craftedsignal-test/notificationChannels/ops"]
}

run "application_and_platform_failures_share_an_incident" {
  command = plan

  assert {
    condition     = length(coalesce(google_monitoring_alert_policy.cleanup_failed.conditions[0].condition_matched_log[0].label_extractors, {})) == 0
    error_message = "Application and platform failure events must not split into incidents with populated and missing error labels."
  }

  assert {
    condition     = !strcontains(google_monitoring_alert_policy.cleanup_failed.documentation[0].content, "log.extracted_label")
    error_message = "The failure alert must be useful for platform failures without an application error payload."
  }

  assert {
    condition = (
      strcontains(google_monitoring_alert_policy.cleanup_failed.conditions[0].condition_matched_log[0].filter, "severity>=ERROR") &&
      !strcontains(google_monitoring_alert_policy.cleanup_failed.conditions[0].condition_matched_log[0].filter, "jsonPayload") &&
      !strcontains(google_monitoring_alert_policy.cleanup_failed.conditions[0].condition_matched_log[0].filter, "protoPayload")
    )
    error_message = "Platform errors must remain covered even when the application cannot emit a structured failure."
  }
}
