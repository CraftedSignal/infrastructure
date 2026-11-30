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

run "binary_authorization_denials_are_distinct_from_other_admission_denials" {
  command = plan

  assert {
    condition = alltrue([
      strcontains(google_monitoring_alert_policy.binary_auth_denial.conditions[0].condition_matched_log[0].filter, "io.k8s.core.v1.pods.create"),
      strcontains(google_monitoring_alert_policy.binary_auth_denial.conditions[0].condition_matched_log[0].filter, "io.k8s.core.v1.pods.update"),
      strcontains(google_monitoring_alert_policy.binary_auth_denial.conditions[0].condition_matched_log[0].filter, "Binary Authorization"),
      strcontains(google_monitoring_alert_policy.binary_auth_denial.conditions[0].condition_matched_log[0].filter, "imagepolicywebhook.image-policy.k8s.io"),
      strcontains(google_monitoring_alert_policy.k8s_forbidden_access.conditions[0].condition_matched_log[0].filter, "exec"),
      strcontains(google_monitoring_alert_policy.k8s_forbidden_access.conditions[0].condition_matched_log[0].filter, "GKE Warden constraints violations"),
    ])
    error_message = "Image denial alerts must identify Binary Authorization pod admissions, while forbidden exec access remains monitored separately."
  }
}
