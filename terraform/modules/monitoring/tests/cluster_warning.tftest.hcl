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

run "transient_node_autoprovisioning_conflicts_do_not_page" {
  command = plan

  assert {
    condition = strcontains(
      replace(google_monitoring_alert_policy.k8s_cluster_warnings.conditions[0].condition_matched_log[0].filter, "/\\s+/", " "),
      "AND NOT ( jsonPayload.reason=\"FailedToCreateNodeGroup\" AND jsonPayload.message:\"CLUSTER_ALREADY_HAS_OPERATION\" )",
    )
    error_message = "A node autoprovisioning attempt that only conflicts with an active GKE cluster operation must not page; other cluster warnings must remain monitored."
  }
}

run "node_memory_pressure_has_warning_severity" {
  command = plan

  assert {
    condition     = google_monitoring_alert_policy.node_memory_pressure.severity == "WARNING"
    error_message = "Node memory utilization alerts must identify their severity as WARNING."
  }
}
