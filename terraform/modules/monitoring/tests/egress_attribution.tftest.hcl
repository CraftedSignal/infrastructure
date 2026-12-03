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
}

run "sampled_egress_bytes_are_attributed_without_destination_cardinality" {
  command = plan

  assert {
    condition = (
      google_logging_metric.workload_external_egress_bytes.metric_descriptor[0].metric_kind == "DELTA" &&
      google_logging_metric.workload_external_egress_bytes.metric_descriptor[0].value_type == "DISTRIBUTION" &&
      google_logging_metric.workload_external_egress_bytes.value_extractor == "EXTRACT(jsonPayload.bytes_sent)" &&
      toset([for label in google_logging_metric.workload_external_egress_bytes.metric_descriptor[0].labels : label.key]) == toset(["namespace", "workload"]) &&
      !contains(keys(google_logging_metric.workload_external_egress_bytes.label_extractors), "dest_ip")
    )
    error_message = "Sampled egress-byte attribution must remain low-cardinality and workload-scoped."
  }

  assert {
    condition = (
      strcontains(google_logging_metric.workload_external_egress_bytes.filter, "src_gke_details") &&
      strcontains(google_logging_metric.workload_external_egress_bytes.filter, "bytes_sent") &&
      strcontains(google_logging_metric.workload_external_egress_bytes.label_extractors["workload"], "workload_name") &&
      strcontains(google_logging_metric.egress_unknown_workloads.label_extractors["workload"], "workload_name") &&
      !contains(keys(google_logging_metric.egress_unknown_workloads.label_extractors), "dest_ip") &&
      time_sleep.egress_metric_propagation.create_duration == "600s"
    )
    error_message = "Egress metrics must rely on restored GKE metadata and avoid per-destination metric labels."
  }
}
