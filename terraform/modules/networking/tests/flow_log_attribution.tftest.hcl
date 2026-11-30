mock_provider "google" {
  override_during = plan
}

variables {
  project_id  = "craftedsignal-test"
  region      = "europe-west1"
  environment = "prod"
}

run "sampled_flow_logs_retain_workload_attribution" {
  command = plan

  assert {
    condition = (
      google_compute_subnetwork.gke.log_config[0].metadata == "CUSTOM_METADATA" &&
      toset(google_compute_subnetwork.gke.log_config[0].metadata_fields) == toset([
        "src_gke_details",
        "dest_google_service",
      ]) &&
      google_compute_subnetwork.gke.log_config[0].aggregation_interval == "INTERVAL_10_MIN" &&
      google_compute_subnetwork.gke.log_config[0].flow_sampling == 0.01
    )
    error_message = "Production flow logs must retain only bounded workload attribution at the existing low-cost sampling rate."
  }
}
